/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{
    common::{
        blob::BlobResolver,
        export::ExportError,
        jsprop::{ordered::OrderedMap, text::ConvertedKeys},
    },
    jscontact::{
        JSContact, JSContactId, JSContactProperty, JSContactValue,
        export::{
            ExportContext, ExportOptions, State, localizations::Members, props::JSContactValueExt,
        },
    },
    vcard::{
        VCard, VCardEntry, VCardParameter, VCardProperty, VCardValue, VCardValueType, ValueType,
    },
};
use jmap_tools::{Key, Map, Value};
use smallvec::SmallVec;
use std::{mem, slice};

impl<'x, I, B> JSContact<'x, I, B>
where
    I: JSContactId,
    B: JSContactId,
{
    pub fn into_vcard(self) -> Result<VCard, ExportError> {
        self.into_vcard_with(ExportOptions::default())
    }

    pub fn into_vcard_with<R: BlobResolver<B>>(
        self,
        mut options: ExportOptions<R>,
    ) -> Result<VCard, ExportError> {
        let context = options.context::<B>();
        self.build_vcard(context)
    }

    fn build_vcard(self, mut context: ExportContext<'_, B>) -> Result<VCard, ExportError> {
        if let Some(blobs) = &mut context.blobs {
            blobs.add_uses(self.blob_ids());
        }
        let mut members = self
            .0
            .into_object()
            .ok_or(ExportError::NotGroup)?
            .into_vec();
        let mut state = State::<I, B> {
            output: context.output,
            ..Default::default()
        };
        state.vcard.entries.reserve(
            members
                .iter()
                .map(|(key, value)| match (key, value) {
                    (Key::Property(JSContactProperty::VCard), Value::Object(obj)) => obj
                        .iter()
                        .filter_map(|(_, value)| value.as_array())
                        .map(<[_]>::len)
                        .sum(),
                    (
                        Key::Property(
                            JSContactProperty::Metadata | JSContactProperty::PrivateMetadata,
                        ),
                        _,
                    ) => 0,
                    (_, Value::Object(obj)) => obj.len(),
                    _ => 1,
                })
                .sum::<usize>()
                + 1,
        );
        let mut localized = OrderedMap::default();

        for (member, value) in &mut members {
            match (member, value) {
                (Key::Property(JSContactProperty::Localizations), Value::Object(obj)) => {
                    state.import_localizations(mem::take(obj.as_mut_vec()), &mut localized);
                }
                (Key::Property(JSContactProperty::VCard), Value::Object(obj)) => {
                    state.import_vcard(mem::take(obj.as_mut_vec()));
                }
                _ => {}
            }
        }
        state.index_converted_properties();
        state.defaults.is_tracked = !localized.is_empty();

        for (member, value) in members {
            state.export_member(member, value, &mut context);
        }
        for (language, members) in localized {
            state.language = Some(language);
            for (member, value) in members {
                state.export_member(member, value, &mut context);
            }
        }

        let preserved = mem::take(&mut state.preserved);
        state.import_properties(preserved);
        state.write_localized_jsprops();

        if !state.has_full_name {
            state.language = None;
            state.insert_derived_full_name(String::new());
        }

        state.output.check()?;

        context.into_result(state.into_vcard())
    }

    pub fn into_inner(self) -> Value<'x, JSContactProperty<I>, JSContactValue<I, B>> {
        self.0
    }
}

impl<I: JSContactId> JSContactProperty<I> {
    fn text_entry(&self) -> Option<VCardProperty> {
        match self {
            JSContactProperty::Uid => Some(VCardProperty::Uid),
            JSContactProperty::Kind => Some(VCardProperty::Kind),
            JSContactProperty::Language => Some(VCardProperty::Language),
            JSContactProperty::ProdId => Some(VCardProperty::Prodid),
            JSContactProperty::Created => Some(VCardProperty::Created),
            JSContactProperty::Updated => Some(VCardProperty::Rev),
            _ => None,
        }
    }
}

impl<'x, I: JSContactId, B: JSContactId> State<'x, I, B> {
    fn import_vcard(&mut self, members: Members<'x, I, B>) {
        for (member, value) in members {
            match member {
                Key::Property(JSContactProperty::ConvertedProperties) => {
                    self.converted_props.extend(
                        value
                            .into_expanded_object()
                            .map(|(key, value)| (key.into_converted_keys(), value)),
                    );
                }
                Key::Property(JSContactProperty::Properties) => {
                    self.preserved = value.into_array().unwrap_or_default();
                }
                member => {
                    self.insert_jsprop(
                        &[
                            JSContactProperty::VCard::<I>.to_string().as_ref(),
                            member.to_string().as_ref(),
                        ],
                        value,
                    );
                }
            }
        }

        self.converted_props.sort_unstable_by(|a, b| a.0.cmp(&b.0));
    }

    fn export_member(
        &mut self,
        member: Key<'x, JSContactProperty<I>>,
        value: Value<'x, JSContactProperty<I>, JSContactValue<I, B>>,
        context: &mut ExportContext<'_, B>,
    ) {
        let Key::Property(property) = member else {
            self.insert_jsprop(&[member.to_string().as_ref()], value);
            return;
        };

        match &property {
            JSContactProperty::Name => self.export_name(value),
            JSContactProperty::Addresses => self.export_addresses(value),
            JSContactProperty::Anniversaries => self.export_anniversaries(value),
            JSContactProperty::Media => self.export_media(value, context),
            JSContactProperty::RelatedTo => self.export_relations(value),
            JSContactProperty::SpeakToAs => self.export_speak_to_as(value),
            JSContactProperty::Directories
            | JSContactProperty::Nicknames
            | JSContactProperty::Organizations
            | JSContactProperty::Titles
            | JSContactProperty::Emails
            | JSContactProperty::OnlineServices
            | JSContactProperty::Phones
            | JSContactProperty::PreferredLanguages
            | JSContactProperty::Calendars
            | JSContactProperty::SchedulingAddresses
            | JSContactProperty::CryptoKeys
            | JSContactProperty::Links
            | JSContactProperty::Notes
            | JSContactProperty::PersonalInfo => self.export_objects(&property, value, context),
            JSContactProperty::Members => {
                let mut members = value.into_expanded_boolean_set().peekable();
                if members.peek().is_none() {
                    self.insert_jsprop(
                        &[property.to_string().as_ref()],
                        Value::Object(Map::from(Vec::new())),
                    );
                }
                for member in members {
                    self.insert_vcard(
                        &[JSContactProperty::Members],
                        VCardEntry::new(VCardProperty::Member).with_value(member.into_string()),
                    );
                }
            }
            JSContactProperty::Keywords => {
                self.insert_vcard(
                    &[JSContactProperty::Keywords],
                    VCardEntry::new(VCardProperty::Categories).with_values(
                        value
                            .into_expanded_boolean_set()
                            .map(|keyword| VCardValue::Text(keyword.into_string())),
                    ),
                );
            }
            JSContactProperty::Type
            | JSContactProperty::Version
            | JSContactProperty::Localizations
            | JSContactProperty::VCard => (),
            property => {
                let value = match property.text_entry() {
                    Some(vcard_property) => {
                        match value.into_vcard_value(&ValueType::Vcard(VCardValueType::Text)) {
                            Ok(value) => {
                                self.insert_vcard(
                                    slice::from_ref(property),
                                    VCardEntry::new(vcard_property).with_value(value),
                                );
                                return;
                            }
                            Err(value) => value,
                        }
                    }
                    None if matches!(value, Value::Null) || property.is_metadata() => return,
                    None => value,
                };
                self.insert_jsprop(&[property.to_string().as_ref()], value);
            }
        }
    }

    fn export_speak_to_as(
        &mut self,
        speak_to_as: Value<'x, JSContactProperty<I>, JSContactValue<I, B>>,
    ) {
        for (member, value) in speak_to_as.into_expanded_object() {
            match member {
                Key::Property(JSContactProperty::GrammaticalGender) => {
                    if let Ok(gender) = value.into_vcard_value(&ValueType::GramGender) {
                        self.insert_vcard(
                            &[
                                JSContactProperty::SpeakToAs,
                                JSContactProperty::GrammaticalGender,
                            ],
                            VCardEntry::new(VCardProperty::Gramgender).with_value(gender),
                        );
                    }
                }
                Key::Property(JSContactProperty::Pronouns) => self.export_pronouns(value),
                member => {
                    self.insert_jsprop(
                        &[
                            JSContactProperty::SpeakToAs::<I>.to_string().as_ref(),
                            member.to_string().as_ref(),
                        ],
                        value,
                    );
                }
            }
        }
    }

    fn export_pronouns(&mut self, pronouns: Value<'x, JSContactProperty<I>, JSContactValue<I, B>>) {
        for (id, object) in pronouns.into_expanded_object() {
            let mut entry = VCardEntry::new(VCardProperty::Pronouns);

            for (member, value) in object.into_expanded_object() {
                let pref = match member {
                    Key::Property(JSContactProperty::Pronouns) => {
                        if let Some(text) = value.into_owned_string() {
                            entry.values = SmallVec::from([VCardValue::Text(text)]);
                        }
                        continue;
                    }
                    Key::Property(JSContactProperty::Pref) => value.as_pref(),
                    _ => None,
                };
                if let Some(pref) = pref {
                    entry.add_param(VCardParameter::pref(pref));
                } else {
                    self.insert_jsprop(
                        &[
                            JSContactProperty::SpeakToAs::<I>.to_string().as_ref(),
                            JSContactProperty::Pronouns::<I>.to_string().as_ref(),
                            id.to_string().as_ref(),
                            member.to_string().as_ref(),
                        ],
                        value,
                    );
                }
            }

            self.insert_vcard(
                &[JSContactProperty::SpeakToAs, JSContactProperty::Pronouns],
                entry.with_param(VCardParameter::prop_id(id.into_string())),
            );
        }
    }
}

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../../../stalwart-tests/unit/calcard/src/jscontact/export/convert/tests.rs"]
mod tests;
