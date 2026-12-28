/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{
    common::{
        budget::CopyBudget,
        jsprop::{
            ordered::{OrderedMap, PositionIndex},
            patch::PointerItemExt,
        },
    },
    jscontact::{
        JSCONTACT_VERSION, JSContact, JSContactId, JSContactProperty, JSContactType,
        JSContactValue,
        import::{
            CardProperties, ImportedMap, ImportedValue, NamedKeys, NextPlaces, PropIds, State,
            patch::CardPatches,
        },
    },
    vcard::{VCard, VCardEntry, VCardProperty},
};
use jmap_tools::{JsonPointerItem, Key, Map, Value};
use std::mem;

const MIN_COPIED_BYTES: usize = 1024;

impl VCard {
    fn name_alt_id(&self) -> Option<String> {
        let mut counts = OrderedMap::<&str, usize>::default();
        for alt_id in self
            .entries
            .iter()
            .filter(|entry| entry.name == VCardProperty::N)
            .filter_map(VCardEntry::alt_id)
        {
            counts.upsert(alt_id, || 0, |count| *count += 1);
        }
        counts
            .into_iter()
            .reduce(|most_used, next| {
                if next.1 > most_used.1 {
                    next
                } else {
                    most_used
                }
            })
            .map(|(alt_id, _)| alt_id.to_string())
    }

    fn nickname_copy_budget(&self) -> CopyBudget {
        let copied_bytes = self
            .entries
            .iter()
            .filter(|entry| entry.name == VCardProperty::Nickname && entry.values.len() > 1)
            .map(|entry| (entry.values.len() - 1) * entry.size())
            .sum::<usize>();
        let size = if copied_bytes > MIN_COPIED_BYTES {
            self.size()
        } else {
            0
        };
        CopyBudget::new(size, MIN_COPIED_BYTES)
    }
}

impl VCardEntry {
    fn import_order(&self, default_language: Option<&str>) -> u32 {
        let weight = u32::from(self.language().is_some_and(|language| {
            default_language.is_none_or(|default| !default.eq_ignore_ascii_case(language))
        }));

        match &self.name {
            VCardProperty::Birthplace
            | VCardProperty::Deathplace
            | VCardProperty::Role
            | VCardProperty::Tz
            | VCardProperty::Geo => weight + 2,
            VCardProperty::Other(name) if name.eq_ignore_ascii_case("X-ABLabel") => weight + 3,
            _ => weight,
        }
    }
}

impl<I, B> State<I, B>
where
    I: JSContactId,
    B: JSContactId,
{
    pub(super) fn new(vcard: &mut VCard, include_vcard_converted: bool) -> Self {
        let mut entries = CardProperties::with_capacity(vcard.entries.len().min(20) + 4);
        entries.insert(
            JSContactProperty::Type,
            Value::Element(JSContactValue::Type(JSContactType::Card)),
        );
        entries.insert(
            JSContactProperty::Version,
            Value::Str(JSCONTACT_VERSION.into()),
        );

        let has_prop_id_lookups = vcard.entries.iter().any(VCardEntry::looks_up_prop_ids);
        let name_alt_id = vcard.name_alt_id();
        let mut default_language = vcard.declared_language();
        if default_language.is_none()
            && let Some(language) = vcard.predominant_language()
        {
            default_language = Some(language.clone());
            vcard
                .entries
                .push(VCardEntry::new(VCardProperty::Language).with_value(language));
        }

        let import_order = |entry: &VCardEntry| entry.import_order(default_language.as_deref());
        if !vcard.entries.is_sorted_by_key(import_order) {
            vcard.entries.sort_by_key(import_order);
        }

        Self {
            entries,
            default_language,
            localizations: Default::default(),
            translated: Default::default(),
            prop_ids: PropIds::new(has_prop_id_lookups, &vcard.entries),
            named_keys: NamedKeys::default(),
            next_places: NextPlaces::default(),
            copy_budget: vcard.nickname_copy_budget(),
            vcard_converted_properties: Default::default(),
            vcard_properties: Default::default(),
            patch_objects: Default::default(),
            name_alt_id,
            has_fn: false,
            has_n: false,
            has_n_localization: false,
            has_fn_localization: false,
            has_gram_gender: false,
            include_vcard_converted,
        }
    }

    pub(super) fn into_jscontact(mut self) -> JSContact<'static, I, B> {
        let mut patches = Vec::with_capacity(self.patch_objects.len());
        let mut indexes = OrderedMap::default();
        for (pointer, patch) in mem::take(&mut self.patch_objects) {
            let [
                JsonPointerItem::Key(Key::Property(JSContactProperty::Localizations)),
                path @ ..,
            ] = pointer.as_slice()
            else {
                patches.push((pointer, patch));
                continue;
            };
            match path {
                [] => {
                    for (language, members) in patch.into_expanded_object() {
                        self.add_localization(&mut indexes, language.into_string(), members);
                    }
                }
                [language] => {
                    if let Some(language) = language.member_key() {
                        self.add_localization(&mut indexes, language.into_string(), patch);
                    }
                }
                [language, rest @ ..] => {
                    if rest.len() == 1
                        && !patch.is_null()
                        && let Some(language) = language.member_key()
                    {
                        self.localizations
                            .insert_if_absent(language.into_string(), Vec::new());
                    }
                    patches.push((pointer, patch));
                }
            }
        }

        if !self.localizations.is_empty() {
            let localizations = self
                .localizations
                .into_iter()
                .map(|(language, patches)| {
                    (
                        Key::Owned(language),
                        Value::Object(
                            patches
                                .into_iter()
                                .map(|(path, value)| (Key::Owned(path), value))
                                .collect(),
                        ),
                    )
                })
                .collect();
            self.entries.insert(
                JSContactProperty::Localizations,
                Value::Object(localizations),
            );
        }

        let mut vcard: ImportedMap<I, B> = Map::new();
        if !self.vcard_converted_properties.is_empty() {
            let mut converted_properties =
                Map::from(Vec::with_capacity(self.vcard_converted_properties.len()));
            for (converted_to, property) in self.vcard_converted_properties {
                converted_properties.insert_unchecked(
                    Key::Owned(converted_to),
                    Value::Object(property.into_object()),
                );
            }
            vcard.insert_unchecked(
                Key::Property(JSContactProperty::ConvertedProperties),
                Value::Object(converted_properties),
            );
        }
        if !self.vcard_properties.is_empty() {
            vcard.insert_unchecked(
                Key::Property(JSContactProperty::Properties),
                Value::Array(self.vcard_properties),
            );
        }
        if !vcard.is_empty() {
            self.entries
                .insert(JSContactProperty::VCard, Value::Object(vcard));
        }

        let mut card = Value::Object(self.entries.into_map());
        patches.apply_to(&mut card);
        JSContact(card)
    }

    fn add_localization(
        &mut self,
        indexes: &mut OrderedMap<String, PositionIndex>,
        language: String,
        members: ImportedValue<I, B>,
    ) {
        let Value::Object(members) = members else {
            return;
        };
        indexes.upsert(language.clone(), PositionIndex::default, |index| {
            self.localizations.upsert(language, Vec::new, |patches| {
                for (path, value) in members.into_vec() {
                    let path = path.into_string();
                    if index.position(patches, &path).is_none() {
                        patches.push((path, value));
                    }
                }
            });
        });
    }
}
