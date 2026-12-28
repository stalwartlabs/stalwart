/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{
    common::jsprop::text::PointerString,
    jscontact::{
        JSContactId, JSContactKind, JSContactProperty, JSContactValue,
        import::{EntryState, ExtractedParams, State},
    },
    vcard::{VCardParameter, VCardParameterName, VCardProperty, VCardValue, VCardValueType},
};
use jmap_tools::{Key, Map, Property, Value};

impl<I, B> State<I, B>
where
    I: JSContactId,
    B: JSContactId,
{
    pub(super) fn import_place(&mut self, entry: &mut EntryState) {
        let is_geo = matches!(
            entry.entry.values.first(),
            Some(VCardValue::Text(uri)) if uri.starts_with("geo:")
        );
        if !is_geo && entry.entry.is_type(&VCardValueType::Uri) {
            return;
        }
        let Some(text) = entry.take_text() else {
            return;
        };

        let mut params = ExtractedParams::default();
        params.extract(
            &mut entry.entry,
            &[VCardParameterName::Language, VCardParameterName::PropId],
            self.default_language.as_deref(),
        );
        let prop_id = params.prop_id.take();
        let alt_id = params.alt_id.take();
        let language = params.language.take();

        let (kind, date) = if entry.entry.name == VCardProperty::Birthplace {
            (JSContactKind::Birth, VCardProperty::Bday)
        } else {
            (JSContactKind::Death, VCardProperty::Deathdate)
        };
        let anniversary_id = self
            .find_patched_id(
                if language.is_some() {
                    &entry.entry.name
                } else {
                    &date
                },
                &entry.entry,
                prop_id.as_deref(),
                alt_id.as_deref(),
            )
            .map(str::to_string);

        if let Some(language) = language {
            if let Some(anniversary_id) = &anniversary_id {
                let path = String::from_pointer([
                    JSContactProperty::Anniversaries::<I>.to_cow().as_ref(),
                    anniversary_id.as_str(),
                    JSContactProperty::Place::<I>.to_cow().as_ref(),
                    JSContactProperty::Full::<I>.to_cow().as_ref(),
                ]);
                entry.set_converted_to_localization::<I>(&language, &path);
                self.localizations
                    .upsert(language, Vec::new, |patches| patches.push((path, text)));
                return;
            }
            entry.entry.params.push(VCardParameter::language(language));
        }

        let member = if is_geo {
            JSContactProperty::Coordinates
        } else {
            JSContactProperty::Full
        };
        let place = Value::Object(Map::from(vec![(Key::Property(member.clone()), text)]));
        let anniversaries = self
            .entries
            .get_mut_object_or_insert(JSContactProperty::Anniversaries);
        let position = anniversary_id
            .as_deref()
            .and_then(|anniversary_id| {
                self.named_keys.position(
                    &JSContactProperty::Anniversaries,
                    anniversaries,
                    anniversary_id,
                )
            })
            .or_else(|| self.next_places.find(anniversaries, kind));

        let anniversary_id = if let Some((key, Value::Object(anniversary))) =
            position.and_then(|position| anniversaries.as_mut_vec().get_mut(position))
        {
            anniversary.insert(Key::Property(JSContactProperty::Place), place);
            key.to_string().into_owned()
        } else {
            let key =
                self.named_keys
                    .next_key(&JSContactProperty::Anniversaries, anniversaries, prop_id);
            anniversaries.insert_unchecked(
                Key::Owned(key.clone()),
                Value::Object(Map::from(vec![
                    (
                        Key::Property(JSContactProperty::Kind),
                        Value::Element(JSContactValue::Kind(kind)),
                    ),
                    (Key::Property(JSContactProperty::Place), place),
                ])),
            );
            key
        };

        entry.set_converted_to_member(
            &JSContactProperty::<I>::Anniversaries,
            &anniversary_id,
            &[JSContactProperty::Place, member],
        );
        self.prop_ids.track(
            &entry.entry,
            JSContactProperty::Anniversaries,
            alt_id,
            &anniversary_id,
            false,
        );
    }
}
