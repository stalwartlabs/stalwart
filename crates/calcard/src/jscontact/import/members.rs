/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{
    common::jsprop::{JSPropPointer, ordered::PositionIndex},
    jscontact::{
        JSContactId, JSContactProperty,
        import::{EntryState, ExtractedParams, ImportedMember, ImportedValue, State},
    },
    vcard::{VCardParameter, VCardParameterName, VCardParameterValue, VCardValue},
};
use jmap_tools::{JsonPointer, Key, Map, Value};
use std::slice;

impl EntryState {
    pub(super) fn organization_units<I: JSContactId, B: JSContactId>(
        &self,
    ) -> Option<ImportedMember<I, B>> {
        let units = self
            .entry
            .values
            .iter()
            .filter_map(VCardValue::as_text)
            .skip(1)
            .map(|unit| {
                Value::Object(Map::from(vec![(
                    Key::Property(JSContactProperty::Name),
                    Value::Str(unit.to_string().into()),
                )]))
            })
            .collect::<Vec<_>>();
        (!units.is_empty())
            .then_some((Key::Property(JSContactProperty::Units), Value::Array(units)))
    }
}

impl<I, B> State<I, B>
where
    I: JSContactId,
    B: JSContactId,
{
    pub(super) fn import_root(
        &mut self,
        entry: &mut EntryState,
        property: JSContactProperty<I>,
        value: impl FnOnce(&mut EntryState) -> Option<ImportedValue<I, B>>,
    ) {
        if !self.entries.contains(&property)
            && let Some(value) = value(entry)
        {
            entry.set_converted_to_path(slice::from_ref(&property));
            self.entries.insert(property, value);
        }
    }

    pub(super) fn import_gram_gender(&mut self, entry: &mut EntryState) {
        if !self.has_gram_gender
            && let Some(gram_gender) = entry.take_gram_gender()
        {
            ExtractedParams::default().extract(
                &mut entry.entry,
                &[],
                self.default_language.as_deref(),
            );
            self.entries
                .get_mut_object_or_insert(JSContactProperty::SpeakToAs)
                .insert(JSContactProperty::GrammaticalGender, gram_gender);
            self.has_gram_gender = true;
            entry.set_converted_to_path(&[
                JSContactProperty::<I>::SpeakToAs,
                JSContactProperty::GrammaticalGender,
            ]);
        }
    }

    pub(super) fn import_keys(&mut self, entry: &mut EntryState, property: JSContactProperty<I>) {
        entry.set_converted_to_path(slice::from_ref(&property));
        let keys = self.entries.get_mut_object_or_insert(property.clone());
        for key in entry
            .entry
            .values
            .drain(..)
            .filter_map(VCardValue::into_text)
        {
            self.named_keys
                .insert(&property, keys, Key::from(key), Value::Bool(true));
        }
    }

    pub(super) fn import_related(&mut self, entry: &mut EntryState) {
        let Some(uid) = entry.take_string() else {
            return;
        };
        let mut params = ExtractedParams::default();
        params.extract(
            &mut entry.entry,
            &[VCardParameterName::Type],
            self.default_language.as_deref(),
        );
        entry.set_converted_to_member(&JSContactProperty::<I>::RelatedTo, &uid, &[]);

        let mut relation = Map::new();
        let mut relation_index = PositionIndex::default();
        for typ in params.types {
            relation_index.upsert(
                relation.as_mut_vec(),
                Key::Owned(typ.into_string().to_ascii_lowercase()),
                Value::Bool(true),
            );
        }
        let related = self
            .entries
            .get_mut_object_or_insert(JSContactProperty::RelatedTo);
        self.named_keys.insert(
            &JSContactProperty::RelatedTo,
            related,
            Key::from(uid),
            Value::Object(Map::from(vec![(
                Key::Property(JSContactProperty::Relation),
                Value::Object(relation),
            )])),
        );
    }

    pub(super) fn import_label(&mut self, entry: &mut EntryState) {
        let Some(labelled) = self.find_entry_by_group(entry.entry.group.as_deref()) else {
            return;
        };
        let prop_id = labelled.prop_id.clone();
        let collection = labelled.prop_js.clone();

        if let Some(objects) = self
            .entries
            .get_mut(&collection)
            .and_then(Value::as_object_mut)
            && let Some(position) = self.named_keys.position(&collection, objects, &prop_id)
            && let Some(object) = objects
                .as_mut_vec()
                .get_mut(position)
                .and_then(|(_, object)| object.as_object_mut())
                .filter(|object| !object.contains_key(&Key::Property(JSContactProperty::Label)))
            && let Some(label) = entry.take_text()
        {
            object.insert_unchecked(Key::Property(JSContactProperty::Label), label);
            entry.set_map_name();
            entry.set_converted_to_member(&collection, &prop_id, &[JSContactProperty::Label]);
        }
    }

    pub(super) fn import_jsprop(&mut self, entry: &EntryState) -> bool {
        let Some(VCardParameter {
            name: VCardParameterName::Jsptr,
            value: VCardParameterValue::Text(pointer),
        }) = entry.entry.params.first()
        else {
            return false;
        };
        let pointer = JsonPointer::<JSContactProperty<I>>::parse(pointer);
        if JSContactProperty::is_metadata_pointer(&pointer) {
            return true;
        }
        let Some(VCardValue::Text(text)) = entry.entry.values.first() else {
            return false;
        };
        let Some(patch) = pointer.parse_jsprop_value(text) else {
            return false;
        };
        self.patch_objects.push((pointer, patch));
        true
    }
}
