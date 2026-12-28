/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{
    common::{
        budget::CopyBudget,
        jsprop::{
            ordered::{MEMBER_SCAN_LIMIT, PositionIndexes},
            text::PointerString,
        },
    },
    icalendar::{ICalendarParameterName, ICalendarProperty, ICalendarValue},
    jscalendar::{
        JSCalendarId, JSCalendarProperty,
        ext::JSCalendarObjectExt,
        import::{
            EntryState, ImportedMap, ImportedMember, ImportedValue, PropertyMap, RemainingValues,
            State, params::ExtractParams, participants::ParticipantExt,
        },
        uuid5,
    },
};
use jmap_tools::{Key, Map, Value};
use std::{hash::Hash, iter, mem};

const PROPERTY_MAP_CAPACITY: usize = 16;

impl<I: JSCalendarId, B: JSCalendarId> Default for PropertyMap<I, B> {
    fn default() -> Self {
        Self(Map::from(Vec::with_capacity(PROPERTY_MAP_CAPACITY)))
    }
}

impl<I: JSCalendarId, B: JSCalendarId> PropertyMap<I, B> {
    #[inline]
    pub(super) fn insert(&mut self, property: JSCalendarProperty<I>, value: ImportedValue<I, B>) {
        self.0.upsert(Key::Property(property), value);
    }

    #[inline]
    pub(super) fn object_mut(
        &mut self,
        property: JSCalendarProperty<I>,
    ) -> Option<&mut ImportedMap<I, B>> {
        self.0
            .upsert_or_get_mut(Key::Property(property), Value::new_object)
            .as_object_mut()
    }

    #[inline]
    pub(super) fn get(&self, property: JSCalendarProperty<I>) -> Option<&ImportedValue<I, B>> {
        self.0.lookup(&Key::Property(property))
    }

    #[inline]
    pub(super) fn contains(&self, property: JSCalendarProperty<I>) -> bool {
        self.0.key_position(&Key::Property(property)).is_some()
    }

    pub(super) fn retain(
        &mut self,
        mut keep: impl FnMut(&Key<'static, JSCalendarProperty<I>>) -> bool,
    ) {
        self.0.as_mut_vec().retain(|(key, _)| keep(key));
    }

    #[inline]
    pub(super) fn into_map(self) -> ImportedMap<I, B> {
        self.0
    }
}

pub(super) trait MemberId {
    fn is_member_id(&self, max_length: usize) -> bool;

    fn default_member_id(&self) -> String;
}

impl MemberId for str {
    #[inline]
    fn is_member_id(&self, max_length: usize) -> bool {
        self.len() <= max_length
    }

    #[inline]
    fn default_member_id(&self) -> String {
        uuid5(self)
    }
}

pub(super) trait IndexedMembers<I: JSCalendarId, B: JSCalendarId> {
    fn indexed_position<P: Hash + Eq>(
        &self,
        indexes: &mut PositionIndexes<P>,
        path: P,
        key: &Key<'static, JSCalendarProperty<I>>,
    ) -> Option<usize>;

    fn indexed_upsert<P: Hash + Eq>(
        &mut self,
        indexes: &mut PositionIndexes<P>,
        path: P,
        key: Key<'static, JSCalendarProperty<I>>,
        value: ImportedValue<I, B>,
    );
}

impl<I: JSCalendarId, B: JSCalendarId> IndexedMembers<I, B> for ImportedMap<I, B> {
    #[inline]
    fn indexed_position<P: Hash + Eq>(
        &self,
        indexes: &mut PositionIndexes<P>,
        path: P,
        key: &Key<'static, JSCalendarProperty<I>>,
    ) -> Option<usize> {
        if self.len() <= MEMBER_SCAN_LIMIT {
            self.key_position(key)
        } else {
            indexes.position(path, self.as_vec(), key)
        }
    }

    #[inline]
    fn indexed_upsert<P: Hash + Eq>(
        &mut self,
        indexes: &mut PositionIndexes<P>,
        path: P,
        key: Key<'static, JSCalendarProperty<I>>,
        value: ImportedValue<I, B>,
    ) {
        if self.len() <= MEMBER_SCAN_LIMIT {
            self.upsert(key, value);
        } else {
            indexes.upsert(path, self.as_mut_vec(), key, value);
        }
    }
}

impl<I: JSCalendarId, B: JSCalendarId> State<I, B> {
    pub(super) fn convert(
        &mut self,
        entry: &mut EntryState,
        property: JSCalendarProperty<I>,
        value: ImportedValue<I, B>,
    ) {
        entry.set_converted_to_property(&property);
        self.entries.insert(property, value);
    }

    pub(super) fn convert_text(
        &mut self,
        entry: &mut EntryState,
        property: JSCalendarProperty<I>,
        text: String,
    ) {
        self.convert(entry, property, Value::Str(text.into()));
    }

    pub(super) fn convert_flags(
        &mut self,
        entry: &mut EntryState,
        property: JSCalendarProperty<I>,
        first: String,
        rest: RemainingValues,
    ) {
        entry.set_converted_to_property(&property);
        self.upsert_members(
            property,
            iter::once(Key::Owned(first))
                .chain(rest.filter_map(ICalendarValue::into_text).map(Key::from))
                .map(|flag| (flag, Value::Bool(true))),
        );
    }

    pub(super) fn map_named_entry(
        &mut self,
        entry: &mut EntryState,
        extract: &[ICalendarParameterName],
        top_property_name: JSCalendarProperty<I>,
        (source, value): (JSCalendarProperty<I>, ImportedValue<I, B>),
        members: impl IntoIterator<Item = ImportedMember<I, B>>,
        default_id: Option<String>,
    ) {
        let mut parameters = mem::take(&mut self.parameters);
        let mut unique_ids = match top_property_name {
            JSCalendarProperty::Links => Some(&mut self.link_ids),
            JSCalendarProperty::VirtualLocations => Some(&mut self.virtual_location_ids),
            _ => None,
        };
        let is_participant = top_property_name == JSCalendarProperty::Participants;
        let js_id = match parameters
            .extract_params(&mut entry.entry, extract)
            .filter(|js_id| js_id.is_member_id(self.max_id_length))
        {
            Some(js_id) => js_id,
            None => {
                let js_id = default_id.unwrap_or_else(|| match &value {
                    Value::Str(text) => text.default_member_id(),
                    _ => "unknown".default_member_id(),
                });
                match &mut unique_ids {
                    Some(unique_ids) => unique_ids.unique(js_id),
                    None => js_id,
                }
            }
        };

        entry.set_converted_to(|| {
            String::from_pointer([
                top_property_name.to_string().as_ref(),
                js_id.as_str(),
                source.to_string().as_ref(),
            ])
        });

        let members = iter::once((Key::Property(source), value)).chain(members);
        let capacity = members.size_hint().1.unwrap_or_default() + parameters.len();
        let new_object = || Value::Object(Map::from(Vec::with_capacity(capacity)));
        let tag = mem::discriminant(&top_property_name);
        if let Some(objects) = self.entries.object_mut(top_property_name) {
            let position = if let Some(unique_ids) = unique_ids {
                unique_ids.position(objects, js_id, new_object)
            } else {
                let key = Key::Owned(js_id);
                objects
                    .indexed_position(&mut self.key_indexes, (tag, None), &key)
                    .unwrap_or_else(|| {
                        objects.insert_unchecked(key, new_object());
                        objects.len() - 1
                    })
            };
            if let Some(object) = objects
                .as_mut_vec()
                .get_mut(position)
                .and_then(|(_, object)| object.as_object_mut())
            {
                if entry.entry.name == ICalendarProperty::Attendee
                    && let Some(ical) = object
                        .lookup_mut(&Key::Property(JSCalendarProperty::ICalendar))
                        .and_then(Value::as_object_mut)
                    && self.attendee_components.insert(position)
                {
                    ical.remove_component_address();
                }

                let addresses = self
                    .participants_by_address
                    .as_mut()
                    .filter(|addresses| is_participant && position < addresses.indexed);
                let old_address = addresses
                    .as_ref()
                    .and_then(|addresses| addresses.entry(object, position));

                for (key, value) in members.chain(parameters.as_mut_vec().drain(..)) {
                    match (object.lookup_mut(&key), value) {
                        (Some(Value::Object(current)), Value::Object(value)) => {
                            let set_tag = match &key {
                                Key::Property(property) => mem::discriminant(property),
                                Key::Borrowed(_) | Key::Owned(_) => tag,
                            };
                            let path = (tag, Some((position, set_tag)));
                            for (key, value) in value.into_vec() {
                                current.indexed_upsert(&mut self.key_indexes, path, key, value);
                            }
                        }
                        (Some(current), value) => *current = value,
                        (None, value) => object.insert_unchecked(key, value),
                    }
                }

                if let Some(addresses) = addresses {
                    addresses.replace(old_address, addresses.entry(object, position));
                }
            }
        }
        parameters.as_mut_vec().clear();
        self.parameters = parameters;
    }

    pub(super) fn upsert_member(
        &mut self,
        property: JSCalendarProperty<I>,
        key: Key<'static, JSCalendarProperty<I>>,
        value: ImportedValue<I, B>,
    ) {
        self.upsert_members(property, [(key, value)]);
    }

    pub(super) fn upsert_members(
        &mut self,
        property: JSCalendarProperty<I>,
        members: impl IntoIterator<Item = ImportedMember<I, B>>,
    ) {
        let path = (mem::discriminant(&property), None);
        if let Some(current) = self.entries.object_mut(property) {
            for (key, value) in members {
                current.indexed_upsert(&mut self.key_indexes, path, key, value);
            }
        }
    }

    pub(super) fn insert_component(
        &mut self,
        property: JSCalendarProperty<I>,
        mut component: Self,
        copy_budget: &mut CopyBudget,
    ) {
        let path = (mem::discriminant(&property), None);
        let jsid = component.jsid.take();
        let component = component.into_object(copy_budget);
        if let Some(components) = self.entries.object_mut(property) {
            let number = components.len() + 1;
            let mut key = Key::Owned(jsid.unwrap_or_else(|| format!("k{number}")));
            while components
                .indexed_position(&mut self.key_indexes, path, &key)
                .is_some()
            {
                key = Key::Owned(format!("{}-{number}", key.to_string()));
            }
            components.insert_unchecked(key, component);
        }
    }
}
