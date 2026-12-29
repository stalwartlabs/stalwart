/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{
    common::{
        format::AsciiPush,
        jsprop::{
            ordered::{MEMBER_SCAN_LIMIT, PositionIndexes},
            text::AsciiString,
        },
    },
    jscontact::{
        JSContactId, JSContactKind, JSContactProperty, JSContactValue,
        import::{
            ImportedMap, ImportedValue, IndexedList, NamedKeys, NextPlaces, PropIdKey, PropIds,
            State, named::NamedProperty,
        },
    },
    vcard::{VCardEntry, VCardParameterName, VCardProperty},
};
use jmap_tools::{Key, Value};
use std::mem;

const NUMBERED_KEY_CAPACITY: usize = 8;

impl AsciiString {
    fn numbered(mut self, prefix: u8, number: u64) -> String {
        let _ = self.push_byte(prefix).and_then(|()| self.push_u64(number));
        self.into_string()
    }
}

impl<I: JSContactId> Default for NamedKeys<I> {
    fn default() -> Self {
        Self {
            indexes: PositionIndexes::default(),
            has_explicit: false,
        }
    }
}

impl<I: JSContactId> NamedKeys<I> {
    pub(super) fn next_key<B: JSContactId>(
        &mut self,
        property: &JSContactProperty<I>,
        members: &ImportedMap<I, B>,
        key: Option<String>,
    ) -> String {
        self.has_explicit |= key.is_some();
        let number = members.len() as u64 + 1;
        let mut key = key.unwrap_or_else(|| {
            AsciiString::with_capacity(NUMBERED_KEY_CAPACITY).numbered(b'k', number)
        });
        while self.has_explicit && self.position(property, members, &key).is_some() {
            key = AsciiString::from(key).numbered(b'-', number);
        }
        key
    }

    #[inline]
    pub(super) fn position<B: JSContactId>(
        &mut self,
        property: &JSContactProperty<I>,
        members: &ImportedMap<I, B>,
        key: &str,
    ) -> Option<usize> {
        self.indexes.position(
            IndexedList::Members(mem::discriminant(property)),
            members.as_vec(),
            &Key::Borrowed(key),
        )
    }

    #[inline]
    pub(super) fn insert<B: JSContactId>(
        &mut self,
        property: &JSContactProperty<I>,
        members: &mut ImportedMap<I, B>,
        key: Key<'static, JSContactProperty<I>>,
        value: ImportedValue<I, B>,
    ) {
        if members.len() <= MEMBER_SCAN_LIMIT {
            members.insert(key, value);
        } else {
            self.indexes.upsert(
                IndexedList::Members(mem::discriminant(property)),
                members.as_mut_vec(),
                key,
                value,
            );
        }
    }
}

impl NextPlaces {
    pub(super) fn find<I: JSContactId, B: JSContactId>(
        &mut self,
        anniversaries: &ImportedMap<I, B>,
        kind: JSContactKind,
    ) -> Option<usize> {
        let next = match kind {
            JSContactKind::Birth => &mut self.birth,
            _ => &mut self.death,
        };
        let kind = Value::Element(JSContactValue::Kind(kind));
        let found = anniversaries
            .as_vec()
            .iter()
            .enumerate()
            .skip(*next)
            .find(|(_, (_, value))| {
                value.as_object().is_some_and(|anniversary| {
                    anniversary.iter().any(|(key, value)| {
                        key == &Key::Property(JSContactProperty::Kind) && value == &kind
                    }) && !anniversary.contains_key(&Key::Property(JSContactProperty::Place))
                })
            })
            .map(|(position, _)| position);
        *next = found.map_or(anniversaries.len(), |position| position + 1);
        found
    }
}

impl<I: JSContactId> PropIds<I> {
    pub(super) fn new(is_enabled: bool, entries: &[VCardEntry]) -> Self {
        Self {
            keys: if is_enabled {
                Vec::with_capacity(
                    entries
                        .iter()
                        .filter(|entry| {
                            matches!(
                                entry.name,
                                VCardProperty::Adr
                                    | VCardProperty::Birthplace
                                    | VCardProperty::Deathplace
                            ) || NamedProperty::<I>::of(&entry.name).is_some()
                        })
                        .count(),
                )
            } else {
                Vec::new()
            },
            is_enabled,
        }
    }

    pub(super) fn track(
        &mut self,
        entry: &VCardEntry,
        prop_js: JSContactProperty<I>,
        alt_id: Option<String>,
        prop_id: &str,
        is_own_id: bool,
    ) {
        if self.is_enabled {
            self.keys.push(PropIdKey {
                prop_id: prop_id.to_string(),
                prop_js,
                prop: entry.name.clone(),
                group: entry.group.clone(),
                alt_id,
                is_own_id,
            });
        }
    }
}

impl<I, B> State<I, B>
where
    I: JSContactId,
    B: JSContactId,
{
    pub(super) fn find_prop_key(
        &mut self,
        prop: &VCardProperty,
        group: Option<&str>,
        alt_id: Option<&str>,
    ) -> Option<&PropIdKey<I>> {
        let keys = &self.prop_ids.keys;
        self.named_keys
            .indexes
            .position_by(
                IndexedList::PropIdsByEntry,
                keys,
                (prop, group, alt_id),
                |p| (&p.prop, p.group.as_deref(), p.alt_id.as_deref()),
            )
            .and_then(|position| keys.get(position))
    }

    pub(super) fn find_entry_by_group(&mut self, group: Option<&str>) -> Option<&PropIdKey<I>> {
        let keys = &self.prop_ids.keys;
        self.named_keys
            .indexes
            .position_by(IndexedList::PropIdsByGroup, keys, group, |p| {
                p.group.as_deref()
            })
            .and_then(|position| keys.get(position))
    }

    pub(super) fn has_prop_id(&mut self, prop: &VCardProperty, prop_id: &str) -> bool {
        self.find_prop_id(prop, prop_id).is_some()
    }

    pub(super) fn has_own_prop_id(&mut self, prop: &VCardProperty, prop_id: &str) -> bool {
        self.find_prop_id(prop, prop_id)
            .is_some_and(|key| key.is_own_id)
    }

    fn find_prop_id(&mut self, prop: &VCardProperty, prop_id: &str) -> Option<&PropIdKey<I>> {
        let keys = &self.prop_ids.keys;
        self.named_keys
            .indexes
            .position_by(IndexedList::PropIdsById, keys, (prop, prop_id), |p| {
                (&p.prop, p.prop_id.as_str())
            })
            .and_then(|position| keys.get(position))
    }
}

impl VCardEntry {
    pub(super) fn looks_up_prop_ids(&self) -> bool {
        match &self.name {
            VCardProperty::Birthplace
            | VCardProperty::Deathplace
            | VCardProperty::Role
            | VCardProperty::Tz
            | VCardProperty::Geo => true,
            VCardProperty::Other(name)
                if self.group.is_some() && name.eq_ignore_ascii_case("X-ABLabel") =>
            {
                true
            }
            _ => self
                .params
                .iter()
                .any(|param| param.name == VCardParameterName::Language),
        }
    }
}

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../../../stalwart-tests/unit/calcard/src/jscontact/import/keys/tests.rs"]
mod tests;
