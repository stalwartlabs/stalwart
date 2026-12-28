/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::{Inherited, JSCalendarMap, JSCalendarObject};
use crate::{
    common::{
        IanaParse,
        jsprop::ordered::{MEMBER_SCAN_LIMIT, PositionIndex},
    },
    icalendar::ICalendarProperty,
    jscalendar::{
        JSCalendarId, JSCalendarProperty,
        ext::{JSCalendarKeyExt, JSCalendarObjectExt},
    },
};
use ahash::AHashMap;
use jmap_tools::{JsonPointer, JsonPointerItem, Key, Value};
use memchr::memchr2;

pub(super) const NULL_COST: usize = 64;

pub(super) trait OverrideKeyExt {
    fn is_named(&self) -> bool;
    fn text_len(&self) -> usize;
    fn null_size(&self, prefix_len: usize) -> usize;
    fn into_patch_key(self) -> Self;
}

pub(super) trait OverrideMapExt<'x, I: JSCalendarId, B: JSCalendarId>: Sized {
    fn indexed_position(
        &self,
        index: &mut PositionIndex,
        key: &Key<'x, JSCalendarProperty<I>>,
    ) -> Option<usize>;
    fn indexed_lookup(
        &self,
        index: &mut PositionIndex,
        key: &Key<'x, JSCalendarProperty<I>>,
    ) -> Option<&JSCalendarObject<'x, I, B>>;
    fn missing_keys(&self, current: &Self) -> Vec<&Key<'x, JSCalendarProperty<I>>>;
    fn same_members(&self, other: &JSCalendarMap<'_, I, B>) -> bool;
    fn is_boolean_set(&self) -> bool;
    fn written_size(&self, member_cost: usize) -> usize;
    fn converted_properties(&self) -> Option<&Self>;
    fn same_ical_contents(&self, ical: Option<&Self>) -> bool;
    fn instance_ical(&self) -> Option<Self>;
    fn remove_series_ical(&mut self);
    fn retain_ical_contents(&mut self) -> bool;
}

pub(super) trait OverrideValueExt<I: JSCalendarId, B: JSCalendarId> {
    fn same_value(&self, other: &JSCalendarObject<'_, I, B>) -> bool;
    fn text_size(&self) -> usize;
    fn written_size(&self, member_cost: usize) -> usize;
    fn is_series_ical_property(&self) -> bool;
    fn is_empty_ical_member(&self, key: &Key<'_, JSCalendarProperty<I>>) -> bool;
}

impl Inherited {
    #[inline(always)]
    pub(super) fn is_missing<I: JSCalendarId, B: JSCalendarId>(
        self,
        instance: &JSCalendarMap<'static, I, B>,
        index: &mut PositionIndex,
        key: &Key<'static, JSCalendarProperty<I>>,
    ) -> bool {
        !key.is_ignored_override_key()
            && !matches!(
                key,
                Key::Property(JSCalendarProperty::Start | JSCalendarProperty::ICalendar)
            )
            && !self.covers_key(key)
            && instance.indexed_position(index, key).is_none()
    }
}

impl<I: JSCalendarId> OverrideKeyExt for Key<'_, JSCalendarProperty<I>> {
    fn is_named(&self) -> bool {
        matches!(self, Key::Property(property) if !property.has_data())
    }

    fn text_len(&self) -> usize {
        self.to_string().len()
    }

    fn null_size(&self, prefix_len: usize) -> usize {
        NULL_COST + prefix_len + self.text_len()
    }

    fn into_patch_key(self) -> Self {
        let name = match &self {
            Key::Property(property) if !matches!(property, JSCalendarProperty::Pointer(_)) => {
                return self;
            }
            key => key.to_string(),
        };
        if memchr2(b'/', b'~', name.as_bytes()).is_none() {
            return self;
        }
        Key::Property(JSCalendarProperty::Pointer(JsonPointer::new(vec![
            JsonPointerItem::Key(Key::Owned(name.into_owned())),
        ])))
    }
}

impl<'x, I: JSCalendarId, B: JSCalendarId> OverrideMapExt<'x, I, B> for JSCalendarMap<'x, I, B> {
    fn indexed_position(
        &self,
        index: &mut PositionIndex,
        key: &Key<'x, JSCalendarProperty<I>>,
    ) -> Option<usize> {
        if self.len() <= MEMBER_SCAN_LIMIT {
            self.key_position(key)
        } else {
            index.position(self.as_vec(), key)
        }
    }

    fn indexed_lookup(
        &self,
        index: &mut PositionIndex,
        key: &Key<'x, JSCalendarProperty<I>>,
    ) -> Option<&JSCalendarObject<'x, I, B>> {
        self.indexed_position(index, key)
            .and_then(|position| self.as_vec().get(position))
            .map(|(_, value)| value)
    }

    fn missing_keys(&self, current: &Self) -> Vec<&Key<'x, JSCalendarProperty<I>>> {
        let mut index = PositionIndex::default();
        self.keys()
            .filter(|key| current.indexed_position(&mut index, key).is_none())
            .collect()
    }

    fn same_members(&self, other: &JSCalendarMap<'_, I, B>) -> bool {
        if self.len() != other.len() {
            return false;
        }
        for (pos, ((key, value), (other_key, other_value))) in
            self.iter().zip(other.iter()).enumerate()
        {
            if !key.same_key(other_key) {
                let index = other
                    .iter()
                    .skip(pos)
                    .map(|(key, value)| (key.to_string(), value))
                    .collect::<AHashMap<_, _>>();
                return index.len() == self.len() - pos
                    && self.iter().skip(pos).all(|(key, value)| {
                        index
                            .get(key.to_string().as_ref())
                            .is_some_and(|other_value| value.same_value(other_value))
                    });
            } else if !value.same_value(other_value) {
                return false;
            }
        }
        true
    }

    fn is_boolean_set(&self) -> bool {
        self.values().all(|value| matches!(value, Value::Bool(_)))
    }

    fn written_size(&self, member_cost: usize) -> usize {
        self.iter()
            .map(|(key, value)| member_cost + key.text_len() + value.written_size(member_cost))
            .sum()
    }

    fn converted_properties(&self) -> Option<&Self> {
        self.lookup(&Key::Property(JSCalendarProperty::ConvertedProperties))
            .and_then(Value::as_object)
    }

    fn same_ical_contents(&self, ical: Option<&Self>) -> bool {
        let is_compared = |key: &Key<'_, JSCalendarProperty<I>>| {
            !matches!(key, Key::Property(JSCalendarProperty::ConvertedProperties))
        };
        let mut contents = 0;
        let mut index = PositionIndex::default();
        ical.is_none_or(|ical| {
            ical.iter()
                .filter(|(key, value)| is_compared(key) && !value.is_empty_ical_member(key))
                .all(|(key, value)| {
                    contents +=
                        usize::from(!matches!(key, Key::Property(JSCalendarProperty::Name)));
                    self.indexed_lookup(&mut index, key)
                        .is_some_and(|base| base.same_value(value))
                })
        }) && contents
            == self
                .keys()
                .filter(|key| {
                    is_compared(key) && !matches!(key, Key::Property(JSCalendarProperty::Name))
                })
                .count()
    }

    fn instance_ical(&self) -> Option<Self> {
        let mut ical = self.clone();
        ical.remove_series_ical();
        ical.retain_ical_contents().then_some(ical)
    }

    fn remove_series_ical(&mut self) {
        for (key, value) in self.as_mut_vec() {
            match (key, value) {
                (Key::Property(JSCalendarProperty::ConvertedProperties), Value::Object(props)) => {
                    props
                        .as_mut_vec()
                        .retain(|(key, _)| !key.is_series_converted_property());
                }
                (Key::Property(JSCalendarProperty::Properties), Value::Array(props)) => {
                    props.retain(|property| !property.is_series_ical_property());
                }
                _ => {}
            }
        }
    }

    fn retain_ical_contents(&mut self) -> bool {
        let mut has_contents = false;
        self.as_mut_vec().retain(|(key, value)| {
            if matches!(key, Key::Property(JSCalendarProperty::Name)) {
                return true;
            }
            let keep = !value.is_empty_ical_member(key);
            has_contents |= keep;
            keep
        });
        has_contents
    }
}

impl<I: JSCalendarId, B: JSCalendarId> OverrideValueExt<I, B> for JSCalendarObject<'_, I, B> {
    fn same_value(&self, other: &JSCalendarObject<'_, I, B>) -> bool {
        match (self, other) {
            (Value::Object(members), Value::Object(other)) => members.same_members(other),
            (Value::Array(items), Value::Array(other)) => {
                items.len() == other.len()
                    && items
                        .iter()
                        .zip(other)
                        .all(|(item, other)| item.same_value(other))
            }
            _ => self == other,
        }
    }

    fn text_size(&self) -> usize {
        match self {
            Value::Str(text) => text.len(),
            Value::Array(values) => values.iter().map(Self::text_size).sum(),
            Value::Object(members) => members.values().map(Self::text_size).sum(),
            Value::Null | Value::Bool(_) | Value::Number(_) | Value::Element(_) => 0,
        }
    }

    fn written_size(&self, member_cost: usize) -> usize {
        match self {
            Value::Str(text) => text.len(),
            Value::Array(values) => values
                .iter()
                .map(|value| member_cost + value.written_size(member_cost))
                .sum(),
            Value::Object(members) => members.written_size(member_cost),
            Value::Null | Value::Bool(_) | Value::Number(_) | Value::Element(_) => 0,
        }
    }

    fn is_series_ical_property(&self) -> bool {
        self.as_array()
            .and_then(|items| items.first())
            .and_then(Value::as_str)
            .is_some_and(|name| {
                matches!(
                    ICalendarProperty::parse(name.as_bytes()),
                    Some(
                        ICalendarProperty::Rrule
                            | ICalendarProperty::Rdate
                            | ICalendarProperty::Exdate
                            | ICalendarProperty::Exrule
                            | ICalendarProperty::RecurrenceId
                    )
                )
            })
    }

    fn is_empty_ical_member(&self, key: &Key<'_, JSCalendarProperty<I>>) -> bool {
        match (key, self) {
            (Key::Property(JSCalendarProperty::ConvertedProperties), Value::Object(props)) => {
                props.is_empty()
            }
            (Key::Property(JSCalendarProperty::Properties), Value::Array(props)) => {
                props.is_empty()
            }
            _ => false,
        }
    }
}
