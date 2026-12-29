/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::{
    EventKey, LosslessChanges, LosslessPointer, part::EventPart, required::RequiredProperties,
};
use crate::calendar_event::{EventMap, EventValue};
use calcard::jscalendar::JSCalendarProperty;
use jmap_proto::error::set::SetError;
use jmap_tools::{JsonPointerHandler, JsonPointerItem, Key, Map, Value};
use types::id::Id;

type EventMember<'x> = (EventKey<'x>, EventValue<'x>);

pub(in crate::calendar_event) trait LosslessOccurrence<'x>:
    Sized
{
    fn occurrence(
        &self,
        recurrence_id: &EventKey<'_>,
        is_used: impl Fn(&EventKey<'_>) -> bool,
    ) -> Self;

    fn assert_lossless_occurrence(
        &self,
        recurrence_id: &EventKey<'_>,
        patch: &[EventMember<'x>],
    ) -> Result<(), SetError<JSCalendarProperty<Id>>>;

    fn with_lossless_patch(
        self,
        patch: Vec<EventMember<'x>>,
    ) -> Result<EventValue<'x>, SetError<JSCalendarProperty<Id>>>;
}

impl<'x> LosslessOccurrence<'x> for EventMap<'x> {
    fn occurrence(
        &self,
        recurrence_id: &EventKey<'_>,
        is_used: impl Fn(&EventKey<'_>) -> bool,
    ) -> Self {
        let mut occurrence = Value::Object(Map::from(
            self.iter()
                .filter(|(key, _)| {
                    !matches!(
                        key,
                        Key::Property(
                            JSCalendarProperty::RecurrenceOverrides
                                | JSCalendarProperty::RecurrenceRule
                        )
                    ) && is_used(key)
                })
                .map(|(key, value)| (key.clone(), value.clone()))
                .collect::<Vec<_>>(),
        ));
        let patch = self
            .get(&Key::Property(JSCalendarProperty::RecurrenceOverrides))
            .and_then(|overrides| overrides.as_object_and_get(recurrence_id))
            .and_then(Value::as_object);
        for (key, value) in patch
            .into_iter()
            .flat_map(|patch| patch.iter())
            .filter(|(key, _)| key.member().is_some_and(&is_used))
        {
            if let Key::Property(JSCalendarProperty::Pointer(pointer)) = key {
                occurrence.patch_jptr(pointer.iter(), value.clone());
            } else if let Value::Object(occurrence) = &mut occurrence {
                if value.is_null() {
                    occurrence.remove(key);
                } else {
                    occurrence.insert(key.clone(), value.clone());
                }
            }
        }
        occurrence.into_object().unwrap_or_default()
    }

    fn assert_lossless_occurrence(
        &self,
        recurrence_id: &EventKey<'_>,
        patch: &[EventMember<'x>],
    ) -> Result<(), SetError<JSCalendarProperty<Id>>> {
        let patch = patch
            .iter()
            .filter(|(key, _)| key.can_lose_values())
            .cloned()
            .collect::<Vec<_>>();
        if patch.is_empty() {
            return Ok(());
        }
        let mut patched = Vec::new();
        for member in patch.iter().filter_map(|(key, _)| key.member()) {
            if !patched.contains(&member) {
                patched.push(member);
            }
        }
        self.occurrence(recurrence_id, |member| {
            member.is_always_checked() || patched.contains(&member)
        })
        .with_lossless_patch(patch)
        .map(|_| ())
    }

    fn with_lossless_patch(
        mut self,
        patch: Vec<EventMember<'x>>,
    ) -> Result<EventValue<'x>, SetError<JSCalendarProperty<Id>>> {
        let missing_properties = self.missing_properties();
        let mut has_main_location = false;
        let mut pointers = Vec::new();
        for (key, value) in patch {
            match key {
                Key::Property(JSCalendarProperty::Pointer(pointer)) => {
                    pointers.push((pointer, value));
                }
                key if value.is_null() => {
                    self.remove(&key);
                }
                key => {
                    if let Key::Property(property) = &key {
                        self.assert_lossless(property, &value)?;
                        has_main_location |= *property == JSCalendarProperty::MainLocationId;
                    }
                    self.insert(key, value);
                }
            }
        }

        let mut occurrence = Value::Object(self);
        let mut lossless_pointers = Vec::new();
        for (pointer, value) in pointers {
            let is_lossless = pointer.is_lossless_in(&occurrence);
            if !occurrence.patch_jptr(pointer.iter(), value) {
                return Err(SetError::invalid_patch()
                    .with_property(JSCalendarProperty::Pointer(pointer))
                    .with_description("Patch operation failed."));
            }
            if is_lossless {
                lossless_pointers.push(pointer);
            }
        }
        for pointer in lossless_pointers {
            pointer.assert_lossless_in(&occurrence)?;
        }
        if let Some(patched) = occurrence.as_object() {
            patched.assert_required_properties(missing_properties)?;
            if has_main_location {
                patched.assert_main_location()?;
            }
        }
        Ok(occurrence)
    }
}

trait LossyKey {
    fn member(&self) -> Option<&EventKey<'_>>;

    fn can_lose_values(&self) -> bool;

    fn is_always_checked(&self) -> bool;
}

impl LossyKey for EventKey<'_> {
    fn member(&self) -> Option<&EventKey<'_>> {
        match self {
            Key::Property(JSCalendarProperty::Pointer(pointer)) => match pointer.first() {
                Some(JsonPointerItem::Key(key)) => Some(key),
                _ => None,
            },
            key => Some(key),
        }
    }

    fn can_lose_values(&self) -> bool {
        match self.member() {
            Some(Key::Property(JSCalendarProperty::TimeZone | JSCalendarProperty::EndTimeZone)) => {
                true
            }
            Some(Key::Property(property)) => EventPart::Event.property(property).is_some(),
            _ => false,
        }
    }

    fn is_always_checked(&self) -> bool {
        matches!(
            self,
            Key::Property(
                JSCalendarProperty::Type
                    | JSCalendarProperty::Start
                    | JSCalendarProperty::TimeZone
                    | JSCalendarProperty::EndTimeZone
                    | JSCalendarProperty::Locations
            )
        )
    }
}
