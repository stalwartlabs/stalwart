/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use calcard::{
    common::timezone::Tz,
    icalendar::{
        ArchivedICalendar, ArchivedICalendarComponent, ICalendar, ICalendarComponent,
        object::ObjectKind,
    },
    jscalendar::{JSCalendar, JSCalendarProperty, JSCalendarType, JSCalendarValue},
};
use groupware::calendar::expand::{ComponentRecurrenceId, RecurrenceKey};
use jmap_tools::{Key, Map, Value};
use types::{blob::BlobId, id::Id};

pub mod copy;
pub(crate) mod error;
pub mod get;
pub mod hidden;
mod lossless;
mod occurrence;
pub mod parse;
pub mod privacy;
pub mod query;
pub mod server_set;
pub mod set;
mod source;
mod uid;
pub mod validate;

pub use self::uid::UidIndex;

pub(super) type EventMap<'x> = Map<'x, JSCalendarProperty<Id>, JSCalendarValue<Id, BlobId>>;
pub(super) type EventValue<'x> = Value<'x, JSCalendarProperty<Id>, JSCalendarValue<Id, BlobId>>;

pub trait CalendarSyntheticId {
    fn new(key: RecurrenceKey, document_id: u32) -> Self;

    fn is_synthetic(&self) -> bool;

    fn recurrence_key(&self) -> Option<RecurrenceKey>;
}

impl CalendarSyntheticId for Id {
    fn new(key: RecurrenceKey, document_id: u32) -> Id {
        Id::from_parts(key.prefix(), document_id)
    }

    fn recurrence_key(&self) -> Option<RecurrenceKey> {
        RecurrenceKey::from_prefix(self.prefix_id())
    }

    fn is_synthetic(&self) -> bool {
        self.prefix_id() != 0
    }
}

pub(super) trait JSCalendarEntries<'x> {
    fn new_event() -> Self;

    fn first_entry(&self) -> Option<&EventMap<'x>>;

    fn first_entry_mut(&mut self) -> Option<&mut EventValue<'x>>;

    fn entries(&self) -> &[EventValue<'x>];

    fn entries_mut(&mut self) -> &mut [EventValue<'x>];

    fn retain_entries(&mut self, keep: impl FnMut(&mut EventValue<'x>) -> bool);
}

impl<'x> JSCalendarEntries<'x> for JSCalendar<'x, Id, BlobId> {
    fn new_event() -> Self {
        JSCalendar(Value::Object(Map::from(vec![
            (
                Key::Property(JSCalendarProperty::Type),
                Value::Element(JSCalendarValue::Type(JSCalendarType::Group)),
            ),
            (
                Key::Property(JSCalendarProperty::Entries),
                Value::Array(vec![Value::Object(Map::new())]),
            ),
        ])))
    }

    fn first_entry(&self) -> Option<&EventMap<'x>> {
        self.entries().first().and_then(Value::as_object)
    }

    fn first_entry_mut(&mut self) -> Option<&mut EventValue<'x>> {
        self.entries_mut()
            .first_mut()
            .filter(|entry| entry.as_object().is_some())
    }

    fn entries(&self) -> &[EventValue<'x>] {
        self.0
            .as_object_and_get(&Key::Property(JSCalendarProperty::Entries))
            .and_then(Value::as_array)
            .unwrap_or_default()
    }

    fn entries_mut(&mut self) -> &mut [EventValue<'x>] {
        self.0
            .as_object_mut()
            .and_then(|group| group.get_mut(&Key::Property(JSCalendarProperty::Entries)))
            .and_then(Value::as_array_mut)
            .map_or(&mut [], Vec::as_mut_slice)
    }

    fn retain_entries(&mut self, keep: impl FnMut(&mut EventValue<'x>) -> bool) {
        if let Some(entries) = self
            .0
            .as_object_mut()
            .and_then(|group| group.get_mut(&Key::Property(JSCalendarProperty::Entries)))
            .and_then(Value::as_array_mut)
        {
            entries.retain_mut(keep);
        }
    }
}

pub(super) trait EventInstances {
    type Component: ComponentRecurrenceId;

    fn scheduling_components(&self) -> impl Iterator<Item = &Self::Component>;

    fn is_override(component: &Self::Component) -> bool;

    fn main_component(&self) -> Option<&Self::Component>;

    fn instance_recurrence_ids(&self) -> Vec<i64> {
        if !self.scheduling_components().all(Self::is_override) {
            return Vec::new();
        }
        self.scheduling_components()
            .filter_map(|component| component.recurrence_id(Tz::Floating))
            .map(|recurrence_id| recurrence_id.utc)
            .collect()
    }

    fn instance_component(&self, recurrence_id: i64) -> Option<&Self::Component> {
        self.scheduling_components()
            .find(|component| {
                Self::is_override(component)
                    && component
                        .recurrence_id(Tz::Floating)
                        .is_some_and(|id| id.utc == recurrence_id)
            })
            .or_else(|| self.main_component())
    }
}

impl EventInstances for ICalendar {
    type Component = ICalendarComponent;

    fn scheduling_components(&self) -> impl Iterator<Item = &ICalendarComponent> {
        self.components
            .iter()
            .filter(|component| component.component_type.is_scheduling_object())
    }

    fn is_override(component: &ICalendarComponent) -> bool {
        component.is_recurrence_override()
    }

    fn main_component(&self) -> Option<&ICalendarComponent> {
        self.main_object(ObjectKind::Scheduling)
    }
}

impl EventInstances for ArchivedICalendar {
    type Component = ArchivedICalendarComponent;

    fn scheduling_components(&self) -> impl Iterator<Item = &ArchivedICalendarComponent> {
        self.components
            .iter()
            .filter(|component| component.component_type.is_scheduling_object())
    }

    fn is_override(component: &ArchivedICalendarComponent) -> bool {
        component.is_recurrence_override()
    }

    fn main_component(&self) -> Option<&ArchivedICalendarComponent> {
        self.main_object(ObjectKind::Scheduling)
    }
}

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../../stalwart-tests/unit/jmap/src/calendar_event/tests.rs"]
mod tests;
