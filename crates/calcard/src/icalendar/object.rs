/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

#[cfg(feature = "rkyv")]
use super::{ArchivedICalendar, ArchivedICalendarComponent, ArchivedICalendarComponentType};
use super::{
    ICalendar, ICalendarComponent, ICalendarComponentType, ICalendarEntry, ICalendarProperty,
    ICalendarValue,
};
use crate::common::{PartialDateTime, timezone::Tz};
use smallvec::SmallVec;
use std::str::FromStr;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ObjectKind {
    Event,
    Todo,
    EventOrTodo,
    Scheduling,
}

macro_rules! calendar_object {
    ($calendar:ty, $component:ty, $component_type:ident) => {
        impl $calendar {
            pub fn object_type(&self) -> Option<ICalendarComponentType> {
                self.components
                    .iter()
                    .find_map(|component| component.component_type.object_type())
            }

            pub fn single_object(&self) -> Option<(&str, ICalendarComponentType)> {
                let mut single_uid = None;
                let mut single_type = None;
                for component in self.components.iter() {
                    let Some(object_type) = component.component_type.object_type() else {
                        continue;
                    };
                    if *single_type.get_or_insert_with(|| object_type.clone()) != object_type {
                        return None;
                    }
                    if let Some(uid) = component.uid()
                        && *single_uid.get_or_insert(uid) != uid
                    {
                        return None;
                    }
                }
                single_uid.zip(single_type)
            }

            pub fn series_master(&self, kind: ObjectKind) -> Option<&$component> {
                self.components
                    .iter()
                    .find(|component| component.is_series_master(kind))
            }

            pub fn main_object(&self, kind: ObjectKind) -> Option<&$component> {
                self.series_master(kind).or_else(|| {
                    self.components
                        .iter()
                        .find(|component| component.component_type.is_kind(kind))
                })
            }

            pub fn has_participants(&self) -> bool {
                self.components
                    .iter()
                    .filter(|component| component.component_type.is_scheduling_object())
                    .flat_map(|component| component.entries.iter())
                    .any(|entry| {
                        entry.name == ICalendarProperty::Organizer
                            || entry.name == ICalendarProperty::Attendee
                    })
            }

            pub fn zone_of(&self, tz_id: &str) -> Option<Tz> {
                Tz::from_str(tz_id).ok().or_else(|| {
                    self.timezones()
                        .filter_map(|component| component.timezone())
                        .filter(|(name, _)| *name == tz_id)
                        .last()
                        .map(|(_, tz)| tz)
                })
            }
        }

        impl $component {
            pub(crate) fn is_series_master(&self, kind: ObjectKind) -> bool {
                self.component_type.is_kind(kind) && !self.is_recurrence_override()
            }
        }

        impl $component_type {
            pub fn is_kind(&self, kind: ObjectKind) -> bool {
                match kind {
                    ObjectKind::Event => self.is_event(),
                    ObjectKind::Todo => self.is_todo(),
                    ObjectKind::EventOrTodo => self.is_event_or_todo(),
                    ObjectKind::Scheduling => self.is_scheduling_object(),
                }
            }

            pub fn object_type(&self) -> Option<ICalendarComponentType> {
                match self {
                    $component_type::VEvent => Some(ICalendarComponentType::VEvent),
                    $component_type::VTodo => Some(ICalendarComponentType::VTodo),
                    $component_type::VJournal => Some(ICalendarComponentType::VJournal),
                    $component_type::VFreebusy => Some(ICalendarComponentType::VFreebusy),
                    $component_type::VAvailability => Some(ICalendarComponentType::VAvailability),
                    _ => None,
                }
            }
        }
    };
}

calendar_object!(ICalendar, ICalendarComponent, ICalendarComponentType);
#[cfg(feature = "rkyv")]
calendar_object!(
    ArchivedICalendar,
    ArchivedICalendarComponent,
    ArchivedICalendarComponentType
);

impl ICalendar {
    pub fn remove_binary_entries(&mut self) {
        for component in self
            .components
            .iter_mut()
            .filter(|component| !component.component_type.is_alarm())
        {
            component.entries.retain(|entry| !entry.has_binary());
        }
    }

    pub fn detach_iana_timezones(&mut self) {
        let Some((root, components)) = self.components.split_first_mut() else {
            return;
        };
        if root.component_type != ICalendarComponentType::VCalendar {
            return;
        }
        root.component_ids.retain(|component_id| {
            component_id
                .checked_sub(1)
                .and_then(|component_id| components.get(component_id as usize))
                .is_none_or(|component| !component.is_iana_timezone())
        });
    }

    pub fn set_dtstamp(&mut self, timestamp: i64) {
        let dtstamp = PartialDateTime::from_utc_timestamp(timestamp);
        for component in self.events_and_todos_mut() {
            match component.property_mut(&ICalendarProperty::Dtstamp) {
                Some(entry) => entry.values = SmallVec::from([dtstamp.clone().into()]),
                None => component.add_dtstamp(dtstamp.clone()),
            }
            if let Some(entry) = component.property_mut(&ICalendarProperty::LastModified) {
                entry.values = SmallVec::from([dtstamp.clone().into()]);
            }
        }
    }

    pub fn add_missing_created(&mut self, timestamp: i64) {
        for component in self.events_and_todos_mut() {
            if !component.has_property(&ICalendarProperty::Created) {
                component.add_property(
                    ICalendarProperty::Created,
                    PartialDateTime::from_utc_timestamp(timestamp),
                );
            }
        }
    }

    pub fn limit_created(&mut self, timestamp: i64) {
        for entry in self
            .events_and_todos_mut()
            .flat_map(|component| component.properties_mut(&ICalendarProperty::Created))
        {
            if entry
                .values
                .first()
                .and_then(|value| value.as_partial_date_time())
                .and_then(|created| created.to_timestamp())
                .is_none_or(|created| created > timestamp)
            {
                entry.values =
                    SmallVec::from([PartialDateTime::from_utc_timestamp(timestamp).into()]);
            }
        }
    }

    fn events_and_todos_mut(&mut self) -> impl Iterator<Item = &mut ICalendarComponent> {
        self.components
            .iter_mut()
            .filter(|component| component.component_type.is_event_or_todo())
    }
}

impl ICalendarComponent {
    pub fn is_iana_timezone(&self) -> bool {
        self.component_type == ICalendarComponentType::VTimezone
            && self
                .property(&ICalendarProperty::Tzid)
                .and_then(|entry| entry.values.first())
                .and_then(|value| value.as_text())
                .is_some_and(|tz_id| Tz::iana(tz_id).is_some())
    }
}

impl ICalendarEntry {
    pub fn has_binary(&self) -> bool {
        self.values
            .iter()
            .any(|value| matches!(value, ICalendarValue::Binary(_)))
    }
}
