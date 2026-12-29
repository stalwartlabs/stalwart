/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

macro_rules! calendar_view {
    () => {
        impl Calendar {
            pub fn uids(&self) -> impl Iterator<Item = &str> {
                self.components
                    .iter()
                    .filter(|component| {
                        component.component_type.is_calendar_object()
                            || matches!(component.component_type, ComponentType::VCalendar)
                    })
                    .filter_map(|component| component.uid())
            }

            pub fn size(&self) -> usize {
                self.components
                    .iter()
                    .map(|component| component.size())
                    .sum()
            }

            pub fn component_by_id(&self, id: u32) -> Option<&Component> {
                self.components.get(id as usize)
            }

            pub fn alarms_for_id(&self, id: u32) -> impl Iterator<Item = &Component> {
                self.component_by_id(id)
                    .map_or(&[][..], |component| component.component_ids.as_slice())
                    .iter()
                    .filter_map(|id| {
                        self.component_by_id(id.to_native())
                            .filter(|component| component.component_type.is_alarm())
                    })
            }

            pub fn timezones(&self) -> impl Iterator<Item = &Component> {
                self.components
                    .iter()
                    .filter(|component| matches!(component.component_type, ComponentType::VTimezone))
            }

            pub fn is_timezone(&self) -> bool {
                self.timezones().count() == 1
            }

            pub fn build_tz_resolver(&self) -> TzResolver<&'_ str> {
                self.timezones().filter_map(|tz| tz.timezone()).collect()
            }
        }

        impl Component {
            pub fn timezone_id(&self) -> Option<&str> {
                self.property(&ICalendarProperty::Tzid)
                    .and_then(|entry| entry.values.first())
                    .and_then(|value| value.as_text())
            }

            pub fn uid(&self) -> Option<&str> {
                self.property(&ICalendarProperty::Uid)
                    .and_then(|entry| entry.values.first())
                    .and_then(|value| value.as_text())
            }

            pub fn jsid(&self) -> Option<&str> {
                self.property(&ICalendarProperty::Jsid)
                    .and_then(|entry| entry.values.first())
                    .and_then(|value| value.as_text())
            }

            pub fn property(&self, prop: &ICalendarProperty) -> Option<&Entry> {
                self.entries.iter().find(|entry| &entry.name == prop)
            }

            pub fn has_property(&self, prop: &ICalendarProperty) -> bool {
                self.entries.iter().any(|entry| &entry.name == prop)
            }

            pub fn properties<'x, 'y: 'x>(
                &'x self,
                prop: &'y ICalendarProperty,
            ) -> impl Iterator<Item = &'x Entry> + 'x {
                self.entries.iter().filter(move |entry| &entry.name == prop)
            }

            pub fn size(&self) -> usize {
                self.entries.iter().map(|entry| entry.size()).sum()
            }

            pub fn has_stated_owner(&self) -> bool {
                self.entries.iter().any(|entry| entry.is_stated_owner())
            }

            pub fn organizer_is_owner(&self) -> bool {
                self.property(&ICalendarProperty::Organizer)
                    .is_some_and(|organizer| organizer.organizer_is_participant(self.has_stated_owner()))
            }

            pub fn is_recurrent(&self) -> bool {
                self.entries
                    .iter()
                    .any(|entry| matches!(entry.name, Property::Rrule | Property::Rdate))
            }

            pub fn is_recurrence_override(&self) -> bool {
                self.entries
                    .iter()
                    .any(|entry| matches!(entry.name, Property::RecurrenceId))
            }

            pub fn is_recurrent_or_override(&self) -> bool {
                self.entries.iter().any(|entry| {
                    matches!(
                        entry.name,
                        Property::Rrule | Property::Rdate | Property::RecurrenceId
                    )
                })
            }

            pub fn status(&self) -> Option<&Status> {
                self.entries
                    .iter()
                    .find_map(|entry| match (&entry.name, entry.values.first()) {
                        (Property::Status, Some(Value::Status(status))) => Some(status),
                        _ => None,
                    })
            }

            pub fn transparency(&self) -> Option<&Transparency> {
                self.entries
                    .iter()
                    .find_map(|entry| match (&entry.name, entry.values.first()) {
                        (Property::Transp, Some(Value::Transparency(transparency))) => {
                            Some(transparency)
                        }
                        _ => None,
                    })
            }

            pub fn timezone(&self) -> Option<(&str, Tz)> {
                let mut tz_name = None;
                let mut tz_id = None;
                let mut tz_lic = None;
                let mut tz_cdo_id = None;

                for entry in self.entries.iter() {
                    match (&entry.name, entry.values.first()) {
                        (Property::Tzid, Some(Value::Text(id))) => {
                            tz_id = Tz::from_str(id).ok();
                            tz_name = Some(id.as_str());
                        }
                        (Property::Other(name), Some(Value::Text(id))) => {
                            hashify::fnc_map!(name.as_bytes(),
                                "X-LIC-LOCATION" => {
                                    tz_lic = Tz::from_str(id.strip_prefix("SystemV/").unwrap_or(id)).ok();
                                },
                                "X-MICROSOFT-CDO-TZID" => {
                                    tz_cdo_id = Tz::from_ms_cdo_zone_id(id);
                                },
                                _ => {}
                            );
                        }
                        _ => (),
                    }
                }

                tz_name.zip(tz_id.or(tz_lic).or(tz_cdo_id))
            }
        }

        impl Entry {
            #[inline]
            pub fn parameters(
                &self,
                prop: &ICalendarParameterName,
            ) -> impl Iterator<Item = &ParameterValue> {
                self.params
                    .iter()
                    .filter(move |param| &param.name == prop)
                    .map(|param| &param.value)
            }

            #[inline]
            pub fn parameter(&self, prop: &ICalendarParameterName) -> Option<&ParameterValue> {
                self.params
                    .iter()
                    .find(|param| &param.name == prop)
                    .map(|param| &param.value)
            }

            #[inline]
            pub fn has_parameter(&self, prop: &ICalendarParameterName) -> bool {
                self.params.iter().any(|param| &param.name == prop)
            }

            pub fn jsid(&self) -> Option<&str> {
                self.parameter(&ICalendarParameterName::Jsid)
                    .and_then(|value| value.as_text())
            }

            pub fn tz_id(&self) -> Option<&str> {
                self.parameters(&ICalendarParameterName::Tzid)
                    .find_map(|value| value.as_text())
            }

            pub fn calendar_address(&self) -> Option<&str> {
                self.values
                    .first()
                    .and_then(|value| value.as_text())
                    .map(Mailto::strip_scheme)
            }

            pub fn is_owner(&self) -> bool {
                matches!(self.name, Property::Attendee)
                    && self.owner_parameter().unwrap_or_else(|| {
                        self.params.iter().any(|param| {
                            matches!(
                                param.value,
                                ParameterValue::Role(ParticipationRole::Owner)
                            )
                        })
                    })
            }

            pub fn is_stated_owner(&self) -> bool {
                matches!(self.name, Property::Attendee) && self.owner_parameter() == Some(true)
            }

            fn owner_parameter(&self) -> Option<bool> {
                self.parameters(&ICalendarParameterName::Owner)
                    .filter_map(|value| match value {
                        ParameterValue::Bool(is_owner) => Some(*is_owner),
                        _ => None,
                    })
                    .last()
            }

            pub fn organizer_is_participant(&self, has_stated_owner: bool) -> bool {
                !has_stated_owner
                    || self.has_parameter(&ICalendarParameterName::Cn)
                    || self.has_parameter(&ICalendarParameterName::Email)
                    || self.has_parameter(&ICalendarParameterName::SentBy)
                    || self.has_parameter(&ICalendarParameterName::Jsid)
            }

            pub fn size(&self) -> usize {
                self.values.iter().map(|value| value.size()).sum::<usize>()
                    + self
                        .params
                        .iter()
                        .map(|param| size_of::<ICalendarParameterName>() + param.value.size())
                        .sum::<usize>()
                    + self.name.as_str().len()
            }
        }

        impl Value {
            pub(crate) fn binary_bytes(&self) -> Option<&[u8]> {
                match self {
                    Value::Binary(data) => Some(data.as_slice()),
                    Value::Uri(UriValue::Data(data)) => Some(data.data.as_slice()),
                    _ => None,
                }
                .filter(|data| !data.is_empty())
            }

            pub fn size(&self) -> usize {
                match self {
                    Value::Binary(value) => value.len(),
                    Value::Text(value) => value.len(),
                    Value::PartialDateTime(_) => size_of::<PartialDateTime>(),
                    Value::RecurrenceRule(_) => size_of::<ICalendarRecurrenceRule>(),
                    _ => VALUE_SIZE,
                }
            }

            pub fn as_text(&self) -> Option<&str> {
                match self {
                    Value::Text(v) => Some(v.as_str()),
                    Value::Uri(v) => v.as_str(),
                    Value::CalendarScale(v) => Some(v.as_str()),
                    Value::Method(v) => Some(v.as_str()),
                    Value::Classification(v) => Some(v.as_str()),
                    Value::Status(v) => Some(v.as_str()),
                    Value::Transparency(v) => Some(v.as_str()),
                    Value::Action(v) => Some(v.as_str()),
                    Value::BusyType(v) => Some(v.as_str()),
                    Value::ParticipantType(v) => Some(v.as_str()),
                    Value::ResourceType(v) => Some(v.as_str()),
                    Value::Proximity(v) => Some(v.as_str()),
                    _ => None,
                }
            }

            pub fn as_integer(&self) -> Option<i64> {
                match self {
                    Value::Integer(v) => Some(v.to_native()),
                    _ => None,
                }
            }

            pub fn as_float(&self) -> Option<f64> {
                match self {
                    Value::Float(v) => Some(v.to_native()),
                    _ => None,
                }
            }

            pub fn as_boolean(&self) -> Option<bool> {
                match self {
                    Value::Boolean(v) => Some(*v),
                    _ => None,
                }
            }

            pub fn as_partial_date_time(&self) -> Option<&DateValue> {
                match self {
                    Value::PartialDateTime(v) => Some(v),
                    _ => None,
                }
            }

            pub fn as_binary(&self) -> Option<&[u8]> {
                match self {
                    Value::Binary(v) => Some(v.as_slice()),
                    _ => None,
                }
            }
        }

        impl ParameterValue {
            pub fn as_text(&self) -> Option<&str> {
                match self {
                    ParameterValue::Text(v) => Some(v.as_str()),
                    ParameterValue::Bool(v) => Some(if *v { "TRUE" } else { "FALSE" }),
                    ParameterValue::Uri(v) => v.as_str(),
                    ParameterValue::Cutype(v) => Some(v.as_str()),
                    ParameterValue::Fbtype(v) => Some(v.as_str()),
                    ParameterValue::Partstat(v) => Some(v.as_str()),
                    ParameterValue::Related(v) => Some(v.as_str()),
                    ParameterValue::Reltype(v) => Some(v.as_str()),
                    ParameterValue::Role(v) => Some(v.as_str()),
                    ParameterValue::ScheduleAgent(v) => Some(v.as_str()),
                    ParameterValue::ScheduleForceSend(v) => Some(v.as_str()),
                    ParameterValue::Value(v) => Some(v.as_str()),
                    ParameterValue::Display(v) => Some(v.as_str()),
                    ParameterValue::Feature(v) => Some(v.as_str()),
                    ParameterValue::Linkrel(v) => Some(v.as_str()),
                    ParameterValue::Duration(_)
                    | ParameterValue::Integer(_)
                    | ParameterValue::Null => None,
                }
            }

            pub fn size(&self) -> usize {
                match self {
                    ParameterValue::Text(v) => v.len(),
                    ParameterValue::Uri(v) => v.size(),
                    _ => PARAMETER_VALUE_SIZE,
                }
            }
        }

        impl UriValue {
            pub fn as_str(&self) -> Option<&str> {
                match self {
                    UriValue::Data(data) => data.content_type.as_deref(),
                    UriValue::Location(location) => Some(location.as_str()),
                }
            }

            pub fn size(&self) -> usize {
                match self {
                    UriValue::Data(data) => {
                        data.data.len() + data.content_type.as_ref().map_or(0, |typ| typ.len())
                    }
                    UriValue::Location(location) => location.len(),
                }
            }
        }

        impl Period {
            pub fn time_range(&self, tz: Tz) -> Option<(ZonedDateTime, ZonedDateTime)> {
                match self {
                    Period::Range { start, end } => start
                        .to_date_time_with_tz(tz)
                        .zip(end.to_date_time_with_tz(tz)),
                    Period::Duration { start, duration } => start
                        .to_date_time_with_tz(tz)
                        .zip(duration.to_nominal())
                        .and_then(|(start, duration)| {
                            start.checked_add_nominal(duration).map(|end| (start, end))
                        }),
                }
            }
        }

        impl Duration {
            pub fn to_nominal(&self) -> Option<NominalDuration> {
                let days = i32::try_from(
                    i64::from(self.weeks.to_native()) * 7 + i64::from(self.days.to_native()),
                )
                .ok()?;
                let seconds = i64::from(self.hours.to_native()) * 3600
                    + i64::from(self.minutes.to_native()) * 60
                    + i64::from(self.seconds.to_native());
                Some(if self.neg {
                    NominalDuration::new(-days, -seconds)
                } else {
                    NominalDuration::new(days, seconds)
                })
            }

            pub fn as_seconds(&self) -> i64 {
                let seconds = i64::from(self.seconds.to_native())
                    + i64::from(self.minutes.to_native()) * 60
                    + i64::from(self.hours.to_native()) * 3600
                    + i64::from(self.days.to_native()) * 86400
                    + i64::from(self.weeks.to_native()) * 604800;

                if self.neg { -seconds } else { seconds }
            }
        }

        impl ComponentType {
            pub fn is_calendar_object(&self) -> bool {
                matches!(
                    self,
                    ComponentType::VEvent
                        | ComponentType::VTodo
                        | ComponentType::VJournal
                        | ComponentType::VFreebusy
                        | ComponentType::VAvailability
                )
            }

            pub(crate) fn converts_links(&self) -> bool {
                matches!(
                    self,
                    ComponentType::VEvent
                        | ComponentType::VTodo
                        | ComponentType::Participant
                        | ComponentType::VLocation
                        | ComponentType::VCalendar
                )
            }

            pub fn has_time_ranges(&self) -> bool {
                matches!(
                    self,
                    ComponentType::VEvent
                        | ComponentType::VTodo
                        | ComponentType::VJournal
                        | ComponentType::VFreebusy
                )
            }

            pub fn is_scheduling_object(&self) -> bool {
                matches!(
                    self,
                    ComponentType::VEvent
                        | ComponentType::VTodo
                        | ComponentType::VJournal
                        | ComponentType::VFreebusy
                )
            }

            pub fn is_event(&self) -> bool {
                matches!(self, ComponentType::VEvent)
            }

            pub fn is_todo(&self) -> bool {
                matches!(self, ComponentType::VTodo)
            }

            pub fn is_event_or_todo(&self) -> bool {
                matches!(self, ComponentType::VEvent | ComponentType::VTodo)
            }

            pub fn is_freebusy(&self) -> bool {
                matches!(self, ComponentType::VFreebusy)
            }

            pub fn is_location(&self) -> bool {
                matches!(self, ComponentType::VLocation)
            }

            pub fn is_alarm(&self) -> bool {
                matches!(self, ComponentType::VAlarm)
            }

            pub fn is_participant(&self) -> bool {
                matches!(self, ComponentType::Participant)
            }
        }

        impl Month {
            pub fn is_leap(&self) -> bool {
                self.0 < 0
            }

            pub fn month(&self) -> u8 {
                self.0.unsigned_abs()
            }
        }
    };
}

mod live {
    use super::super::{
        ICalendar as Calendar, ICalendarComponent as Component,
        ICalendarComponentType as ComponentType, ICalendarDuration as Duration,
        ICalendarEntry as Entry, ICalendarMonth as Month, ICalendarParameterName,
        ICalendarParameterValue as ParameterValue, ICalendarParticipationRole as ParticipationRole,
        ICalendarPeriod as Period, ICalendarProperty, ICalendarProperty as Property,
        ICalendarRecurrenceRule, ICalendarStatus as Status, ICalendarTransparency as Transparency,
        ICalendarValue as Value, PARAMETER_VALUE_SIZE, Uri as UriValue, VALUE_SIZE,
        timezone::TzResolver,
    };
    use crate::common::{
        IanaString, Native, PartialDateTime, PartialDateTime as DateValue,
        mailto::Mailto,
        timezone::{NominalDuration, Tz, ZonedDateTime},
    };
    use std::str::FromStr;

    calendar_view!();
}

#[cfg(feature = "rkyv")]
mod archived {
    use super::super::{
        ArchivedICalendar as Calendar, ArchivedICalendarComponent as Component,
        ArchivedICalendarComponentType as ComponentType, ArchivedICalendarDuration as Duration,
        ArchivedICalendarEntry as Entry, ArchivedICalendarMonth as Month,
        ArchivedICalendarParameterValue as ParameterValue,
        ArchivedICalendarParticipationRole as ParticipationRole, ArchivedICalendarPeriod as Period,
        ArchivedICalendarProperty as Property, ArchivedICalendarStatus as Status,
        ArchivedICalendarTransparency as Transparency, ArchivedICalendarValue as Value,
        ArchivedUri as UriValue, ICalendarDuration, ICalendarParameterName, ICalendarProperty,
        ICalendarRecurrenceRule, PARAMETER_VALUE_SIZE, VALUE_SIZE, timezone::TzResolver,
    };
    use crate::common::{
        ArchivedPartialDateTime as DateValue, IanaString, PartialDateTime,
        mailto::Mailto,
        timezone::{NominalDuration, Tz, ZonedDateTime},
    };
    use std::str::FromStr;

    calendar_view!();

    impl Duration {
        pub fn to_native(&self) -> ICalendarDuration {
            ICalendarDuration {
                neg: self.neg,
                weeks: self.weeks.to_native(),
                days: self.days.to_native(),
                hours: self.hours.to_native(),
                minutes: self.minutes.to_native(),
                seconds: self.seconds.to_native(),
            }
        }
    }
}
