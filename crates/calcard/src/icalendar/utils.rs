/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::{
    ICalendar, ICalendarComponent, ICalendarComponentType, ICalendarDuration, ICalendarEntry,
    ICalendarParameterName, ICalendarProperty, ICalendarValue,
};
use crate::{
    common::{
        IanaString, IanaType, PartialDateTime,
        timezone::{Tz, ZonedDateTime},
    },
    icalendar::{ICalendarParameterValue, ICalendarValueType},
};
use jiff::Timestamp;
use std::borrow::Cow;

impl ICalendar {
    pub(crate) fn calendar_root(&self) -> Option<&ICalendarComponent> {
        self.components
            .first()
            .filter(|root| root.component_type == ICalendarComponentType::VCalendar)
    }

    pub(crate) fn has_calendar_components(&self) -> bool {
        self.calendar_root().is_some_and(|root| {
            root.component_ids
                .iter()
                .any(|id| *id != 0 && self.component_by_id(*id).is_some())
        })
    }
}

impl ICalendarComponent {
    pub fn property_mut(&mut self, prop: &ICalendarProperty) -> Option<&mut ICalendarEntry> {
        self.entries.iter_mut().find(|entry| &entry.name == prop)
    }

    pub fn properties_mut<'x, 'y: 'x>(
        &'x mut self,
        prop: &'y ICalendarProperty,
    ) -> impl Iterator<Item = &'x mut ICalendarEntry> + 'x {
        self.entries
            .iter_mut()
            .filter(move |entry| &entry.name == prop)
    }
}

impl ICalendarValue {
    pub fn into_text(self) -> Option<Cow<'static, str>> {
        match self {
            ICalendarValue::Text(s) => Some(Cow::Owned(s)),
            ICalendarValue::Uri(v) => Some(Cow::Owned(v.into_unwrapped_string())),
            ICalendarValue::CalendarScale(v) => Some(Cow::Borrowed(v.as_str())),
            ICalendarValue::Method(v) => Some(Cow::Borrowed(v.as_str())),
            ICalendarValue::Classification(v) => Some(Cow::Borrowed(v.as_str())),
            ICalendarValue::Status(v) => Some(Cow::Borrowed(v.as_str())),
            ICalendarValue::Transparency(v) => Some(Cow::Borrowed(v.as_str())),
            ICalendarValue::Action(v) => Some(Cow::Borrowed(v.as_str())),
            ICalendarValue::BusyType(v) => Some(Cow::Borrowed(v.as_str())),
            ICalendarValue::ParticipantType(v) => Some(Cow::Borrowed(v.as_str())),
            ICalendarValue::ResourceType(v) => Some(Cow::Borrowed(v.as_str())),
            ICalendarValue::Proximity(v) => Some(Cow::Borrowed(v.as_str())),
            ICalendarValue::Integer(i) => Some(Cow::Owned(i.to_string())),
            ICalendarValue::Float(f) => Some(Cow::Owned(f.to_string())),
            ICalendarValue::Boolean(b) => Some(Cow::Borrowed(if b { "TRUE" } else { "FALSE" })),
            ICalendarValue::PartialDateTime(dt) => dt.to_rfc3339().map(Cow::Owned),
            ICalendarValue::RecurrenceRule(rrule) => Some(Cow::Owned(rrule.to_string())),
            ICalendarValue::Binary(value) => String::from_utf8(value).ok().map(Cow::Owned),
            ICalendarValue::Duration(value) => Some(Cow::Owned(value.to_string())),
            ICalendarValue::Period(value) => Some(Cow::Owned(value.to_string())),
        }
    }

    pub fn into_partial_date_time(self) -> Option<PartialDateTime> {
        match self {
            ICalendarValue::PartialDateTime(dt) => Some(dt),
            _ => None,
        }
    }
}

impl ICalendarEntry {
    pub fn is_derived(&self) -> bool {
        self.parameter(&ICalendarParameterName::Derived)
            .is_some_and(|v| matches!(v, ICalendarParameterValue::Bool(true)))
    }
}

impl ICalendarParameterValue {
    pub fn into_text(self) -> Option<Cow<'static, str>> {
        match self {
            ICalendarParameterValue::Text(v) => Some(Cow::Owned(v)),
            ICalendarParameterValue::Bool(v) => {
                Some(Cow::Borrowed(if v { "TRUE" } else { "FALSE" }))
            }
            ICalendarParameterValue::Uri(uri) => Some(Cow::Owned(uri.into_unwrapped_string())),
            ICalendarParameterValue::Cutype(v) => Some(Cow::Borrowed(v.as_str())),
            ICalendarParameterValue::Fbtype(v) => Some(Cow::Borrowed(v.as_str())),
            ICalendarParameterValue::Partstat(v) => Some(Cow::Borrowed(v.as_str())),
            ICalendarParameterValue::Related(v) => Some(Cow::Borrowed(v.as_str())),
            ICalendarParameterValue::Reltype(v) => Some(Cow::Borrowed(v.as_str())),
            ICalendarParameterValue::Role(v) => Some(Cow::Borrowed(v.as_str())),
            ICalendarParameterValue::ScheduleAgent(v) => Some(Cow::Borrowed(v.as_str())),
            ICalendarParameterValue::ScheduleForceSend(v) => Some(Cow::Borrowed(v.as_str())),
            ICalendarParameterValue::Value(v) => Some(Cow::Borrowed(v.as_str())),
            ICalendarParameterValue::Display(v) => Some(Cow::Borrowed(v.as_str())),
            ICalendarParameterValue::Feature(v) => Some(Cow::Borrowed(v.as_str())),
            ICalendarParameterValue::Linkrel(v) => Some(Cow::Borrowed(v.as_str())),
            ICalendarParameterValue::Duration(v) => Some(Cow::Owned(v.to_string())),
            ICalendarParameterValue::Integer(v) => Some(Cow::Owned(v.to_string())),
            ICalendarParameterValue::Null => None,
        }
    }

    pub fn into_value_type(self) -> Option<IanaType<ICalendarValueType, String>> {
        match self {
            ICalendarParameterValue::Value(v) => Some(IanaType::Iana(v)),
            ICalendarParameterValue::Text(v) => Some(IanaType::Other(v)),
            _ => None,
        }
    }

    pub fn as_integer(&self) -> Option<u64> {
        match self {
            ICalendarParameterValue::Integer(v) => Some(*v),
            ICalendarParameterValue::Text(v) => v.parse().ok(),
            _ => None,
        }
    }

    pub fn as_bool(&self) -> Option<bool> {
        match self {
            ICalendarParameterValue::Bool(v) => Some(*v),
            _ => None,
        }
    }
}

impl ICalendarDuration {
    pub fn from_seconds(seconds: i64) -> Self {
        let mut secs = seconds;
        let neg = secs < 0;
        if neg {
            secs = -secs;
        }
        let weeks = (secs / 604800) as u32;
        secs %= 604800;
        let days = (secs / 86400) as u32;
        secs %= 86400;
        let hours = (secs / 3600) as u32;
        secs %= 3600;
        let minutes = (secs / 60) as u32;
        secs %= 60;
        let seconds = secs as u32;

        Self {
            weeks,
            days,
            hours,
            minutes,
            seconds,
            neg,
        }
    }

    fn from_exact_seconds(seconds: i64) -> Self {
        let secs = seconds.unsigned_abs();
        Self {
            weeks: 0,
            days: 0,
            hours: (secs / 3600) as u32,
            minutes: (secs % 3600 / 60) as u32,
            seconds: (secs % 60) as u32,
            neg: seconds < 0,
        }
    }

    pub fn between(start: ZonedDateTime, end: ZonedDateTime) -> Self {
        let seconds = end.signed_duration_since(start).as_secs();
        let duration = ICalendarDuration::from_seconds(seconds);
        let is_exact = (duration.weeks == 0 && duration.days == 0)
            || duration
                .to_nominal()
                .and_then(|duration| start.checked_add_nominal(duration))
                == Some(end);
        if is_exact {
            duration
        } else {
            ICalendarDuration::from_exact_seconds(seconds)
        }
    }

    pub fn between_timestamps(start: i64, end: i64, tz: Tz) -> Self {
        match (Timestamp::from_second(start), Timestamp::from_second(end)) {
            (Ok(start), Ok(end)) => {
                ICalendarDuration::between(tz.from_timestamp(start), tz.from_timestamp(end))
            }
            _ => ICalendarDuration::from_exact_seconds(end.saturating_sub(start)),
        }
    }

    pub fn from_days(days: i64) -> Self {
        let neg = days < 0;
        let days = days.unsigned_abs();
        let (weeks, days) = if days.is_multiple_of(7) {
            (days / 7, 0)
        } else {
            (0, days)
        };

        Self {
            weeks: weeks as u32,
            days: days as u32,
            hours: 0,
            minutes: 0,
            seconds: 0,
            neg,
        }
    }

    pub fn is_empty(&self) -> bool {
        self.weeks == 0
            && self.days == 0
            && self.hours == 0
            && self.minutes == 0
            && self.seconds == 0
    }
}
