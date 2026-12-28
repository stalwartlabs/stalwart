/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

mod expand;
mod instances;
mod resolve;
mod series;

use crate::{
    common::timezone::ZonedDateTime,
    datecalc::error::RRuleError,
    icalendar::{
        ICalendar, ICalendarComponent, ICalendarComponentType, ICalendarEntry, ICalendarProperty,
        ICalendarValue,
    },
};
use std::fmt::{Display, Formatter};

#[derive(Debug, Default, Clone, PartialEq, Eq)]
#[cfg_attr(
    any(all(test, stalwart_tests), feature = "serde"),
    derive(serde::Serialize)
)]
pub struct CalendarExpand {
    pub events: Vec<CalendarEvent>,
    pub errors: Vec<CalendarError>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(
    any(all(test, stalwart_tests), feature = "serde"),
    derive(serde::Serialize)
)]
pub struct CalendarEvent {
    pub comp_id: u32,
    pub start: ZonedDateTime,
    pub end: ZonedDateTime,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(
    any(all(test, stalwart_tests), feature = "serde"),
    derive(serde::Serialize)
)]
pub struct CalendarError {
    pub comp_id: u32,
    pub error: CalendarErrorType,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(
    any(all(test, stalwart_tests), feature = "serde"),
    derive(serde::Serialize)
)]
pub enum CalendarErrorType {
    MissingDtStart,
    InvalidDtStart,
    InvalidDtEnd,
    InvalidDuration,
    RRule(RRuleError),
    ExpansionLimitReached,
}

impl ICalendar {
    pub fn ends_by_date(&self, component: &ICalendarComponent) -> bool {
        if component.component_type != ICalendarComponentType::VEvent {
            return false;
        }
        let (Some(start), Some(end)) = (
            component
                .property(&ICalendarProperty::Dtstart)
                .or_else(|| component.property(&ICalendarProperty::RecurrenceId)),
            component.property(&ICalendarProperty::Dtend),
        ) else {
            return false;
        };
        let tz_resolver = self.build_tz_resolver();
        let zoned = |entry: &ICalendarEntry| {
            entry
                .values
                .first()
                .and_then(ICalendarValue::as_partial_date_time)
                .and_then(|value| {
                    value.to_date_time_with_tz(
                        tz_resolver.resolve_or_default(entry.tz_id().or(start.tz_id())),
                    )
                })
        };
        zoned(start)
            .zip(zoned(end))
            .is_some_and(|(start, end)| end > start)
    }

    pub fn remove_unused_durations(&mut self) {
        let unused = self
            .components
            .iter()
            .enumerate()
            .filter(|(_, component)| {
                component.has_property(&ICalendarProperty::Duration) && self.ends_by_date(component)
            })
            .map(|(comp_id, _)| comp_id)
            .collect::<Vec<_>>();
        for comp_id in unused {
            if let Some(component) = self.components.get_mut(comp_id) {
                component
                    .entries
                    .retain(|entry| entry.name != ICalendarProperty::Duration);
            }
        }
    }
}

impl CalendarEvent {
    pub fn timestamps(&self) -> (i64, i64) {
        (self.start.timestamp(), self.end.timestamp())
    }

    pub fn naive_timestamps(&self) -> (i64, i64) {
        (self.start.naive_timestamp(), self.end.naive_timestamp())
    }
}

impl Display for CalendarErrorType {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            CalendarErrorType::MissingDtStart => write!(f, "Missing DTSTART property"),
            CalendarErrorType::InvalidDtStart => write!(f, "Invalid DTSTART property"),
            CalendarErrorType::InvalidDtEnd => write!(f, "Invalid DTEND property"),
            CalendarErrorType::InvalidDuration => write!(f, "Invalid DURATION property"),
            CalendarErrorType::RRule(err) => write!(f, "RRule error: {err}"),
            CalendarErrorType::ExpansionLimitReached => {
                write!(f, "Recurrence expansion gave up before the rule finished")
            }
        }
    }
}

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../../../stalwart-tests/unit/calcard/src/icalendar/dates/tests.rs"]
mod tests;
