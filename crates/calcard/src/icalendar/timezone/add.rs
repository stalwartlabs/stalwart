/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::observances::{Observances, TzObservance, start_of_year, year_of};
use crate::{
    common::{
        PartialDateTime,
        timezone::{NaiveTimestamp, Tz},
    },
    icalendar::{
        ICalendar, ICalendarComponent, ICalendarComponentType, ICalendarEntry, ICalendarFrequency,
        ICalendarParameterName, ICalendarPeriod, ICalendarProperty, ICalendarRecurrenceRule,
        ICalendarValue,
    },
};
use ahash::AHashSet;
use jiff::Timestamp;
use std::str::FromStr;

const TZ_MIN_YEAR: i32 = 1900;
const TZ_MAX_FUTURE_YEARS: i32 = 100;
pub(super) const TZ_RANGE_MARGIN: i64 = 86400;
pub(super) const MAX_ADDED_TIMEZONES: usize = 32;

#[derive(Default)]
struct TimezoneUse {
    undefined: Vec<String>,
    range: Option<(i64, i64)>,
    recurrence_span: i64,
    is_unbounded: bool,
}

impl ICalendar {
    pub fn add_timezone(&mut self, tz_id: &str, from: i64, to: i64) -> Option<u32> {
        self.calendar_root()?;

        let tz = Tz::from_str(tz_id).ok()?;
        let Observances(observances) = match tz {
            Tz::Iana(_) => Observances::between(tz.time_zone()?, from, to),
            Tz::Fixed(offset) => Observances::fixed(offset, from),
            Tz::Floating => return None,
        };
        if observances.is_empty() {
            return None;
        }

        let tz_component_id = u32::try_from(self.components.len()).ok()?;
        let first_component_id = tz_component_id.checked_add(1)?;
        let last_component_id =
            first_component_id.checked_add(u32::try_from(observances.len()).ok()?)?;
        let insert_at = self
            .calendar_root()?
            .component_ids
            .iter()
            .position(|component_id| {
                self.component_by_id(*component_id)
                    .is_none_or(|comp| comp.component_type != ICalendarComponentType::VTimezone)
            });

        self.components.reserve(observances.len() + 1);
        self.components.push(ICalendarComponent {
            component_type: ICalendarComponentType::VTimezone,
            entries: vec![
                ICalendarEntry::new(ICalendarProperty::Tzid).with_value(tz_id.to_string()),
            ],
            component_ids: (first_component_id..last_component_id).collect(),
        });
        self.components
            .extend(observances.into_iter().map(TzObservance::into_component));

        let root_ids = &mut self.components.first_mut()?.component_ids;
        root_ids.insert(insert_at.unwrap_or(root_ids.len()), tz_component_id);

        Some(tz_component_id)
    }

    pub fn add_missing_timezones(&mut self) -> usize {
        let usage = TimezoneUse::of(self);
        if usage.undefined.is_empty() {
            return 0;
        }
        let (from, to) = usage.observed_range();

        let mut added = 0;
        for tz_id in usage.undefined {
            if self.add_timezone(&tz_id, from, to).is_some() {
                added += 1;
            }
        }
        added
    }
}

impl ICalendarRecurrenceRule {
    fn span_of(&self, count: u32) -> i64 {
        let unit = match self.freq {
            ICalendarFrequency::Yearly => 366 * 86400,
            ICalendarFrequency::Monthly => 31 * 86400,
            ICalendarFrequency::Weekly => 7 * 86400,
            ICalendarFrequency::Daily => 86400,
            ICalendarFrequency::Hourly => 3600,
            ICalendarFrequency::Minutely => 60,
            ICalendarFrequency::Secondly => 1,
        };

        i64::from(count)
            .saturating_mul(i64::from(self.interval.unwrap_or(1)))
            .saturating_mul(unit)
    }
}

impl TimezoneUse {
    fn of(calendar: &ICalendar) -> Self {
        let defined: AHashSet<&str> = calendar
            .timezones()
            .flat_map(|component| &component.entries)
            .filter(|entry| entry.name == ICalendarProperty::Tzid)
            .filter_map(|entry| match entry.values.first() {
                Some(ICalendarValue::Text(tz_id)) => Some(tz_id.as_str()),
                _ => None,
            })
            .collect();
        let mut usage = Self::default();

        for entry in calendar
            .components
            .iter()
            .filter(|component| {
                !matches!(
                    component.component_type,
                    ICalendarComponentType::VTimezone
                        | ICalendarComponentType::Standard
                        | ICalendarComponentType::Daylight
                )
            })
            .flat_map(|component| &component.entries)
        {
            for tz_id in entry.params.iter().filter_map(|param| {
                (param.name == ICalendarParameterName::Tzid)
                    .then(|| param.value.as_text())
                    .flatten()
            }) {
                if usage.undefined.len() < MAX_ADDED_TIMEZONES
                    && !defined.contains(tz_id)
                    && !usage.undefined.iter().any(|id| id == tz_id)
                {
                    usage.undefined.push(tz_id.to_string());
                }
            }

            usage.include_entry(entry);
        }

        usage
    }

    fn include_entry(&mut self, entry: &ICalendarEntry) {
        match &entry.name {
            ICalendarProperty::Rrule => {
                for value in &entry.values {
                    if let ICalendarValue::RecurrenceRule(rule) = value {
                        match (&rule.until, rule.count) {
                            (Some(until), _) => self.include(until),
                            (None, Some(count)) => {
                                self.recurrence_span =
                                    self.recurrence_span.max(rule.span_of(count));
                            }
                            (None, None) => self.is_unbounded = true,
                        }
                    }
                }
            }
            ICalendarProperty::Dtstart
            | ICalendarProperty::Dtend
            | ICalendarProperty::Due
            | ICalendarProperty::RecurrenceId
            | ICalendarProperty::Exdate
            | ICalendarProperty::Rdate => {
                for value in &entry.values {
                    match value {
                        ICalendarValue::PartialDateTime(date) => self.include(date),
                        ICalendarValue::Period(period) => match period.as_ref() {
                            ICalendarPeriod::Range { start, end } => {
                                self.include(start);
                                self.include(end);
                            }
                            ICalendarPeriod::Duration { start, .. } => self.include(start),
                        },
                        _ => (),
                    }
                }
            }
            _ => (),
        }
    }

    fn include(&mut self, date: &PartialDateTime) {
        let Some(timestamp) = date.to_date_time().map(|result| {
            result.date_time.naive_timestamp()
                - result
                    .offset
                    .map_or(0, |offset| i64::from(offset.seconds()))
        }) else {
            return;
        };

        let (min, max) = self.range.get_or_insert((timestamp, timestamp));
        *min = (*min).min(timestamp);
        *max = (*max).max(timestamp);
    }

    fn observed_range(&self) -> (i64, i64) {
        let now = Timestamp::now().as_second();
        let (min, max) = self.range.unwrap_or((now, now));
        let max = max.saturating_add(self.recurrence_span);
        let current_year = year_of(now);
        let max_year = current_year.saturating_add(TZ_MAX_FUTURE_YEARS);
        let from_year = year_of(min).clamp(TZ_MIN_YEAR, max_year);
        let to_year = if self.is_unbounded {
            year_of(max).max(current_year)
        } else {
            year_of(max)
        }
        .saturating_add(2)
        .clamp(from_year.saturating_add(1), max_year.saturating_add(2));

        (
            start_of_year(from_year).saturating_sub(TZ_RANGE_MARGIN),
            start_of_year(to_year),
        )
    }
}
