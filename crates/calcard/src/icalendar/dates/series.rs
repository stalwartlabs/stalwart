/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::instances::CalendarEventBuilder;
use crate::{
    common::timezone::{Tz, ZonedDateTime},
    datecalc::rrule::RRule,
    icalendar::{ICalendar, ICalendarComponent, ICalendarParameterName, ICalendarProperty},
};
use ahash::AHashSet;

const MAX_LOOKUP_WORK: usize = 500;

impl ICalendar {
    pub fn overrides_on_series_dates(&self, series_id: u32, override_ids: &[u32]) -> Vec<u32> {
        self.overrides_on_dates_within(series_id, override_ids, MAX_LOOKUP_WORK)
    }

    pub(super) fn overrides_on_dates_within(
        &self,
        series_id: u32,
        override_ids: &[u32],
        max_work: usize,
    ) -> Vec<u32> {
        if override_ids.is_empty()
            || self
                .components
                .iter()
                .any(ICalendarComponent::overrides_this_and_future)
        {
            return Vec::new();
        }
        let tz_resolver = self.build_tz_resolver().with_default(Tz::Floating);
        let build = |comp_id: u32| {
            self.component_by_id(comp_id)?
                .build_calendar_date(comp_id, &tz_resolver)
                .ok()?
        };
        let Some(mut series) = build(series_id) else {
            return Vec::new();
        };
        let rule = match series
            .rrule
            .map(|rule| RRule::from_ical(rule, series.dt_start_zoned, series.is_date))
            .transpose()
        {
            Ok(None) if series.rdates.is_empty() => return Vec::new(),
            Ok(rule) => rule,
            Err(_) => return Vec::new(),
        };
        series
            .rdates
            .sort_unstable_by_key(|rdate| rdate.event.start);
        let exdates = series
            .exdates
            .iter()
            .filter_map(|(tz, date)| date.to_date_time_with_tz(tz.unwrap_or(series.start_tz)))
            .collect::<AHashSet<_>>();
        let mut rule_dates = rule.as_ref().map(|rule| rule.dates(max_work));
        let mut dates = override_ids
            .iter()
            .filter_map(|&id| Some((series.anchor(build(id)?.rid?)?, id)))
            .collect::<Vec<_>>();
        dates.sort_unstable();
        dates.retain(|(date, _)| {
            !exdates.contains(date)
                && series
                    .has_additional_date(date)
                    .unwrap_or_else(|| match &mut rule_dates {
                        Some(rule_dates) => rule_dates.contains_next(*date),
                        None => *date == series.dt_start_zoned,
                    })
        });
        let mut ids = dates.into_iter().map(|(_, id)| id).collect::<Vec<_>>();
        ids.sort_unstable();
        ids
    }
}

impl CalendarEventBuilder<'_> {
    fn has_additional_date(&self, date: &ZonedDateTime) -> Option<bool> {
        let index = self
            .rdates
            .binary_search_by_key(date, |rdate| rdate.event.start)
            .ok()?;
        self.rdates
            .get(index)
            .map(|rdate| self.default_duration.after(*date) == Some(rdate.event.end))
    }
}

impl ICalendarComponent {
    fn overrides_this_and_future(&self) -> bool {
        self.property(&ICalendarProperty::RecurrenceId)
            .is_some_and(|entry| entry.parameter(&ICalendarParameterName::Range).is_some())
    }
}
