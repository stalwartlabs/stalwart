/*
 * SPDX-FileCopyrightText: 2025 Andrew Gallant <jamslam@gmail.com> (https://github.com/BurntSushi/bttf)
 *
 * SPDX-License-Identifier: Unlicense OR MIT
 */

use super::{
    RecurrenceRule, RecurrenceRuleInner,
    set::{Axis, RecurrenceSet},
    weekday::Either,
};
use crate::{datecalc::weekdate::WeekDate, icalendar::ICalendarFrequency};
use jiff::{ToSpan, civil::DateTime};

const ALL_WEEKDAYS: u8 = 0b111_1111;

#[derive(Clone, Debug)]
pub(super) struct Expander<'a> {
    pub(super) rule: &'a RecurrenceRule,
    pub(super) cur: DateTime,
}

impl<'a> Expander<'a> {
    pub(super) fn expand(&self, set: &mut RecurrenceSet) {
        set.begin_period(self.cur);
        match self.frequency() {
            ICalendarFrequency::Yearly => self.yearly(set),
            ICalendarFrequency::Monthly => self.monthly(set),
            ICalendarFrequency::Weekly => self.weekly(set),
            ICalendarFrequency::Daily => self.daily(set),
            ICalendarFrequency::Hourly => self.hourly(set),
            ICalendarFrequency::Minutely => self.minutely(set),
            ICalendarFrequency::Secondly => self.secondly(set),
        }
        set.canonicalize(self.rule());

        if self.has_by_set_pos() {
            set.select_positions(self.rule);
        } else {
            let start = self.rule().civil_start;
            set.seek(self.rule(), start.checked_sub(1.day()).unwrap_or(start));
        }
    }

    fn yearly(&self, set: &mut RecurrenceSet) {
        set.insert(self.cur);
        if self.has_by_week_day() {
            if self.has_by_week() {
                self.expand_by_week(set);
                self.limit_by_month(set);
            } else if self.has_by_month() {
                self.expand_by_month(set);
                self.expand_by_week_day_monthly(set);
            } else {
                self.expand_by_week_day_yearly(set);
            }
            self.limit_by_year_day(set);
            self.limit_by_month_day(set);
        } else if self.has_by_week() {
            self.expand_by_week(set);
            self.limit_by_month(set);
            self.limit_by_year_day(set);
            self.limit_by_month_day(set);
        } else if self.has_by_month() && (self.has_by_month_day() || !self.has_by_year_day()) {
            self.expand_by_month(set);
            self.expand_by_month_day(set);
            self.limit_by_year_day(set);
        } else if self.has_by_month() {
            self.expand_by_year_day(set);
            self.limit_by_month(set);
        } else if self.has_by_month_day() {
            set.expand(|dt| {
                (1..=12).filter_map(move |month| dt.with().month(month).day(1).build().ok())
            });
            self.expand_by_month_day(set);
            self.limit_by_year_day(set);
        } else if self.has_by_year_day() {
            self.expand_by_year_day(set);
        }
        self.expand_by_hour(set);
        self.expand_by_minute(set);
        self.expand_by_second(set);
    }

    fn monthly(&self, set: &mut RecurrenceSet) {
        if !self.satisfies_by_month(self.cur) {
            return;
        }

        set.insert(self.cur);
        if self.has_by_week_day() {
            self.expand_by_week_day_monthly(set);
            self.limit_by_month_day(set);
        } else {
            self.expand_by_month_day(set);
        }
        self.expand_by_hour(set);
        self.expand_by_minute(set);
        self.expand_by_second(set);
    }

    fn weekly(&self, set: &mut RecurrenceSet) {
        set.insert(self.cur);
        self.expand_by_week_day_weekly(set);
        self.limit_by_month(set);
        self.expand_by_hour(set);
        self.expand_by_minute(set);
        self.expand_by_second(set);
    }

    fn daily(&self, set: &mut RecurrenceSet) {
        if !self.satisfies_by_month(self.cur) {
            return;
        }
        if !self.satisfies_by_month_day(self.cur) {
            return;
        }
        if !self.satisfies_by_week_day(self.cur) {
            return;
        }
        set.insert(self.cur);
        self.expand_by_hour(set);
        self.expand_by_minute(set);
        self.expand_by_second(set);
    }

    fn hourly(&self, set: &mut RecurrenceSet) {
        if !self.satisfies_by_month(self.cur) {
            return;
        }
        if !self.satisfies_by_year_day(self.cur) {
            return;
        }
        if !self.satisfies_by_month_day(self.cur) {
            return;
        }
        if !self.satisfies_by_week_day(self.cur) {
            return;
        }
        if !self.satisfies_by_hour(self.cur) {
            return;
        }
        set.insert(self.cur);
        self.expand_by_minute(set);
        self.expand_by_second(set);
    }

    fn minutely(&self, set: &mut RecurrenceSet) {
        if !self.satisfies_by_month(self.cur) {
            return;
        }
        if !self.satisfies_by_year_day(self.cur) {
            return;
        }
        if !self.satisfies_by_month_day(self.cur) {
            return;
        }
        if !self.satisfies_by_week_day(self.cur) {
            return;
        }
        if !self.satisfies_by_hour(self.cur) {
            return;
        }
        if !self.satisfies_by_minute(self.cur) {
            return;
        }
        set.insert(self.cur);
        self.expand_by_second(set);
    }

    fn secondly(&self, set: &mut RecurrenceSet) {
        if !self.satisfies_by_month(self.cur) {
            return;
        }
        if !self.satisfies_by_year_day(self.cur) {
            return;
        }
        if !self.satisfies_by_month_day(self.cur) {
            return;
        }
        if !self.satisfies_by_week_day(self.cur) {
            return;
        }
        if !self.satisfies_by_hour(self.cur) {
            return;
        }
        if !self.satisfies_by_minute(self.cur) {
            return;
        }
        if !self.satisfies_by_second(self.cur) {
            return;
        }
        set.insert(self.cur);
    }

    fn has_by_month(&self) -> bool {
        !self.rule().by_month.is_empty()
    }

    fn has_by_week(&self) -> bool {
        !self.rule().by_week.is_empty()
    }

    fn has_by_year_day(&self) -> bool {
        !self.rule().by_year_day.is_empty()
    }

    fn has_by_month_day(&self) -> bool {
        !self.rule().by_month_day.is_empty()
    }

    fn has_by_week_day(&self) -> bool {
        !self.rule().by_week_day.is_empty()
    }

    fn has_by_hour(&self) -> bool {
        !self.rule().by_hour.is_empty()
    }

    fn has_by_minute(&self) -> bool {
        !self.rule().by_minute.is_empty()
    }

    fn has_by_second(&self) -> bool {
        !self.rule().by_second.is_empty()
    }

    fn has_by_set_pos(&self) -> bool {
        !self.rule().by_set_pos.is_empty()
    }

    pub(super) fn satisfies_by_month(&self, dt: DateTime) -> bool {
        !self.has_by_month() || self.rule().by_month.contains(&dt.month())
    }

    pub(super) fn satisfies_by_year_day(&self, dt: DateTime) -> bool {
        if !self.has_by_year_day() {
            return true;
        }
        let positive = dt.day_of_year();
        let negative = positive - 1 - dt.days_in_year();
        self.rule().by_year_day.binary_search(&positive).is_ok()
            || self.rule().by_year_day.binary_search(&negative).is_ok()
    }

    pub(super) fn satisfies_by_month_day(&self, dt: DateTime) -> bool {
        if !self.has_by_month_day() {
            return true;
        }
        let positive = dt.day();
        let negative = positive - 1 - dt.days_in_month();
        self.rule().by_month_day.binary_search(&positive).is_ok()
            || self.rule().by_month_day.binary_search(&negative).is_ok()
    }

    pub(super) fn satisfies_by_week_day(&self, dt: DateTime) -> bool {
        if !self.has_by_week_day() {
            return true;
        }
        let wd = dt.weekday();
        self.rule().by_week_day.iter().any(|bywd| bywd.is_match(wd))
    }

    pub(super) fn satisfies_by_hour(&self, dt: DateTime) -> bool {
        !self.has_by_hour() || self.rule().by_hour.contains(&dt.hour())
    }

    pub(super) fn satisfies_by_minute(&self, dt: DateTime) -> bool {
        !self.has_by_minute() || self.rule().by_minute.contains(&dt.minute())
    }

    fn satisfies_by_second(&self, dt: DateTime) -> bool {
        !self.has_by_second() || self.rule().by_second.contains(&dt.second())
    }

    fn limit_by_month(&self, set: &mut RecurrenceSet) {
        if !self.has_by_month() {
            return;
        }
        set.retain(|dt| self.satisfies_by_month(*dt));
    }

    fn limit_by_year_day(&self, set: &mut RecurrenceSet) {
        if !self.has_by_year_day() {
            return;
        }
        set.retain(|dt| self.satisfies_by_year_day(*dt));
    }

    fn limit_by_month_day(&self, set: &mut RecurrenceSet) {
        if !self.has_by_month_day() {
            return;
        }
        set.retain(|dt| self.satisfies_by_month_day(*dt));
    }

    fn expand_by_month(&self, set: &mut RecurrenceSet) {
        if !self.has_by_month() {
            return;
        }
        set.expand(|dt| self.iter_by_month(dt))
    }

    fn expand_by_week(&self, set: &mut RecurrenceSet) {
        if !self.has_by_week() {
            return;
        }
        set.expand(|dt| self.iter_by_week(dt))
    }

    fn expand_by_year_day(&self, set: &mut RecurrenceSet) {
        if !self.has_by_year_day() {
            return;
        }
        set.expand(|dt| self.iter_by_year_day(dt))
    }

    fn expand_by_month_day(&self, set: &mut RecurrenceSet) {
        if !self.has_by_month_day() {
            return;
        }
        set.expand(|dt| self.iter_by_month_day(dt))
    }

    fn expand_by_week_day_yearly(&self, set: &mut RecurrenceSet) {
        if !self.has_by_week_day() {
            return;
        }
        set.expand(|dt| self.iter_by_week_day_yearly(dt))
    }

    fn expand_by_week_day_monthly(&self, set: &mut RecurrenceSet) {
        if !self.has_by_week_day() {
            return;
        }
        set.expand(|dt| self.iter_by_week_day_monthly(dt))
    }

    fn expand_by_week_day_weekly(&self, set: &mut RecurrenceSet) {
        if !self.has_by_week_day() {
            return;
        }
        set.expand(|dt| self.iter_by_week_day_weekly(dt))
    }

    fn expand_by_hour(&self, set: &mut RecurrenceSet) {
        if self.has_by_hour() {
            set.hours = Axis::Rule;
        }
    }

    fn expand_by_minute(&self, set: &mut RecurrenceSet) {
        if self.has_by_minute() {
            set.minutes = Axis::Rule;
        }
    }

    fn expand_by_second(&self, set: &mut RecurrenceSet) {
        if self.has_by_second() {
            set.seconds = Axis::Rule;
        }
    }

    fn iter_by_month(&self, dt: DateTime) -> impl Iterator<Item = DateTime> {
        let day = self.rule().civil_start.day();
        let day_is_replaced = self.has_by_week_day() || self.has_by_month_day();
        self.rule()
            .by_month
            .iter()
            .copied()
            .filter_map(move |month| {
                dt.with().month(month).day(day).build().ok().or_else(|| {
                    day_is_replaced
                        .then(|| dt.with().month(month).day(1).build().ok())
                        .flatten()
                })
            })
    }

    fn iter_by_week(&self, dt: DateTime) -> impl Iterator<Item = DateTime> {
        let rule = self.rule();
        let week_start = rule.week_start;
        let year = dt.year();
        let time = dt.time();
        let offsets = match rule.by_week_day.iter().fold(0u8, |mask, weekday| {
            mask | (1 << weekday.weekday().since(week_start.0))
        }) {
            0 => ALL_WEEKDAYS,
            mask => mask,
        };
        let first_offset = i64::from(offsets.trailing_zeros());
        let last_offset = i64::from(u8::BITS - 1 - offsets.leading_zeros());
        [year.saturating_sub(1), year, year.saturating_add(1)]
            .into_iter()
            .flat_map(move |week_year| {
                let weeks_in_year = week_start.weeks_in_year(week_year);
                rule.by_week.iter().filter_map(move |&week| {
                    let week = if week.is_negative() {
                        weeks_in_year.checked_add(week + 1)?
                    } else {
                        week
                    };
                    if (week_year < year && week != weeks_in_year)
                        || (week_year > year && week != 1)
                    {
                        return None;
                    }
                    WeekDate::new(week_start.0, week_year, week, week_start.0)?.date()
                })
            })
            .filter_map(move |first_day| match first_offset {
                0 => Some(first_day),
                offset => first_day.checked_add(offset.days()).ok(),
            })
            .flat_map(move |first_match| {
                (first_offset..=last_offset)
                    .zip(std::iter::successors(Some(first_match), |day| {
                        day.tomorrow().ok()
                    }))
                    .filter(move |(offset, day)| offsets & (1 << offset) != 0 && day.year() == year)
                    .map(move |(_, day)| day.to_datetime(time))
            })
    }

    fn iter_by_year_day(&self, dt: DateTime) -> impl Iterator<Item = DateTime> {
        let days_in_year = dt.days_in_year();
        self.rule()
            .by_year_day
            .iter()
            .copied()
            .filter_map(move |mut day| {
                if day.is_negative() {
                    day = days_in_year.checked_add(day + 1)?;
                }
                dt.with().day_of_year(day).build().ok()
            })
    }

    fn iter_by_month_day(&self, dt: DateTime) -> impl Iterator<Item = DateTime> {
        let days_in_month = dt.days_in_month();
        self.rule()
            .by_month_day
            .iter()
            .copied()
            .filter_map(move |mut day| {
                if day.is_negative() {
                    day = days_in_month.checked_add(day + 1)?;
                }
                dt.with().day(day).build().ok()
            })
    }

    fn iter_by_week_day_yearly(&self, dt: DateTime) -> impl Iterator<Item = DateTime> {
        let start = dt.first_of_year();
        let end = dt.last_of_year();
        self.rule()
            .by_week_day
            .iter()
            .copied()
            .flat_map(move |weekday| weekday.iter_yearly(start, end))
    }

    fn iter_by_week_day_monthly(&self, dt: DateTime) -> impl Iterator<Item = DateTime> {
        let start = dt.first_of_month();
        let end = dt.last_of_month();
        self.rule()
            .by_week_day
            .iter()
            .copied()
            .flat_map(move |weekday| weekday.iter_monthly(start, end))
    }

    fn iter_by_week_day_weekly(&self, dt: DateTime) -> impl Iterator<Item = DateTime> {
        let Some(start) = self.rule().week_start.first_of_week(dt.date()) else {
            return Either::Left(std::iter::empty());
        };
        let Some(end) = self.rule().week_start.last_of_week(dt.date()) else {
            return Either::Left(std::iter::empty());
        };
        let Ok(start) = dt.with().date(start).build() else {
            return Either::Left(std::iter::empty());
        };
        let Ok(end) = dt.with().date(end).build() else {
            return Either::Left(std::iter::empty());
        };

        Either::Right(
            self.rule()
                .by_week_day
                .iter()
                .copied()
                .flat_map(move |weekday| weekday.iter_weekly(start, end)),
        )
    }

    fn frequency(&self) -> ICalendarFrequency {
        self.rule().freq
    }

    fn rule(&self) -> &RecurrenceRuleInner {
        &self.rule.inner
    }
}
