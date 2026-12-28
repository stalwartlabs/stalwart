/*
 * SPDX-FileCopyrightText: 2025 Andrew Gallant <jamslam@gmail.com> (https://github.com/BurntSushi/bttf)
 *
 * SPDX-License-Identifier: Unlicense OR MIT
 */

use super::{
    RecurrenceRule, RecurrenceRuleInner,
    sequence::{IntoI8Iter, IntoI16Iter, IntoI32Iter},
    weekday::{ByWeekday, IntoByWeekdayIter},
};
use crate::{
    common::timezone::ZonedDateTime,
    datecalc::{error::ValidationError, weekdate::WeekStart},
    icalendar::ICalendarFrequency,
};
use jiff::{Span, ToSpan, civil::Weekday};
use std::sync::Arc;

#[derive(Clone, Debug)]
pub struct RecurrenceRuleBuilder {
    freq: ICalendarFrequency,
    start: ZonedDateTime,
    until: Option<ZonedDateTime>,
    count: Option<u32>,
    interval: i32,
    by_month: Vec<i8>,
    by_week: Vec<i8>,
    by_year_day: Vec<i16>,
    by_month_day: Vec<i8>,
    by_week_day: Vec<ByWeekday>,
    by_hour: Vec<i8>,
    by_minute: Vec<i8>,
    by_second: Vec<i8>,
    by_set_pos: Vec<i32>,
    week_start: Weekday,
}

impl RecurrenceRuleBuilder {
    pub(super) fn new(freq: ICalendarFrequency, start: ZonedDateTime) -> RecurrenceRuleBuilder {
        RecurrenceRuleBuilder {
            freq,
            start,
            until: None,
            count: None,
            interval: 1,
            by_month: vec![],
            by_week: vec![],
            by_year_day: vec![],
            by_month_day: vec![],
            by_week_day: vec![],
            by_hour: vec![],
            by_minute: vec![],
            by_second: vec![],
            by_set_pos: vec![],
            week_start: Weekday::Monday,
        }
    }

    pub fn build(&self) -> Result<RecurrenceRule, ValidationError> {
        fn sort_and_dedup<T: Clone + Ord>(slice: &[T]) -> Box<[T]> {
            let mut vec = slice.to_vec();
            vec.sort();
            vec.dedup();
            vec.into_boxed_slice()
        }

        fn range<T: std::fmt::Display>(
            field: &str,
            value: T,
            start_idx: &str,
            end_idx: &str,
        ) -> ValidationError {
            ValidationError::InvalidFieldValueRange {
                field: field.to_string(),
                value: value.to_string(),
                start_idx: start_idx.to_string(),
                end_idx: end_idx.to_string(),
            }
        }

        if self.interval < 1 {
            return Err(ValidationError::InvalidFieldValue {
                field: "INTERVAL".to_string(),
                value: self.interval.to_string(),
            });
        }
        for &v in self.by_month.iter() {
            if !(1..=12).contains(&v) {
                return Err(range("BYMONTH", v, "1", "12"));
            }
        }
        for &v in self.by_week.iter() {
            if !((-53..=-1).contains(&v) || (1..=53).contains(&v)) {
                return Err(range("BYWEEKNO", v, "-53", "53"));
            }
        }
        for &v in self.by_year_day.iter() {
            if !((-366..=-1).contains(&v) || (1..=366).contains(&v)) {
                return Err(range("BYYEARDAY", v, "-366", "366"));
            }
        }
        for &v in self.by_month_day.iter() {
            if !((-31..=-1).contains(&v) || (1..=31).contains(&v)) {
                return Err(range("BYMONTHDAY", v, "-31", "31"));
            }
        }
        for &v in self.by_week_day.iter() {
            let nth = match v {
                ByWeekday::Any(_) => continue,
                ByWeekday::Numbered { nth, .. } => nth,
            };
            if !matches!(
                self.freq,
                ICalendarFrequency::Yearly | ICalendarFrequency::Monthly
            ) || (matches!(self.freq, ICalendarFrequency::Yearly) && !self.by_week.is_empty())
            {
                return Err(ValidationError::InvalidByRuleAndFrequency {
                    by_rule: "BYDAY".to_string(),
                    freq: self.freq,
                });
            }
            let (lo, hi) =
                if matches!(self.freq, ICalendarFrequency::Yearly) && self.by_month.is_empty() {
                    (53, "53")
                } else {
                    (5, "5")
                };
            if !((-lo..=-1).contains(&nth) || (1..=lo).contains(&nth)) {
                return Err(ValidationError::InvalidFieldValueRangeWithFreq {
                    field: "BYDAY".to_string(),
                    value: v.to_string(),
                    freq: self.freq,
                    start_idx: format!("-{hi}"),
                    end_idx: hi.to_string(),
                });
            }
        }
        for &v in self.by_hour.iter() {
            if !(0..=23).contains(&v) {
                return Err(range("BYHOUR", v, "0", "23"));
            }
        }
        for &v in self.by_minute.iter() {
            if !(0..=59).contains(&v) {
                return Err(range("BYMINUTE", v, "0", "59"));
            }
        }
        for &v in self.by_second.iter() {
            if !(0..=59).contains(&v) {
                return Err(range("BYSECOND", v, "0", "59"));
            }
        }
        for &v in self.by_set_pos.iter() {
            if !((-366..=-1).contains(&v) || (1..=366).contains(&v)) {
                return Err(range("BYSETPOS", v, "-366", "366"));
            }
        }

        let by_rule_freq = |by_rule: &str| ValidationError::InvalidByRuleAndFrequency {
            by_rule: by_rule.to_string(),
            freq: self.freq,
        };
        if !self.by_week.is_empty() && !matches!(self.freq, ICalendarFrequency::Yearly) {
            return Err(by_rule_freq("BYWEEKNO"));
        }
        if !self.by_year_day.is_empty()
            && matches!(
                self.freq,
                ICalendarFrequency::Monthly
                    | ICalendarFrequency::Weekly
                    | ICalendarFrequency::Daily
            )
        {
            return Err(by_rule_freq("BYYEARDAY"));
        }
        if !self.by_month_day.is_empty() && matches!(self.freq, ICalendarFrequency::Weekly) {
            return Err(by_rule_freq("BYMONTHDAY"));
        }

        if !self.by_set_pos.is_empty()
            && self.by_month.is_empty()
            && self.by_week.is_empty()
            && self.by_year_day.is_empty()
            && self.by_month_day.is_empty()
            && self.by_week_day.is_empty()
            && self.by_hour.is_empty()
            && self.by_minute.is_empty()
            && self.by_second.is_empty()
        {
            return Err(ValidationError::BySetPosWithoutByRule);
        }

        let interval = self
            .freq
            .span(self.interval)
            .ok_or(ValidationError::TooBigInterval(self.interval as u16))?;
        let inner = Arc::new(RecurrenceRuleInner {
            freq: self.freq,
            start: self.start,
            civil_start: self.start.naive_local(),
            until: self.until,
            count: self.count,
            interval,
            by_month: sort_and_dedup(&self.by_month),
            by_week: sort_and_dedup(&self.by_week),
            by_year_day: sort_and_dedup(&self.by_year_day),
            by_month_day: sort_and_dedup(&self.by_month_day),
            by_week_day: sort_and_dedup(&self.by_week_day),
            by_hour: sort_and_dedup(&self.by_hour),
            by_minute: sort_and_dedup(&self.by_minute),
            by_second: sort_and_dedup(&self.by_second),
            by_set_pos: sort_and_dedup(&self.by_set_pos),
            week_start: WeekStart(self.week_start),
        });
        Ok(RecurrenceRule { inner })
    }

    pub fn until(&mut self, until: ZonedDateTime) -> &mut RecurrenceRuleBuilder {
        self.until = Some(until);
        self
    }

    pub fn count(&mut self, count: u32) -> &mut RecurrenceRuleBuilder {
        self.count = Some(count);
        self
    }

    pub fn interval(&mut self, increment: i32) -> &mut RecurrenceRuleBuilder {
        self.interval = increment;
        self
    }

    pub(crate) fn by_month<I: IntoI8Iter>(&mut self, months: I) -> &mut RecurrenceRuleBuilder {
        self.by_month.extend(months.into_i8_iter());
        self
    }

    pub(crate) fn by_week<I: IntoI8Iter>(&mut self, weeks: I) -> &mut RecurrenceRuleBuilder {
        self.by_week.extend(weeks.into_i8_iter());
        self
    }

    pub(crate) fn by_year_day<I: IntoI16Iter>(&mut self, days: I) -> &mut RecurrenceRuleBuilder {
        self.by_year_day.extend(days.into_i16_iter());
        self
    }

    pub(crate) fn by_month_day<I: IntoI8Iter>(&mut self, days: I) -> &mut RecurrenceRuleBuilder {
        self.by_month_day.extend(days.into_i8_iter());
        self
    }

    pub(crate) fn by_week_day<I: IntoByWeekdayIter>(
        &mut self,
        week_days: I,
    ) -> &mut RecurrenceRuleBuilder {
        self.by_week_day.extend(week_days.into_by_weekday_iter());
        self
    }

    pub(crate) fn by_hour<I: IntoI8Iter>(&mut self, hours: I) -> &mut RecurrenceRuleBuilder {
        self.by_hour.extend(hours.into_i8_iter());
        self
    }

    pub(crate) fn by_minute<I: IntoI8Iter>(&mut self, minutes: I) -> &mut RecurrenceRuleBuilder {
        self.by_minute.extend(minutes.into_i8_iter());
        self
    }

    pub(crate) fn by_second<I: IntoI8Iter>(&mut self, seconds: I) -> &mut RecurrenceRuleBuilder {
        self.by_second.extend(seconds.into_i8_iter());
        self
    }

    pub(crate) fn by_set_position<I: IntoI32Iter>(
        &mut self,
        positions: I,
    ) -> &mut RecurrenceRuleBuilder {
        self.by_set_pos.extend(positions.into_i32_iter());
        self
    }

    pub fn week_start(&mut self, weekday: Weekday) -> &mut RecurrenceRuleBuilder {
        self.week_start = weekday;
        self
    }
}

impl ICalendarFrequency {
    fn span(self, interval: i32) -> Option<Span> {
        let base = match self {
            ICalendarFrequency::Yearly => 1.year(),
            ICalendarFrequency::Monthly => 1.month(),
            ICalendarFrequency::Weekly => 1.week(),
            ICalendarFrequency::Daily => 1.day(),
            ICalendarFrequency::Hourly => 1.hour(),
            ICalendarFrequency::Minutely => 1.minute(),
            ICalendarFrequency::Secondly => 1.second(),
        };
        base.checked_mul(i64::from(interval)).ok()
    }
}
