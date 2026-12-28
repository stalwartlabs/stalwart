/*
 * SPDX-FileCopyrightText: 2025 Andrew Gallant <jamslam@gmail.com> (https://github.com/BurntSushi/bttf)
 *
 * SPDX-License-Identifier: Unlicense OR MIT
 */

mod builder;
mod expander;
mod iter;
mod sequence;
mod set;
mod weekday;

pub use builder::RecurrenceRuleBuilder;
pub(crate) use iter::RecurrenceDates;
pub use iter::RecurrenceIter;
pub use sequence::{IntoI8Iter, IntoI16Iter, IntoI32Iter};
pub use weekday::{ByWeekday, IntoByWeekdayIter};

use crate::{
    common::timezone::{Tz, ZonedDateTime},
    datecalc::weekdate::WeekStart,
    icalendar::ICalendarFrequency,
};
use jiff::{Span, civil::DateTime};
use std::sync::Arc;

pub(crate) const MAX_ITER_LOOP: u32 = 100_000;

pub(crate) const MAX_PERIOD_CANDIDATES: usize = 100_000;

pub(crate) const MAX_EXPANSION_WORK: usize = 10_000_000;

pub(crate) const MAX_UNPRODUCTIVE_WORK: usize = 1_000_000;

#[derive(Clone, Debug)]
pub struct RecurrenceRule {
    inner: Arc<RecurrenceRuleInner>,
}

#[derive(Debug)]
struct RecurrenceRuleInner {
    freq: ICalendarFrequency,
    start: ZonedDateTime,
    civil_start: DateTime,
    until: Option<ZonedDateTime>,
    count: Option<u32>,
    interval: Span,
    by_month: Box<[i8]>,
    by_week: Box<[i8]>,
    by_year_day: Box<[i16]>,
    by_month_day: Box<[i8]>,
    by_week_day: Box<[ByWeekday]>,
    by_hour: Box<[i8]>,
    by_minute: Box<[i8]>,
    by_second: Box<[i8]>,
    by_set_pos: Box<[i32]>,
    week_start: WeekStart,
}

impl RecurrenceRule {
    pub fn builder(freq: ICalendarFrequency, start: ZonedDateTime) -> RecurrenceRuleBuilder {
        RecurrenceRuleBuilder::new(freq, start)
    }

    pub fn tz(&self) -> Tz {
        self.inner.start.timezone()
    }
}

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../../../stalwart-tests/unit/calcard/src/datecalc/recurrence/tests.rs"]
mod tests;
