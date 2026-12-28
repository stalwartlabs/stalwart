/*
 * SPDX-FileCopyrightText: 2025 Andrew Gallant <jamslam@gmail.com> (https://github.com/BurntSushi/bttf)
 *
 * SPDX-License-Identifier: Unlicense OR MIT
 */

use jiff::{
    ToSpan,
    civil::{Date, Weekday},
};

#[derive(Clone, Copy, Debug)]
pub(crate) struct WeekStart(pub(crate) Weekday);

#[derive(Clone, Copy, Debug)]
pub(crate) struct WeekDate {
    start: Weekday,
    year: i16,
    week: i8,
    weekday: Weekday,
}

impl WeekDate {
    pub(crate) fn new(start: Weekday, year: i16, week: i8, weekday: Weekday) -> Option<WeekDate> {
        if !(1..=53).contains(&week) || (week == 53 && !WeekStart(start).is_long_year(year)) {
            return None;
        }
        if year == -9999 || year == 9999 {
            let start_of_year = WeekStart(start).first_of_year(year)?;
            let mut days = i32::from(week - 1) * 7;
            days += i32::from(weekday.since(start));
            if start_of_year.checked_add(days.days()).is_err() {
                return None;
            }
        }
        Some(WeekDate {
            start,
            year,
            week,
            weekday,
        })
    }

    #[cfg(all(test, stalwart_tests))]
    pub(crate) fn from_date(start: Weekday, date: Date) -> Option<WeekDate> {
        let mut start_of_year = WeekStart(start).first_of_year(date.year())?;
        if date < start_of_year {
            start_of_year = WeekStart(start).first_of_year(date.year() - 1)?;
        } else {
            let next = date.year() + 1;
            if let Some(next_start_of_year) = WeekStart(start).first_of_year(next)
                && date >= next_start_of_year
            {
                start_of_year = next_start_of_year;
            }
        }

        debug_assert!(date >= start_of_year);
        let diff_days = start_of_year.until(date).ok()?.get_days();
        let week = i8::try_from(diff_days / 7).ok()? + 1;
        let year = start_of_year.checked_add(4.days()).ok()?.year();
        let weekday = date.weekday();
        Some(WeekDate {
            start,
            year,
            week,
            weekday,
        })
    }

    pub(crate) fn date(self) -> Option<Date> {
        let start_of_year = WeekStart(self.start).first_of_year(self.year)?;
        let mut days = i32::from(self.week - 1) * 7;
        days += i32::from(self.weekday.since(self.start));
        start_of_year.checked_add(days.days()).ok()
    }
}

impl WeekStart {
    pub(crate) fn weeks_in_year(self, year: i16) -> i8 {
        if self.is_long_year(year) { 53 } else { 52 }
    }

    pub(crate) fn first_of_week(self, date: Date) -> Option<Date> {
        let wd = date.weekday();
        if self.0 == wd {
            Some(date)
        } else {
            date.nth_weekday(-1, self.0).ok()
        }
    }

    pub(crate) fn last_of_week(self, date: Date) -> Option<Date> {
        let last = self.0.wrapping_sub(1);
        let wd = date.weekday();
        if last == wd {
            Some(date)
        } else {
            date.nth_weekday(1, last).ok()
        }
    }

    fn is_long_year(self, year: i16) -> bool {
        let Ok(last) = Date::new(year, 12, 31) else {
            return false;
        };
        let weekday = last.weekday();
        weekday == self.0.wrapping_add(3)
            || (last.in_leap_year() && weekday == self.0.wrapping_add(4))
    }

    fn first_of_year(self, year: i16) -> Option<Date> {
        let date_in_first_week = Date::new(year, 1, 4).ok()?;
        let diff_from_start = date_in_first_week.weekday().since(self.0);
        date_in_first_week.checked_sub(diff_from_start.days()).ok()
    }
}

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../../stalwart-tests/unit/calcard/src/datecalc/weekdate/tests.rs"]
mod tests;
