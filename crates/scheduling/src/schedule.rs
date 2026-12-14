/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use calcard::common::timezone::Tz;
pub use groupware::calendar::working_hours::resolve_tz;
use groupware::calendar::working_hours::weekday_index;
use jiff::{
    Timestamp,
    civil::{Date, DateTime, Time},
    tz::Offset,
};
use registry::{
    schema::{
        enums::TimeZone,
        structs::{BookingSchedule, WorkingHours, WorkingHoursSlot},
    },
    types::localtime::LocalDate,
};

pub const SECONDS_PER_DAY: i64 = 86_400;
const MINUTES_PER_DAY: u16 = 1440;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenSchedule {
    tz: Tz,
    weekly: Vec<(u8, u16, u16)>,
    overrides: Vec<(i32, Vec<(u16, u16)>)>,
    time_off: Vec<(i64, i64)>,
}

impl OpenSchedule {
    pub fn always(tz: Tz) -> Self {
        OpenSchedule {
            tz,
            weekly: (0..7).map(|day| (day, 0, MINUTES_PER_DAY)).collect(),
            overrides: Vec::new(),
            time_off: Vec::new(),
        }
    }

    pub fn closed(tz: Tz) -> Self {
        OpenSchedule {
            tz,
            weekly: Vec::new(),
            overrides: Vec::new(),
            time_off: Vec::new(),
        }
    }

    pub fn from_booking(schedule: &BookingSchedule, fallback_tz: Option<TimeZone>) -> Self {
        let weekly = weekly_intervals(schedule.weekly_hours.iter());
        let mut overrides = schedule
            .date_overrides
            .iter()
            .map(|day| {
                let mut intervals = day
                    .intervals
                    .iter()
                    .map(|interval| (interval.start.minutes(), interval.end.minutes()))
                    .filter(|(start, end)| start < end && *end <= MINUTES_PER_DAY)
                    .collect::<Vec<_>>();
                intervals.sort_unstable();
                (day.date.days(), intervals)
            })
            .collect::<Vec<_>>();
        overrides.sort_unstable_by_key(|(date, _)| *date);
        overrides.dedup_by_key(|(date, _)| *date);
        let mut time_off = schedule
            .time_off
            .iter()
            .map(|period| (period.start.timestamp(), period.end.timestamp()))
            .filter(|(start, end)| start < end)
            .collect::<Vec<_>>();
        time_off.sort_unstable();

        OpenSchedule {
            tz: resolve_tz(schedule.time_zone.or(fallback_tz)),
            weekly,
            overrides,
            time_off,
        }
    }

    pub fn from_working_hours(hours: &WorkingHours, fallback_tz: Option<TimeZone>) -> Self {
        OpenSchedule {
            tz: resolve_tz(hours.time_zone.or(fallback_tz)),
            weekly: weekly_intervals(hours.slots.iter()),
            overrides: Vec::new(),
            time_off: Vec::new(),
        }
    }

    pub fn tz(&self) -> Tz {
        self.tz
    }

    pub fn open_intervals(&self, start: i64, end: i64, out: &mut Vec<(i64, i64)>) {
        if start >= end {
            return;
        }
        let first = local_day(self.tz, start) - 1;
        let last = local_day(self.tz, end) + 1;
        let begin = out.len();
        for day in first..=last {
            let intervals = match self.overrides.binary_search_by_key(&day, |(date, _)| *date) {
                Ok(index) => self
                    .overrides
                    .get(index)
                    .map(|(_, intervals)| intervals.as_slice())
                    .unwrap_or_default(),
                Err(_) => {
                    let weekday = weekday_of(day);
                    let from = self.weekly.partition_point(|(d, _, _)| *d < weekday);
                    let to = self.weekly.partition_point(|(d, _, _)| *d <= weekday);
                    for &(_, from_minute, to_minute) in
                        self.weekly.get(from..to).unwrap_or_default()
                    {
                        self.push_interval(day, from_minute, to_minute, start, end, out);
                    }
                    continue;
                }
            };
            for &(from_minute, to_minute) in intervals {
                self.push_interval(day, from_minute, to_minute, start, end, out);
            }
        }
        merge_intervals(out, begin);
        if !self.time_off.is_empty() {
            subtract_intervals(out, begin, &self.time_off);
        }
    }

    fn push_interval(
        &self,
        day: i32,
        from: u16,
        to: u16,
        start: i64,
        end: i64,
        out: &mut Vec<(i64, i64)>,
    ) {
        if let (Some(from), Some(to)) = (
            local_timestamp(self.tz, day, from),
            local_timestamp(self.tz, day, to),
        ) {
            let from = from.max(start);
            let to = to.min(end);
            if from < to {
                out.push((from, to));
            }
        }
    }
}

fn weekly_intervals<'x>(slots: impl Iterator<Item = &'x WorkingHoursSlot>) -> Vec<(u8, u16, u16)> {
    let mut weekly = Vec::new();
    for slot in slots {
        let (start, end) = (slot.start.minutes(), slot.end.minutes());
        if start >= end || end > MINUTES_PER_DAY {
            continue;
        }
        for day in slot.days.iter() {
            weekly.push((weekday_index(*day), start, end));
        }
    }
    weekly.sort_unstable();
    weekly.dedup_by(|next, prev| {
        if next.0 == prev.0 && next.1 <= prev.2 {
            prev.2 = prev.2.max(next.2);
            true
        } else {
            false
        }
    });
    weekly
}

pub fn merge_intervals(intervals: &mut Vec<(i64, i64)>, begin: usize) {
    let Some(tail) = intervals.get_mut(begin..) else {
        return;
    };
    tail.sort_unstable();
    let mut write = begin;
    for read in begin..intervals.len() {
        let Some(&(start, end)) = intervals.get(read) else {
            break;
        };
        if write > begin
            && let Some(last) = intervals.get_mut(write - 1)
            && start <= last.1
        {
            last.1 = last.1.max(end);
            continue;
        }
        if let Some(slot) = intervals.get_mut(write) {
            *slot = (start, end);
        }
        write += 1;
    }
    intervals.truncate(write);
}

pub fn subtract_intervals(intervals: &mut Vec<(i64, i64)>, begin: usize, remove: &[(i64, i64)]) {
    let source = intervals.split_off(begin);
    for (mut start, end) in source {
        for &(remove_start, remove_end) in remove {
            if remove_end <= start || remove_start >= end {
                continue;
            }
            if remove_start > start {
                intervals.push((start, remove_start));
            }
            start = start.max(remove_end);
            if start >= end {
                break;
            }
        }
        if start < end {
            intervals.push((start, end));
        }
    }
}

pub fn intersect_intervals(left: &[(i64, i64)], right: &[(i64, i64)], out: &mut Vec<(i64, i64)>) {
    let (mut left, mut right) = (left.iter().peekable(), right.iter().peekable());
    while let (Some(&&(a_start, a_end)), Some(&&(b_start, b_end))) = (left.peek(), right.peek()) {
        let start = a_start.max(b_start);
        let end = a_end.min(b_end);
        if start < end {
            out.push((start, end));
        }
        if a_end < b_end {
            left.next();
        } else {
            right.next();
        }
    }
}

pub fn local_day(tz: Tz, timestamp: i64) -> i32 {
    Timestamp::from_second(timestamp)
        .ok()
        .map(|timestamp| days_of(tz.from_timestamp(timestamp).naive_local().date()))
        .unwrap_or_default()
}

pub fn local_day_and_seconds(tz: Tz, timestamp: i64) -> (i32, i64) {
    Timestamp::from_second(timestamp)
        .ok()
        .map(|timestamp| {
            let local = tz.from_timestamp(timestamp).naive_local();
            let time = local.time();
            (
                days_of(local.date()),
                i64::from(time.hour()) * 3600
                    + i64::from(time.minute()) * 60
                    + i64::from(time.second()),
            )
        })
        .unwrap_or_default()
}

pub fn local_seconds_of_day(tz: Tz, timestamp: i64) -> i64 {
    Timestamp::from_second(timestamp)
        .ok()
        .map(|timestamp| {
            let time = tz.from_timestamp(timestamp).naive_local().time();
            i64::from(time.hour()) * 3600 + i64::from(time.minute()) * 60 + i64::from(time.second())
        })
        .unwrap_or_default()
}

pub fn local_timestamp(tz: Tz, day: i32, minutes: u16) -> Option<i64> {
    let date = date_of(day)?;
    let local = if minutes >= MINUTES_PER_DAY {
        date.tomorrow().ok()?.to_datetime(Time::midnight())
    } else {
        let hour = i8::try_from(minutes / 60).ok()?;
        let minute = i8::try_from(minutes % 60).ok()?;
        DateTime::from_parts(date, Time::new(hour, minute, 0, 0).ok()?)
    };
    tz.from_local(local).map(|zoned| zoned.timestamp())
}

pub fn date_of(day: i32) -> Option<Date> {
    Timestamp::from_second(i64::from(day) * SECONDS_PER_DAY)
        .ok()
        .map(|timestamp| Offset::UTC.to_datetime(timestamp).date())
}

pub fn days_of(date: Date) -> i32 {
    Offset::UTC
        .to_timestamp(date.to_datetime(Time::midnight()))
        .ok()
        .and_then(|timestamp| i32::try_from(timestamp.as_second().div_euclid(SECONDS_PER_DAY)).ok())
        .unwrap_or_default()
}

pub fn local_date_string(day: i32) -> String {
    LocalDate::from_days(day).to_string()
}

pub fn weekday_of(day: i32) -> u8 {
    u8::try_from((i64::from(day) + 3).rem_euclid(7)).unwrap_or_default()
}

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../stalwart-tests/unit/scheduling/src/schedule/tests.rs"]
mod tests;
