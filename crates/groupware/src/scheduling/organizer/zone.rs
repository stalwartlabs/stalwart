/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::scheduling::{InstanceId, ItipDateTime, ItipEntryValue, ItipSnapshot, ItipTimeKind};
use calcard::{common::timezone::Tz, icalendar::ICalendarProperty};
use jiff::Timestamp;
use std::mem;

const COMPARED_SECONDS: i64 = 30 * 366 * 86_400;

impl ItipSnapshot<'_> {
    pub(super) fn has_other_zone(&self, instance_id: &InstanceId, old: &ItipSnapshot<'_>) -> bool {
        let repeats = || {
            matches!(instance_id, InstanceId::Recurrence(id) if id.this_and_future)
                || self
                    .entries
                    .iter()
                    .any(|entry| entry.name == &ICalendarProperty::Rrule)
        };
        self.entries.iter().any(|entry| {
            let is_start = entry.name == &ICalendarProperty::Dtstart;
            if !is_start
                && !matches!(
                    entry.name,
                    ICalendarProperty::Dtend | ICalendarProperty::Due
                )
            {
                return false;
            }
            match (&entry.value, old.entries.get(entry).map(|old| &old.value)) {
                (ItipEntryValue::DateTime(date), Some(ItipEntryValue::DateTime(old))) => {
                    date.has_other_offset(old, is_start && repeats())
                }
                _ => false,
            }
        })
    }
}

impl ItipDateTime<'_> {
    fn has_other_offset(&self, old: &ItipDateTime<'_>, repeats: bool) -> bool {
        if self.tz_code == old.tz_code && self.date.has_time() == old.date.has_time() {
            return false;
        }
        let kind = ItipTimeKind::of(self.date);
        if kind != ItipTimeKind::of(old.date) {
            return true;
        }
        let (Some(tz), Some(old_tz)) = (Tz::from_id(self.tz_code), Tz::from_id(old.tz_code)) else {
            return true;
        };
        kind == ItipTimeKind::DateTime
            && (tz.is_floating() != old_tz.is_floating()
                || tz.offset_at_unix(self.timestamp) != old_tz.offset_at_unix(self.timestamp)
                || (repeats
                    && !tz
                        .offset_changes(self.timestamp)
                        .eq(old_tz.offset_changes(self.timestamp))))
    }
}

trait OffsetChanges {
    fn offset_changes(&self, start: i64) -> impl Iterator<Item = (i64, i32)>;
}

impl OffsetChanges for Tz {
    fn offset_changes(&self, start: i64) -> impl Iterator<Item = (i64, i32)> {
        let mut offset = self.offset_at_unix(start);
        self.time_zone()
            .zip(Timestamp::from_second(start).ok())
            .into_iter()
            .flat_map(|(tz, start)| tz.following(start))
            .map(|change| (change.timestamp().as_second(), change.offset().seconds()))
            .take_while(move |(time, _)| *time - start < COMPARED_SECONDS)
            .filter(move |(_, new_offset)| mem::replace(&mut offset, *new_offset) != *new_offset)
    }
}
