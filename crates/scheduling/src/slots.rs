/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::schedule::{local_day_and_seconds, local_timestamp};
use calcard::common::timezone::Tz;

#[derive(Debug, Clone, Copy)]
pub struct SlotRules {
    pub duration: i64,
    pub step: i64,
    pub buffer_before: i64,
    pub buffer_after: i64,
    pub earliest: i64,
    pub latest: i64,
    pub tz: Tz,
}

impl SlotRules {
    pub fn starts(&self, open: &[(i64, i64)], busy: &[(i64, i64)], out: &mut Vec<i64>) {
        if self.duration <= 0 || self.step <= 0 {
            return;
        }
        for &(open_start, open_end) in open {
            let floor = open_start.max(self.earliest);
            let mut start = floor;
            let mut current_day = None;
            loop {
                let (day, second_of_day) = local_day_and_seconds(self.tz, start);
                if current_day.is_some_and(|current| current != day) {
                    current_day = Some(day);
                    if let Some(midnight) = local_timestamp(self.tz, day, 0)
                        && midnight >= floor
                        && midnight < start
                    {
                        start = midnight;
                        continue;
                    }
                }
                current_day = Some(day);
                let offset = second_of_day.rem_euclid(self.step);
                if offset != 0 {
                    start += self.step - offset;
                    continue;
                }
                if start + self.duration > open_end || start > self.latest {
                    break;
                }
                if self.is_free(busy, start) {
                    out.push(start);
                }
                start += self.step;
            }
        }
    }

    pub fn offered_starts(&self, offered: &[i64], busy: &[(i64, i64)], out: &mut Vec<i64>) {
        out.extend(offered.iter().copied().filter(|&start| {
            start >= self.earliest && start <= self.latest && self.is_free(busy, start)
        }));
    }

    pub fn is_free(&self, busy: &[(i64, i64)], start: i64) -> bool {
        !overlaps(
            busy,
            start - self.buffer_before,
            start + self.duration + self.buffer_after,
        )
    }

    pub fn is_preferred(&self, busy: &[(i64, i64)], start: i64) -> bool {
        let before = start - self.buffer_before;
        let after = start + self.duration + self.buffer_after;
        let index = busy.partition_point(|&(_, end)| end < before - self.step);
        busy.get(index..)
            .unwrap_or_default()
            .iter()
            .take_while(|&&(busy_start, _)| busy_start <= after + self.step)
            .any(|&(busy_start, busy_end)| {
                (busy_end <= before && busy_end >= before - self.step)
                    || (busy_start >= after && busy_start <= after + self.step)
            })
    }
}

pub fn overlaps(busy: &[(i64, i64)], start: i64, end: i64) -> bool {
    let index = busy.partition_point(|&(_, busy_end)| busy_end <= start);
    busy.get(index)
        .is_some_and(|&(busy_start, _)| busy_start < end)
}

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../stalwart-tests/unit/scheduling/src/slots/tests.rs"]
mod tests;
