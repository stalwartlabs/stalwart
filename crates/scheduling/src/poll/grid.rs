/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::schedule::{local_day_and_seconds, local_timestamp};
use calcard::common::timezone::Tz;
use encodify::base64::STANDARD;
use registry::schema::structs::PollGrid;

pub(crate) const MIN_CELL: u64 = 300;
pub(crate) const MAX_CELLS: usize = 24_576;
const CELLS_PER_BYTE: usize = 4;

pub(crate) const CELL_NONE: u8 = 0;
pub(crate) const CELL_IF_NEED_BE: u8 = 1;
pub(crate) const CELL_YES: u8 = 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct GridLayout {
    pub first_day: i32,
    pub days: u32,
    pub day_start: u32,
    pub cell: u32,
    pub cells_per_day: u32,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Availability(Vec<u8>);

impl GridLayout {
    pub fn new(grid: &PollGrid, max_range: u64) -> Option<Self> {
        let first_day = grid.start_date.days();
        let days = u32::try_from(
            grid.end_date
                .days()
                .checked_sub(first_day)?
                .checked_add(1)?,
        )
        .ok()
        .filter(|days| *days > 0 && u64::from(*days - 1) * 86_400 <= max_range)?;
        let day_start = u32::from(grid.day_start.minutes()) * 60;
        let day_end = u32::from(grid.day_end.minutes()) * 60;
        let cell = u32::try_from(grid.cell_duration.as_secs())
            .ok()
            .filter(|cell| u64::from(*cell) >= MIN_CELL)?;
        let cells_per_day = day_end.checked_sub(day_start)? / cell;
        let layout = GridLayout {
            first_day,
            days,
            day_start,
            cell,
            cells_per_day,
        };
        (cells_per_day > 0 && layout.cells() <= MAX_CELLS).then_some(layout)
    }

    pub fn cells(&self) -> usize {
        self.days as usize * self.cells_per_day as usize
    }

    fn byte_len(&self) -> usize {
        self.cells().div_ceil(CELLS_PER_BYTE)
    }

    pub fn cell_start(&self, tz: Tz, index: usize) -> Option<i64> {
        let per_day = self.cells_per_day as usize;
        let day = self.first_day + i32::try_from(index / per_day).ok()?;
        let offset = self.day_start + u32::try_from(index % per_day).ok()? * self.cell;
        local_timestamp(tz, day, u16::try_from(offset / 60).ok()?)
            .map(|start| start + i64::from(offset % 60))
    }

    pub fn window(&self, tz: Tz, start: i64, duration: u64) -> Option<std::ops::Range<usize>> {
        let (day, seconds) = local_day_and_seconds(tz, start);
        let day = u32::try_from(day.checked_sub(self.first_day)?).ok()?;
        let offset = u32::try_from(seconds)
            .ok()?
            .checked_sub(self.day_start)
            .filter(|offset| offset % self.cell == 0)?;
        let first = offset / self.cell;
        let count = u32::try_from(duration.div_ceil(u64::from(self.cell))).ok()?;
        if day >= self.days || count == 0 || first.checked_add(count)? > self.cells_per_day {
            return None;
        }
        let begin = day as usize * self.cells_per_day as usize + first as usize;
        Some(begin..begin + count as usize)
    }

    pub fn last_start(&self, tz: Tz) -> Option<i64> {
        self.cell_start(tz, self.cells().checked_sub(1)?)
    }
}

impl Availability {
    pub fn decode(layout: &GridLayout, encoded: &str) -> Option<Self> {
        let byte_len = layout.byte_len();
        if encoded.len() != byte_len.div_ceil(3) * 4 {
            return None;
        }
        let bytes = STANDARD.decode(encoded.as_bytes()).ok()?;
        if bytes.len() != byte_len {
            return None;
        }
        let cells = layout.cells();
        let used_in_last = cells - (byte_len.saturating_sub(1)) * CELLS_PER_BYTE;
        let (last, full) = bytes.split_last()?;
        let valid_cells = |byte: u8, count: usize| {
            (0..CELLS_PER_BYTE).all(|slot| {
                let value = (byte >> (slot * 2)) & 0b11;
                if slot < count {
                    value <= CELL_YES
                } else {
                    value == CELL_NONE
                }
            })
        };
        (full.iter().all(|byte| valid_cells(*byte, CELLS_PER_BYTE))
            && valid_cells(*last, used_in_last))
        .then_some(Availability(bytes))
    }

    pub fn cell(&self, index: usize) -> u8 {
        self.0
            .get(index / CELLS_PER_BYTE)
            .map_or(CELL_NONE, |byte| {
                (byte >> ((index % CELLS_PER_BYTE) * 2)) & 0b11
            })
    }

    pub fn min_over(&self, cells: std::ops::Range<usize>) -> u8 {
        cells
            .map(|index| self.cell(index))
            .min()
            .unwrap_or(CELL_NONE)
    }

    pub fn answer_counts(&self) -> (u64, u64) {
        let mut yes = 0;
        let mut if_need_be = 0;
        for byte in &self.0 {
            for slot in 0..CELLS_PER_BYTE {
                match (byte >> (slot * 2)) & 0b11 {
                    CELL_YES => yes += 1,
                    CELL_IF_NEED_BE => if_need_be += 1,
                    _ => {}
                }
            }
        }
        (yes, if_need_be)
    }

    pub fn is_blank(&self) -> bool {
        self.0.iter().all(|byte| *byte == 0)
    }
}

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../../stalwart-tests/unit/scheduling/src/poll/grid/tests.rs"]
mod tests;
