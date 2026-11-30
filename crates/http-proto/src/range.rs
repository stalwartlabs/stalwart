/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use std::ops::Range;

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum ByteRange {
    Offset { start: u64, end: Option<u64> },
    Suffix(u64),
}

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub struct ContentRange {
    pub start: u64,
    pub total: u64,
}

impl ByteRange {
    pub fn parse(value: &str) -> Option<Self> {
        let (unit, spec) = value.split_once('=')?;
        if !unit.trim().eq_ignore_ascii_case("bytes") || spec.contains(',') {
            return None;
        }

        let (start, end) = spec.split_once('-')?;
        let (start, end) = (start.trim(), end.trim());

        if !start.is_empty() {
            let start = start.parse::<u64>().ok()?;
            let end = if !end.is_empty() {
                let end = end.parse::<u64>().ok()?;
                if end < start {
                    return None;
                }
                Some(end)
            } else {
                None
            };

            Some(ByteRange::Offset { start, end })
        } else {
            end.parse::<u64>().ok().map(ByteRange::Suffix)
        }
    }

    pub fn resolve(&self, size: u64) -> Option<Range<u64>> {
        match self {
            ByteRange::Offset { start, end } if *start < size => {
                Some(*start..end.map_or(size, |end| std::cmp::min(end.saturating_add(1), size)))
            }
            ByteRange::Suffix(length) if *length > 0 && size > 0 => {
                Some(size.saturating_sub(*length)..size)
            }
            _ => None,
        }
    }
}

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../stalwart-tests/unit/http-proto/src/range/tests.rs"]
mod tests;
