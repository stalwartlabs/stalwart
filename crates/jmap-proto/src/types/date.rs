/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use mail_parser::DateTime;
use std::{
    fmt::{self, Display},
    str::{FromStr, from_utf8},
};
use utils::text::CowStr;

#[derive(
    rkyv::Archive,
    rkyv::Serialize,
    rkyv::Deserialize,
    Debug,
    Default,
    Clone,
    PartialEq,
    Eq,
    Hash,
    PartialOrd,
    Ord,
)]
#[rkyv(derive(Debug), compare(PartialEq))]
pub struct UTCDate {
    pub year: u16,
    pub month: u8,
    pub day: u8,
    pub hour: u8,
    pub minute: u8,
    pub second: u8,
    pub tz_before_gmt: bool,
    pub tz_hour: u8,
    pub tz_minute: u8,
}

impl FromStr for UTCDate {
    type Err = ();

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let bytes = s.as_bytes();
        let has_offset = matches!(
            bytes,
            [.., b'Z' | b'z'] | [.., b'+' | b'-', _, _, b':', _, _]
        );
        if !has_offset || bytes.get(DATE_LEN) != Some(&b'T') {
            return Err(());
        }
        let DateTime {
            year,
            month,
            day,
            hour,
            minute,
            second,
            tz_before_gmt,
            tz_hour,
            tz_minute,
        } = DateTime::parse_rfc3339(s).ok_or(())?;

        Ok(UTCDate {
            year,
            month,
            day,
            hour,
            minute,
            second,
            tz_before_gmt,
            tz_hour,
            tz_minute,
        })
    }
}

impl UTCDate {
    fn text(&self) -> DateText {
        let mut text = DateText {
            bytes: [0; DATE_TEXT_CAPACITY],
            len: 0,
        };
        text.push_number(self.year, 4);
        text.push(b'-');
        text.push_number(self.month.into(), 2);
        text.push(b'-');
        text.push_number(self.day.into(), 2);
        text.push(b'T');
        text.push_number(self.hour.into(), 2);
        text.push(b':');
        text.push_number(self.minute.into(), 2);
        text.push(b':');
        text.push_number(self.second.into(), 2);
        if self.tz_hour != 0 || self.tz_minute != 0 {
            text.push(
                if self.tz_before_gmt && (self.tz_hour > 0 || self.tz_minute > 0) {
                    b'-'
                } else {
                    b'+'
                },
            );
            text.push_number(self.tz_hour.into(), 2);
            text.push(b':');
            text.push_number(self.tz_minute.into(), 2);
        } else {
            text.push(b'Z');
        }
        text
    }

    pub fn from_timestamp(timestamp: i64) -> Self {
        // Ported from http://howardhinnant.github.io/date_algorithms.html#civil_from_days
        let (z, seconds) = (
            timestamp.div_euclid(86400) + 719468,
            timestamp.rem_euclid(86400),
        );
        let era: i64 = (if z >= 0 { z } else { z - 146096 }) / 146097;
        let doe: u64 = (z - era * 146097) as u64; // [0, 146096]
        let yoe: u64 = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365; // [0, 399]
        let y: i64 = (yoe as i64) + era * 400;
        let doy: u64 = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
        let mp = (5 * doy + 2) / 153; // [0, 11]
        let d: u64 = doy - (153 * mp + 2) / 5 + 1; // [1, 31]
        let m: u64 = if mp < 10 { mp + 3 } else { mp - 9 }; // [1, 12]
        let (h, mn, s) = (seconds / 3600, (seconds / 60) % 60, seconds % 60);

        UTCDate {
            year: (y + i64::from(m <= 2)) as u16,
            month: m as u8,
            day: d as u8,
            hour: h as u8,
            minute: mn as u8,
            second: s as u8,
            tz_before_gmt: false,
            tz_hour: 0,
            tz_minute: 0,
        }
    }

    pub fn is_valid(&self) -> bool {
        (0..=23).contains(&self.tz_hour)
            && (1970..=3000).contains(&self.year)
            && (0..=59).contains(&self.tz_minute)
            && (1..=12).contains(&self.month)
            && (1..=31).contains(&self.day)
            && (0..=23).contains(&self.hour)
            && (0..=59).contains(&self.minute)
            && (0..=59).contains(&self.second)
    }

    pub fn timestamp(&self) -> i64 {
        // Ported from https://github.com/protocolbuffers/upb/blob/22182e6e/upb/json_decode.c#L982-L992
        let month = self.month as u32;
        let year_base = 4800; /* Before min year, multiple of 400. */
        let m_adj = month.wrapping_sub(3); /* March-based month. */
        let carry = i64::from(m_adj > month);
        let adjust = if carry > 0 { 12 } else { 0 };
        let y_adj = self.year as i64 + year_base - carry;
        let month_days = ((m_adj.wrapping_add(adjust)) * 62719 + 769) / 2048;
        let leap_days = y_adj / 4 - y_adj / 100 + y_adj / 400;
        (y_adj * 365 + leap_days + month_days as i64 + (self.day as i64 - 1) - 2472632) * 86400
            + self.hour as i64 * 3600
            + self.minute as i64 * 60
            + self.second as i64
            + ((self.tz_hour as i64 * 3600 + self.tz_minute as i64 * 60)
                * if self.tz_before_gmt { 1 } else { -1 })
    }
}

impl From<&ArchivedUTCDate> for UTCDate {
    fn from(value: &ArchivedUTCDate) -> Self {
        UTCDate {
            year: value.year.to_native(),
            month: value.month,
            day: value.day,
            hour: value.hour,
            minute: value.minute,
            second: value.second,
            tz_before_gmt: value.tz_before_gmt,
            tz_hour: value.tz_hour,
            tz_minute: value.tz_minute,
        }
    }
}

const DATE_LEN: usize = "2026-12-26".len();
const DATE_TEXT_CAPACITY: usize = 40;
const MAX_DIGITS: usize = 5;

struct DateText {
    bytes: [u8; DATE_TEXT_CAPACITY],
    len: usize,
}

impl DateText {
    fn push(&mut self, byte: u8) {
        if let Some(slot) = self.bytes.get_mut(self.len) {
            *slot = byte;
            self.len += 1;
        }
    }

    fn push_number(&mut self, value: u16, width: usize) {
        let mut digits = [0u8; MAX_DIGITS];
        let mut rest = value;
        let mut count = 0;
        for digit in digits.iter_mut().rev() {
            *digit = b'0' + (rest % 10) as u8;
            rest /= 10;
            count += 1;
            if rest == 0 {
                break;
            }
        }
        (count..width).for_each(|_| self.push(b'0'));
        if let Some((_, significant)) = digits.split_at_checked(MAX_DIGITS - count) {
            significant.iter().for_each(|&digit| self.push(digit));
        }
    }

    fn as_str(&self) -> &str {
        self.bytes
            .get(..self.len)
            .and_then(|bytes| from_utf8(bytes).ok())
            .unwrap_or_default()
    }
}

impl Display for UTCDate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.text().as_str())
    }
}

impl serde::Serialize for UTCDate {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        serializer.serialize_str(self.text().as_str())
    }
}

impl<'de> serde::Deserialize<'de> for UTCDate {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        UTCDate::from_str(&CowStr::deserialize(deserializer)?.0)
            .map_err(|_| serde::de::Error::custom("invalid JMAP UTCDate"))
    }
}

impl From<UTCDate> for u64 {
    fn from(value: UTCDate) -> Self {
        value.timestamp() as u64
    }
}

impl From<u64> for UTCDate {
    fn from(value: u64) -> Self {
        UTCDate::from_timestamp(value as i64)
    }
}

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../../stalwart-tests/unit/jmap-proto/src/types/date/tests.rs"]
mod tests;
