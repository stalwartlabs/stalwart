/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::WriteXml;
use crate::schema::property::Rfc1123DateTime;
use mail_parser::{DOW, DateTime, MONTH};
use std::fmt::{self, Display, Formatter, Write};

const SECONDS_PER_DAY: u32 = 86_400;
const EPOCH_WEEKDAY: u32 = 4;
const YEAR_LEN: usize = 4;
const RFC1123_YEAR_START: usize = 12;
const RFC3339_YEAR_START: usize = 0;
const MAX_YEAR: u16 = 9999;
const PAIRS: [[u8; 2]; 100] = {
    let mut pairs = [[0; 2]; 100];
    let mut value = 0;
    while value < pairs.len() {
        pairs[value] = [b'0' + (value / 10) as u8, b'0' + (value % 10) as u8];
        value += 1;
    }
    pairs
};

pub(super) struct Rfc3339DateTime(pub i64);

trait Digits<const N: usize> {
    fn digits(self) -> [u8; N];
}

trait WriteDate: Write {
    fn write_date(&mut self, text: &[u8], year_start: usize, year: u16) -> fmt::Result;
}

impl Rfc1123DateTime {
    fn write_to(&self, out: &mut impl Write) -> fmt::Result {
        let dt = DateTime::from_timestamp(self.0);
        let weekday = u32::try_from(self.0).map_or_else(
            |_| dt.day_of_week(),
            |seconds| ((seconds / SECONDS_PER_DAY + EPOCH_WEEKDAY) % 7) as u8,
        );
        let name = |names: &[&str], index: u8| {
            names
                .get(usize::from(index))
                .and_then(|name| name.as_bytes().first_chunk())
                .copied()
                .unwrap_or_default()
        };
        let [w0, w1, w2] = name(DOW, weekday);
        let [o0, o1, o2] = name(MONTH, dt.month.saturating_sub(1));
        let [d0, d1] = dt.day.digits();
        let [y0, y1, y2, y3] = dt.year.digits();
        let [h0, h1] = dt.hour.digits();
        let [m0, m1] = dt.minute.digits();
        let [s0, s1] = dt.second.digits();

        out.write_date(
            &[
                w0, w1, w2, b',', b' ', d0, d1, b' ', o0, o1, o2, b' ', y0, y1, y2, y3, b' ', h0,
                h1, b':', m0, m1, b':', s0, s1, b' ', b'G', b'M', b'T',
            ],
            RFC1123_YEAR_START,
            dt.year,
        )
    }
}

impl Display for Rfc1123DateTime {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        self.write_to(f)
    }
}

impl WriteXml for Rfc1123DateTime {
    fn write_xml(&self, out: &mut String) {
        let _ = self.write_to(out);
    }
}

impl WriteXml for Rfc3339DateTime {
    fn write_xml(&self, out: &mut String) {
        let dt = DateTime::from_timestamp(self.0);
        let [y0, y1, y2, y3] = dt.year.digits();
        let [o0, o1] = dt.month.digits();
        let [d0, d1] = dt.day.digits();
        let [h0, h1] = dt.hour.digits();
        let [m0, m1] = dt.minute.digits();
        let [s0, s1] = dt.second.digits();

        let _ = out.write_date(
            &[
                y0, y1, y2, y3, b'-', o0, o1, b'-', d0, d1, b'T', h0, h1, b':', m0, m1, b':', s0,
                s1, b'Z',
            ],
            RFC3339_YEAR_START,
            dt.year,
        );
    }
}

impl Digits<2> for u8 {
    fn digits(self) -> [u8; 2] {
        PAIRS.get(usize::from(self)).copied().unwrap_or_default()
    }
}

impl Digits<4> for u16 {
    fn digits(self) -> [u8; 4] {
        let pair = |value: u16| PAIRS.get(usize::from(value)).copied().unwrap_or_default();
        let ([y0, y1], [y2, y3]) = (pair(self / 100), pair(self % 100));
        [y0, y1, y2, y3]
    }
}

impl<W: Write> WriteDate for W {
    fn write_date(&mut self, text: &[u8], year_start: usize, year: u16) -> fmt::Result {
        let text = str::from_utf8(text).map_err(|_| fmt::Error)?;
        if year <= MAX_YEAR {
            return self.write_str(text);
        }
        let (before, rest) = text.split_at_checked(year_start).ok_or(fmt::Error)?;
        self.write_str(before)?;
        self.write_str(itoa::Buffer::new().format(year))?;
        self.write_str(rest.get(YEAR_LEN..).ok_or(fmt::Error)?)
    }
}
