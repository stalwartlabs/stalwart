/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{
    object::{
        JmapObject, calendar_event::CalendarEvent, contact::ContactCard, email::Email, mdn::Mdn,
    },
    request::{Call, RequestMethod},
};
use jmap_tools::{Key, Value};
use memchr::memmem;

const VEC_GROWTH: u64 = 3;
const KEPT_CAPACITY: u64 = 2;
const VALUE_BYTES: u64 = 512 / VEC_GROWTH;
const OBJECT_VALUES: u64 = 2;
const SEGMENT_BYTES: u64 = 48;
const COUNT_CHUNK: usize = u8::MAX as usize;
const SCAN_BLOCK: usize = 64;
const EVERY_BYTE: u64 = u64::MAX / 255;
const CASE_BITS: u64 = EVERY_BYTE * (b'{' - b'[') as u64;
const GATHER_BITS: u64 = 0x0102_0408_1020_4080;
const ODD_BITS: u64 = u64::MAX / 3 * 2;
const ESCAPED_SLASH: &[u8] = b"\\u002";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParseMemory {
    pub peak: u64,
    pub kept: u64,
}

impl ParseMemory {
    pub const MAX_PEAK_PER_BYTE: u64 = (VALUE_BYTES + 1) * VEC_GROWTH;

    pub fn upper_bound(json: &[u8]) -> Self {
        Self::new(
            json.count_value_starts(),
            json.count_bytes(|byte| matches!(byte, b'/' | b'\\')),
            json.len(),
        )
    }

    pub fn estimate(json: &[u8]) -> Self {
        let escaped_slashes = memmem::find_iter(json, ESCAPED_SLASH)
            .filter(|at| matches!(json.get(at + ESCAPED_SLASH.len()), Some(b'f' | b'F')))
            .count() as u64;
        Self::new(
            json.count_values(),
            json.count_bytes(|byte| byte == b'/') + escaped_slashes,
            json.len(),
        )
    }

    fn new(values: u64, segments: u64, text: usize) -> Self {
        let text = text as u64;
        let segments = segments * SEGMENT_BYTES;
        ParseMemory {
            peak: values * VALUE_BYTES * VEC_GROWTH + segments + text * VEC_GROWTH,
            kept: values * VALUE_BYTES * KEPT_CAPACITY + segments + text,
        }
    }

    const fn member_bytes<T: JmapObject>() -> u64 {
        size_of::<(
            Key<'static, T::Property>,
            Value<'static, T::Property, T::Element>,
        )>() as u64
    }
}

trait CountJson {
    fn count_bytes(&self, matches: impl Fn(u8) -> bool) -> u64;

    fn count_value_starts(&self) -> u64;

    fn count_values(&self) -> u64;
}

trait ByteMask {
    fn byte_mask(self, byte: u8) -> u64;
}

#[derive(Default)]
struct StringScan {
    in_string: bool,
    escaped: bool,
}

impl StringScan {
    fn count_values(&mut self, block: &[u8; SCAN_BLOCK]) -> u64 {
        if block.count_bytes(|byte| byte == b'"') != 0 {
            return self.count_values_between_quotes(block);
        }
        let backslashes = block
            .iter()
            .rev()
            .take_while(|&&byte| byte == b'\\')
            .count();
        let is_first_escaped = self.escaped && backslashes == SCAN_BLOCK;
        self.escaped = (backslashes % 2 == 1) != is_first_escaped;
        if self.in_string {
            0
        } else {
            block.count_value_starts()
        }
    }

    fn count_values_between_quotes(&mut self, block: &[u8; SCAN_BLOCK]) -> u64 {
        let (mut quotes, mut backslashes, mut values) = (0u64, 0u64, 0u64);
        for word in block.as_chunks::<8>().0.iter().rev() {
            let word = u64::from_le_bytes(*word);
            quotes = quotes << 8 | word.byte_mask(b'"');
            backslashes = backslashes << 8 | word.byte_mask(b'\\');
            values = values << 8 | word.byte_mask(b',') | (word | CASE_BITS).byte_mask(b'{');
        }

        let after_escape = u64::from(self.escaped);
        let starts = backslashes & !after_escape;
        let escapes = ((starts << 1 | ODD_BITS).wrapping_sub(starts)) ^ ODD_BITS;
        let escaped = escapes ^ (backslashes | after_escape);
        self.escaped = (escapes & backslashes) >> 63 == 1;

        let mut strings = quotes & !escaped;
        for shift in [1, 2, 4, 8, 16, 32] {
            strings ^= strings << shift;
        }
        if self.in_string {
            strings = !strings;
        }
        self.in_string = strings >> 63 == 1;
        u64::from((values & !strings).count_ones())
    }
}

impl CountJson for [u8] {
    fn count_bytes(&self, matches: impl Fn(u8) -> bool) -> u64 {
        self.chunks(COUNT_CHUNK)
            .map(|chunk| {
                u64::from(
                    chunk
                        .iter()
                        .fold(0u8, |count, &byte| count + u8::from(matches(byte))),
                )
            })
            .sum()
    }

    fn count_value_starts(&self) -> u64 {
        self.count_bytes(|byte| matches!(byte, b',' | b'[' | b'{'))
    }

    fn count_values(&self) -> u64 {
        let (blocks, rest) = self.as_chunks();
        let mut scan = StringScan::default();
        let mut last = [0; SCAN_BLOCK];
        for (to, from) in last.iter_mut().zip(rest) {
            *to = *from;
        }
        blocks
            .iter()
            .chain([&last])
            .map(|block| scan.count_values(block))
            .sum()
    }
}

impl ByteMask for u64 {
    fn byte_mask(self, byte: u8) -> u64 {
        let low_bits = EVERY_BYTE * 0x7f;
        let differs = self ^ (EVERY_BYTE * u64::from(byte));
        let equals = !(((differs & low_bits) + low_bits) | differs | low_bits);
        (equals >> 7).wrapping_mul(GATHER_BITS) >> 56
    }
}

const _: () = {
    assert!(ParseMemory::member_bytes::<Email>() <= VALUE_BYTES);
    assert!(ParseMemory::member_bytes::<ContactCard>() <= VALUE_BYTES);
    assert!(ParseMemory::member_bytes::<CalendarEvent>() <= VALUE_BYTES);
    assert!(size_of::<(String, Mdn)>() as u64 <= OBJECT_VALUES * VALUE_BYTES);
    assert!(size_of::<Call<RequestMethod<'static>>>() as u64 <= VALUE_BYTES);
};

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../../stalwart-tests/unit/jmap-proto/src/request/memory/tests.rs"]
mod tests;
