/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use mail_parser::MessageParser;
use memchr::{memchr, memchr_iter};

pub struct CrlfConversion {
    len: usize,
}

impl CrlfConversion {
    pub fn required_for(raw_message: &[u8]) -> Option<Self> {
        bare_lf_positions(raw_message).next()?;
        if memchr(0, raw_message).is_some() || has_binary_part(raw_message) {
            return None;
        }
        Some(CrlfConversion {
            len: raw_message.len() + bare_lf_positions(raw_message).count(),
        })
    }

    pub fn converted_len(&self) -> usize {
        self.len
    }

    pub fn convert(&self, raw_message: &[u8]) -> Vec<u8> {
        let mut converted = Vec::with_capacity(self.len);
        let mut start = 0;
        for pos in bare_lf_positions(raw_message) {
            converted.extend_from_slice(raw_message.get(start..pos).unwrap_or_default());
            converted.push(b'\r');
            start = pos;
        }
        converted.extend_from_slice(raw_message.get(start..).unwrap_or_default());
        converted
    }
}

fn bare_lf_positions(bytes: &[u8]) -> impl Iterator<Item = usize> {
    memchr_iter(b'\n', bytes)
        .filter(|pos| pos.checked_sub(1).and_then(|prev| bytes.get(prev)) != Some(&b'\r'))
}

fn has_binary_part(raw_message: &[u8]) -> bool {
    MessageParser::new()
        .parse(raw_message)
        .is_some_and(|message| {
            message.parts().any(|part| {
                part.content_transfer_encoding().is_some_and(|encoding| {
                    encoding
                        .split(['(', ')'])
                        .any(|token| token.trim().eq_ignore_ascii_case("binary"))
                })
            })
        })
}

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../../stalwart-tests/unit/email/src/message/crlf/tests.rs"]
mod tests;
