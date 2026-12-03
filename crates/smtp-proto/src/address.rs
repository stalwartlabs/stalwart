/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use std::fmt::{self, Display, Write};

use crate::request::scan::is_atext_byte;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EnvelopeAddress<'x> {
    local_part: &'x str,
    domain: Option<&'x str>,
    quoted: bool,
}

impl<'x> EnvelopeAddress<'x> {
    pub fn new(address: &'x str) -> Self {
        let (local_part, domain) = match address.rsplit_once('@') {
            Some((local_part, domain)) => (local_part, Some(domain)),
            None => (address, None),
        };

        EnvelopeAddress {
            local_part,
            domain,
            quoted: !(is_dot_string(local_part) || local_part.is_empty() && domain.is_none()),
        }
    }

    pub fn parse(address: &'x str) -> Option<Self> {
        let address = Self::new(address);
        (address
            .local_part
            .bytes()
            .all(|ch| ch >= b' ' && ch != 0x7f)
            && address.domain.is_none_or(is_domain))
        .then_some(address)
    }
}

impl Display for EnvelopeAddress<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.quoted {
            f.write_char('"')?;
            for segment in self.local_part.split_inclusive(['"', '\\']) {
                if let Some(run) = segment.strip_suffix('"') {
                    f.write_str(run)?;
                    f.write_str("\\\"")?;
                } else if let Some(run) = segment.strip_suffix('\\') {
                    f.write_str(run)?;
                    f.write_str("\\\\")?;
                } else {
                    f.write_str(segment)?;
                }
            }
            f.write_char('"')?;
        } else {
            f.write_str(self.local_part)?;
        }

        if let Some(domain) = self.domain {
            f.write_char('@')?;
            f.write_str(domain)?;
        }

        Ok(())
    }
}

fn is_dot_string(value: &str) -> bool {
    let bytes = value.as_bytes();
    let (Some(&first), Some(&last)) = (bytes.first(), bytes.last()) else {
        return false;
    };
    first != b'.'
        && last != b'.'
        && bytes.iter().all(|&ch| ch == b'.' || is_atext_byte(ch))
        && !value.contains("..")
}

fn is_domain(value: &str) -> bool {
    !value.is_empty()
        && value
            .bytes()
            .all(|ch| is_atext_byte(ch) || matches!(ch, b'.' | b'[' | b']' | b':'))
}

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../stalwart-tests/unit/smtp-proto/src/address/tests.rs"]
mod tests;
