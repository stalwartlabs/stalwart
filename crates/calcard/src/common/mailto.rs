/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::icalendar::Uri;
use encodify::hex;
use memchr::memchr2;
use std::{
    borrow::Cow,
    net::{Ipv4Addr, Ipv6Addr},
    str,
};

const MAILTO: &str = "mailto:";
const HEX_DIGITS: &[u8; 16] = b"0123456789ABCDEF";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Mailto<'x>(&'x str);

impl<'x> Mailto<'x> {
    pub fn parse(uri: &'x str) -> Option<Self> {
        uri.split_once(':')
            .filter(|(scheme, _)| scheme.eq_ignore_ascii_case("mailto"))
            .map(|(_, to)| Self(to))
    }

    pub fn strip_scheme(value: &'x str) -> &'x str {
        Self::parse(value).map_or(value, Self::as_str)
    }

    pub fn as_str(self) -> &'x str {
        self.0
    }

    pub fn to_address(self) -> Option<String> {
        if memchr2(b'?', b',', self.0.as_bytes()).is_some() {
            return None;
        }
        let address = match hex::PERCENT.decode(self.0).ok()? {
            Cow::Borrowed(bytes) => str::from_utf8(bytes).ok()?.to_owned(),
            Cow::Owned(bytes) => String::from_utf8(bytes).ok()?,
        };
        is_mailbox(&address).then_some(address)
    }
}

pub fn is_mailbox(address: &str) -> bool {
    address
        .rsplit_once('@')
        .is_some_and(|(local_part, domain)| is_local_part(local_part) && is_domain(domain))
}

fn is_local_part(local_part: &str) -> bool {
    match local_part
        .strip_prefix('"')
        .and_then(|quoted| quoted.strip_suffix('"'))
    {
        Some(quoted) => is_quoted_content(quoted.as_bytes()),
        None => local_part
            .split('.')
            .all(|atom| !atom.is_empty() && atom.bytes().all(is_atext)),
    }
}

fn is_quoted_content(content: &[u8]) -> bool {
    let mut bytes = content.iter();
    while let Some(byte) = bytes.next() {
        let is_valid = match byte {
            b'\\' => bytes
                .next()
                .is_some_and(|escaped| matches!(escaped, b' '..=b'~')),
            b'"' => false,
            byte => matches!(byte, b' '..=b'~' | 0x80..),
        };
        if !is_valid {
            return false;
        }
    }
    true
}

fn is_domain(domain: &str) -> bool {
    match domain
        .strip_prefix('[')
        .and_then(|literal| literal.strip_suffix(']'))
    {
        Some(literal) => match literal.split_once(':') {
            Some((tag, address)) => {
                tag.eq_ignore_ascii_case("IPv6") && address.parse::<Ipv6Addr>().is_ok()
            }
            None => literal.parse::<Ipv4Addr>().is_ok(),
        },
        None => domain.split('.').all(|label| {
            !label.is_empty()
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || !byte.is_ascii())
        }),
    }
}

fn is_atext(byte: u8) -> bool {
    byte.is_ascii_alphanumeric()
        || !byte.is_ascii()
        || matches!(
            byte,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'/'
                | b'='
                | b'?'
                | b'^'
                | b'_'
                | b'`'
                | b'{'
                | b'|'
                | b'}'
                | b'~'
        )
}

impl Uri {
    pub fn from_mail_address(address: String) -> Self {
        if Self::has_scheme(&address) {
            return Uri::Location(address);
        }
        let mut uri = String::with_capacity(MAILTO.len() + address.len());
        uri.push_str(MAILTO);
        for &byte in address.as_bytes() {
            if is_mailto_qchar(byte) {
                uri.push(char::from(byte));
            } else {
                uri.push('%');
                uri.push(char::from(HEX_DIGITS[usize::from(byte >> 4)]));
                uri.push(char::from(HEX_DIGITS[usize::from(byte & 0x0F)]));
            }
        }
        Uri::Location(uri)
    }

    fn has_scheme(value: &str) -> bool {
        value.split_once(':').is_some_and(|(scheme, _)| {
            scheme
                .as_bytes()
                .split_first()
                .is_some_and(|(first, rest)| {
                    first.is_ascii_alphabetic()
                        && rest.iter().all(|byte| {
                            byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'-' | b'.')
                        })
                })
        })
    }
}

fn is_mailto_qchar(byte: u8) -> bool {
    byte.is_ascii_alphanumeric()
        || matches!(
            byte,
            b'-' | b'.'
                | b'_'
                | b'~'
                | b'!'
                | b'$'
                | b'\''
                | b'('
                | b')'
                | b'*'
                | b'+'
                | b';'
                | b':'
                | b'@'
        )
}
