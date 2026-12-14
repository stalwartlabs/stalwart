/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::icalendar::Uri;
use encodify::hex;
use memchr::memchr2;
use std::{borrow::Cow, str};

const MAILTO: &str = "mailto:";
const HEX_DIGITS: &[u8; 16] = b"0123456789ABCDEF";

pub(crate) fn address_from_uri(uri: &str) -> Option<String> {
    let (scheme, to) = uri.split_once(':')?;
    if !scheme.eq_ignore_ascii_case("mailto") || memchr2(b'?', b',', to.as_bytes()).is_some() {
        return None;
    }
    let address = match hex::PERCENT.decode(to).ok()? {
        Cow::Borrowed(bytes) => str::from_utf8(bytes).ok()?.to_owned(),
        Cow::Owned(bytes) => String::from_utf8(bytes).ok()?,
    };
    address.contains('@').then_some(address)
}

pub(crate) fn uri_from_address(address: String) -> Uri {
    if has_uri_scheme(&address) {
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

fn has_uri_scheme(value: &str) -> bool {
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
