/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use jiff::Timestamp;
use registry::{
    schema::{enums::TracingLevel, structs::Log},
    types::{EnumImpl, datetime::UTCDateTime},
};
use std::borrow::Cow;
use trc::EventType;

const ESC_BYTE: u8 = 0x1b;

pub(super) fn is_log_header(line: &[u8]) -> bool {
    with_log_header(line, |_, _| ()).is_some()
}

pub(super) fn with_log_header<T>(line: &[u8], f: impl FnOnce(Timestamp, &str) -> T) -> Option<T> {
    if !line
        .first()
        .is_some_and(|byte| byte.is_ascii_digit() || *byte == ESC_BYTE)
    {
        return None;
    }
    let line = str::from_utf8(line).ok()?;
    let line = strip_ansi(line);
    let (timestamp, rest) = line.split_once(' ')?;
    if !timestamp.starts_with(|c: char| c.is_ascii_digit()) {
        return None;
    }
    timestamp
        .parse::<Timestamp>()
        .ok()
        .map(|timestamp| f(timestamp, rest))
}

pub(super) fn log_from_line(line: &str) -> Option<Log> {
    let line = strip_ansi(line);
    let (timestamp, rest) = line.split_once(' ')?;
    let timestamp = timestamp.parse::<Timestamp>().ok()?;
    let (level, rest) = rest.trim().split_once(' ')?;
    let (_, rest) = rest.trim().split_once(" (")?;
    let (event_id, details) = rest.split_once(")")?;

    Some(Log {
        timestamp: UTCDateTime::from_timestamp(timestamp.as_second()),
        level: TracingLevel::parse(&level.to_ascii_lowercase()).unwrap_or(TracingLevel::Info),
        event: EventType::parse(event_id)?,
        details: details.trim().to_string(),
    })
}

pub(super) fn strip_ansi(line: &str) -> Cow<'_, str> {
    if !line.contains('\x1b') {
        return Cow::Borrowed(line);
    }

    let mut out = String::with_capacity(line.len());
    let mut chars = line.chars();
    while let Some(c) = chars.next() {
        if c != '\x1b' {
            out.push(c);
            continue;
        }
        match chars.next() {
            Some('[') => {
                for c in chars.by_ref() {
                    if matches!(c as u32, 0x40..=0x7e) {
                        break;
                    }
                }
            }
            Some(']') => {
                while let Some(c) = chars.next() {
                    if c == '\x07' {
                        break;
                    }
                    if c == '\x1b' {
                        chars.next();
                        break;
                    }
                }
            }
            _ => {}
        }
    }
    Cow::Owned(out)
}
