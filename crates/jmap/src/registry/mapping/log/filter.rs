/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use jiff::Timestamp;
use registry::{schema::enums::TracingLevel, types::EnumImpl};

const OUT_OF_ORDER_SECS: i64 = 60;

pub(super) struct LogFilter {
    pub text: Option<String>,
    pub level: Option<TracingLevel>,
    pub event: Option<String>,
    pub from: i64,
    pub to: i64,
}

pub(super) struct HeaderFilter<'x> {
    level: Option<TracingLevel>,
    event: Option<&'x str>,
    from: i64,
    older_than: i64,
    to: i64,
}

pub(super) enum LogLine {
    Continuation,
    Entry,
    Excluded,
    Older,
}

impl Default for LogFilter {
    fn default() -> Self {
        Self {
            text: None,
            level: None,
            event: None,
            from: i64::MIN,
            to: i64::MAX,
        }
    }
}

impl LogFilter {
    pub fn header_filter(&self) -> Option<HeaderFilter<'_>> {
        (self.level.is_some()
            || self.event.is_some()
            || self.from != i64::MIN
            || self.to != i64::MAX)
            .then(|| HeaderFilter {
                level: self.level,
                event: self.event.as_deref(),
                from: self.from,
                older_than: self.from.saturating_sub(OUT_OF_ORDER_SECS),
                to: self.to,
            })
    }
}

impl HeaderFilter<'_> {
    pub fn classify(&self, timestamp: Timestamp, rest: &str) -> LogLine {
        let timestamp = timestamp.as_second();
        if timestamp < self.from {
            return if timestamp < self.older_than {
                LogLine::Older
            } else {
                LogLine::Excluded
            };
        }
        if timestamp > self.to {
            return LogLine::Excluded;
        }
        if self.level.is_none() && self.event.is_none() {
            return LogLine::Entry;
        }
        let Some((level, rest)) = rest.trim_start().split_once(' ') else {
            return LogLine::Excluded;
        };
        if self
            .level
            .is_some_and(|expected| !level.eq_ignore_ascii_case(expected.as_str()))
        {
            return LogLine::Excluded;
        }
        if let Some(prefix) = self.event {
            let is_match = rest
                .split_once(" (")
                .and_then(|(_, rest)| rest.split_once(')'))
                .and_then(|(event_id, _)| event_id.strip_prefix(prefix))
                .is_some_and(|suffix| suffix.is_empty() || suffix.starts_with('.'));
            if !is_match {
                return LogLine::Excluded;
            }
        }
        LogLine::Entry
    }
}
