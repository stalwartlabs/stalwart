/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{Condition, Depth, If, RequestHeaders, ResourceState, Return, Timeout};
use calcard::vcard::VCardVersion;
use http_proto::range::ByteRange;

const NEVER_ISSUED_SCHEDULE_TAG: u32 = 0;
const TIMEOUT_UNIT: &str = "Second-";

impl<'x> RequestHeaders<'x> {
    pub fn new(uri: &'x str) -> Self {
        RequestHeaders {
            uri,
            raw_uri: uri,
            ..Default::default()
        }
    }

    pub fn parse(&mut self, key: &str, value: &'x str) -> bool {
        hashify::fnc_map_ignore_case!(key.as_bytes(),
            "Depth" => {
                if let Some(depth) = Depth::parse(value.as_bytes()) {
                    self.depth = depth;
                    return true;
                }
            },
            "Destination" => {
                let value = strip_query_and_fragment(value);
                self.destination = Some(value);
                return true;
            },
            "Lock-Token" => {
                self.lock_token = Some(try_unwrap_coded_url(value));
                return true;
            },
            "If" => {
                return self.parse_if(value.as_bytes());
            },
            "If-Match" => {
                let num = self.if_.len();
                self.parse_if_match(value, false);
                return self.if_.len() != num;
            },
            "If-None-Match" => {
                let num = self.if_.len();
                self.parse_if_match(value, true);
                return self.if_.len() != num;
            },
            "Timeout" => {
                let value = value.split_once(',').map(|(first, _)| first).unwrap_or(value).trim();
                match value.split_at_checked(TIMEOUT_UNIT.len()) {
                    Some((unit, seconds)) if unit.eq_ignore_ascii_case(TIMEOUT_UNIT) => {
                        if let Ok(seconds) = seconds.parse() {
                            self.timeout = Timeout::Second(seconds);
                            return true;
                        }
                    }
                    _ if value.eq_ignore_ascii_case("Infinite") => {
                        self.timeout = Timeout::Infinite;
                        return true;
                    }
                    _ => {}
                }
            },
            "Overwrite" => {
                self.overwrite_fail = value.eq_ignore_ascii_case("F");
                return true;
            },
            "CalDAV-Timezones" => {
                self.no_timezones = value.eq_ignore_ascii_case("F");
                return true;
            },
            "Prefer" => {
                for value in value.split(&[',', ';']) {
                    match value.trim() {
                        "return=minimal" => self.ret = Return::Minimal,
                        "return=representation" => self.ret = Return::Representation,
                        "depth-noroot" => self.depth_no_root = true,
                        _ => {}
                    }
                }
            },
            "Content-Type" => {
                let value = value.trim();
                if (2..=127).contains(&value.len()) {
                    self.content_type = Some(value);
                }
                return true;
            },
            "Accept" => {
                let mut preferred: Option<(f32, VCardVersion)> = None;

                for entry in value.split(',') {
                    let mut parts = entry.split(';');
                    if !parts.next().is_some_and(|media_type| media_type.trim().eq_ignore_ascii_case("text/vcard")) {
                        continue;
                    }

                    let mut version = None;
                    let mut quality = 1.0;

                    for param in parts {
                        let Some((name, param_value)) = param.split_once('=') else {
                            continue;
                        };
                        let param_value = param_value.trim().trim_matches('"');

                        if name.trim().eq_ignore_ascii_case("version") {
                            version = VCardVersion::try_parse(param_value);
                        } else if name.trim().eq_ignore_ascii_case("q") {
                            quality = param_value.parse().unwrap_or(1.0);
                        }
                    }

                    if let Some(version) = version
                        && quality > 0.0
                        && preferred.is_none_or(|(preferred_quality, _)| quality > preferred_quality) {
                        preferred = Some((quality, version));
                    }
                }

                if let Some((_, version)) = preferred {
                    self.vcard_version = Some(version);
                }
                return true;
            },
            "If-Schedule-Tag-Match" => {
                self.if_schedule_tag = Some(
                    value
                        .trim()
                        .trim_matches('"')
                        .parse()
                        .unwrap_or(NEVER_ISSUED_SCHEDULE_TAG),
                );
                return true;
            },
            "Schedule-Reply" => {
                self.no_schedule_reply = value.eq_ignore_ascii_case("F");
                return true;
            },
            "Range" => {
                self.range = ByteRange::parse(value);
                return self.range.is_some();
            },
            "If-Range" => {
                self.if_range = Some(value.trim());
                return true;
            },
            _ => {}
        );

        false
    }

    pub fn has_if(&self) -> bool {
        !self.if_.is_empty()
    }

    pub fn eval_if_resources(&self) -> impl Iterator<Item = &str> {
        self.if_.iter().filter_map(|if_| if_.resource)
    }

    pub fn eval_if<T>(&self, resources: &[ResourceState<T>]) -> bool
    where
        T: AsRef<str>,
    {
        if self.if_.is_empty() {
            return true;
        }

        'outer: for if_ in &self.if_ {
            if if_.list.is_empty() {
                continue;
            }

            let (current_token, current_etag) = resources
                .iter()
                .find_map(|r| {
                    if if_.resource == r.resource.as_ref().map(|v| v.as_ref()) {
                        Some((r.state_token.as_ref(), r.etag.as_ref()))
                    } else {
                        None
                    }
                })
                .unwrap_or_default();

            for cond in if_.list.iter() {
                match cond {
                    Condition::StateToken { is_not, token } => {
                        if !((current_token == *token) ^ is_not) {
                            continue 'outer;
                        }
                    }
                    Condition::ETag { is_not, tag } => {
                        if !((current_etag == *tag) ^ is_not) {
                            continue 'outer;
                        }
                    }
                    Condition::Exists { is_not } => {
                        if !((current_etag.is_empty()) ^ is_not) {
                            continue 'outer;
                        }
                    }
                }
            }

            return true;
        }

        false
    }

    pub fn parse_if(&mut self, value: &'x [u8]) -> bool {
        match std::str::from_utf8(value).ok().and_then(If::parse_lists) {
            Some(lists) => {
                self.if_.extend(lists);
                true
            }
            None => false,
        }
    }

    pub fn parse_if_match(&mut self, value: &'x str, is_not: bool) {
        if value == "*" {
            self.if_.push(If {
                resource: None,
                list: vec![Condition::Exists { is_not }],
            });
        } else if !is_not {
            for etag in value.split(',') {
                self.if_.push(If {
                    resource: None,
                    list: vec![Condition::ETag {
                        is_not,
                        tag: etag.trim(),
                    }],
                });
            }
        } else {
            let mut etags = Vec::new();
            for etag in value.split(',') {
                etags.push(Condition::ETag {
                    is_not,
                    tag: etag.trim(),
                });
            }
            self.if_.push(If {
                resource: None,
                list: etags,
            });
        }
    }

    pub fn eval_if_range(&self, etag: &str, last_modified: Option<&str>) -> bool {
        match self.if_range {
            Some(validator) => {
                !validator.starts_with("W/")
                    && (validator == etag
                        || last_modified.is_some_and(|last_modified| validator == last_modified))
            }
            None => true,
        }
    }

    pub fn base_uri(&self) -> Option<&str> {
        dav_base_uri(self.uri)
    }
}

impl<'x> If<'x> {
    fn parse_lists(mut value: &'x str) -> Option<Vec<Self>> {
        let mut lists = Vec::new();
        let mut resource = None;
        let mut has_unused_tag = false;

        loop {
            value = value.trim_ascii_start();
            if let Some(tag) = value.strip_prefix('<').filter(|_| !has_unused_tag) {
                let (tag, rest) = tag.split_once('>')?;
                resource = Some(tag);
                has_unused_tag = true;
                value = rest;
            } else if let Some(list) = value.strip_prefix('(') {
                let (list, rest) = Condition::parse_list(list)?;
                lists.push(If { resource, list });
                has_unused_tag = false;
                value = rest;
            } else {
                break;
            }
        }

        (value.is_empty() && !has_unused_tag && !lists.is_empty()).then_some(lists)
    }
}

impl<'x> Condition<'x> {
    fn parse_list(mut value: &'x str) -> Option<(Vec<Self>, &'x str)> {
        let mut conditions = Vec::new();

        loop {
            value = value.trim_ascii_start();
            if let Some(rest) = value.strip_prefix(')') {
                return (!conditions.is_empty()).then_some((conditions, rest));
            }

            let (is_not, operand) = match value.split_at_checked(3) {
                Some((not, operand)) if not.eq_ignore_ascii_case("not") => {
                    (true, operand.trim_ascii_start())
                }
                _ => (false, value),
            };
            let (condition, rest) = if let Some(token) = operand.strip_prefix('<') {
                let (token, rest) = token.split_once('>')?;
                (Condition::StateToken { is_not, token }, rest)
            } else {
                let (tag, rest) = operand.strip_prefix('[')?.split_once(']')?;
                (Condition::ETag { is_not, tag }, rest)
            };
            conditions.push(condition);
            value = rest;
        }
    }
}

pub fn dav_base_uri(uri: &str) -> Option<&str> {
    let (_, path) = uri.split_once("/dav/")?;
    let (_, account) = path.split_once('/')?;

    match account.split_once('/') {
        Some((_, rest)) => uri.strip_suffix(rest)?.strip_suffix('/'),
        None => Some(uri),
    }
}

impl Depth {
    pub fn locks_members(self) -> bool {
        matches!(self, Depth::Infinity | Depth::None)
    }

    pub fn parse(value: &[u8]) -> Option<Self> {
        match value {
            b"0" => Some(Depth::Zero),
            b"1" => Some(Depth::One),
            _ if value.eq_ignore_ascii_case(b"infinity")
                || value.eq_ignore_ascii_case(b"infinite") =>
            {
                Some(Depth::Infinity)
            }
            _ => None,
        }
    }
}

pub fn strip_query_and_fragment(uri: &str) -> &str {
    uri.split_once(['?', '#']).map_or(uri, |(path, _)| path)
}

fn try_unwrap_coded_url(url: &str) -> &str {
    url.strip_prefix("<")
        .and_then(|url| url.strip_suffix(">"))
        .unwrap_or(url)
}

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../../stalwart-tests/unit/dav-proto/src/parser/header/tests.rs"]
mod tests;
