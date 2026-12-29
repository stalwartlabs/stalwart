/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use smtp_proto::response::parser::MAX_RESPONSE_LENGTH;
use std::iter::from_fn;

const DEFAULT_CODE: &str = "503";
const DEFAULT_DETAIL: &str = "5.3";
const CODE_LEN: usize = 3;
const MAX_REPLY_LINE_LEN: usize = 512;
const CRLF: &str = "\r\n";

pub(super) fn reject_reply(reason: &str) -> String {
    let reason = reason.trim_end_matches(['\r', '\n']);
    let (code, detail, text) = match reason.split_once(' ') {
        Some((code, text)) if is_failure_code(code) => {
            let (status, rest) = text.split_once([' ', '\r', '\n']).unwrap_or((text, ""));
            match status_detail(status) {
                Some(detail) => (code, Some(detail), rest.strip_prefix('\n').unwrap_or(rest)),
                None => (code, None, text),
            }
        }
        _ => (DEFAULT_CODE, Some(DEFAULT_DETAIL), reason),
    };
    let prefix = match detail {
        Some(detail) => {
            let class = if code.starts_with('4') { '4' } else { '5' };
            format!("{code}-{class}.{detail} ")
        }
        None => format!("{code}-"),
    };
    let max_text_len = MAX_REPLY_LINE_LEN - CRLF.len() - prefix.len();

    let mut reply =
        String::with_capacity((prefix.len() + text.len() + CRLF.len()).min(MAX_RESPONSE_LENGTH));
    let mut last_line = 0;
    for line in text
        .split(CRLF)
        .flat_map(|lines| lines.split(['\r', '\n']))
        .flat_map(|line| wrap(line, max_text_len))
    {
        if reply.len() + prefix.len() + line.len() + CRLF.len() > MAX_RESPONSE_LENGTH {
            break;
        }
        last_line = reply.len();
        reply.push_str(&prefix);
        reply.extend(line.chars().map(|ch| match ch {
            '\t' => ch,
            ch if ch.is_control() => ' ',
            ch => ch,
        }));
        reply.push_str(CRLF);
    }
    let separator = last_line + CODE_LEN;
    reply.replace_range(separator..=separator, " ");
    reply
}

fn wrap(line: &str, max_len: usize) -> impl Iterator<Item = &str> {
    let mut rest = Some(line);
    from_fn(move || {
        let line = rest.take()?;
        if line.len() <= max_len {
            return Some(line);
        }
        let (head, tail) = line.split_at(line.floor_char_boundary(max_len));
        let (head, tail) = match head.rsplit_once(' ') {
            Some((words, _)) if !words.is_empty() => (words, line.get(words.len() + 1..)),
            _ => (head, Some(tail)),
        };
        rest = tail;
        Some(head)
    })
}

fn is_failure_code(code: &str) -> bool {
    code.len() == CODE_LEN && code.starts_with(['4', '5']) && is_number(code)
}

fn status_detail(status: &str) -> Option<&str> {
    let detail = status.strip_prefix(['2', '4', '5'])?.strip_prefix('.')?;
    let (subject, number) = detail.split_once('.')?;
    [subject, number]
        .into_iter()
        .all(|part| (1..=3).contains(&part.len()) && is_number(part))
        .then_some(detail)
}

fn is_number(text: &str) -> bool {
    text.bytes().all(|ch| ch.is_ascii_digit())
}

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../../stalwart-tests/unit/smtp/src/scripts/reject/tests.rs"]
mod tests;
