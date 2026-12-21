/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

use exchange_proto::rules::{MAX_REPLY_BODY_LEN, ServerReply, is_valid_reply_body, is_valid_text};
use mail_parser::{Message, PartKind};
use std::borrow::Cow;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InvalidReply {
    Subject,
}

const EMPTY_REPLY: &str = " ";

pub fn server_reply(template: String, message: &Message<'_>) -> Result<ServerReply, InvalidReply> {
    let subject = message.subject().filter(|subject| !subject.is_empty());
    if subject.is_some_and(|subject| !is_valid_text(subject)) {
        return Err(InvalidReply::Subject);
    }
    let text_body = match message.body_text(0).filter(|text| !text.trim().is_empty()) {
        Some(text) => text
            .get(..text.floor_char_boundary(MAX_REPLY_BODY_LEN))
            .unwrap_or_default()
            .to_string(),
        None => subject.unwrap_or(EMPTY_REPLY).to_string(),
    };
    let html_body = message
        .html_body()
        .next()
        .filter(|part| matches!(part.kind(), PartKind::Html))
        .and_then(|part| part.text())
        .filter(|html| is_valid_reply_body(html))
        .map(Cow::into_owned);
    Ok(ServerReply {
        template,
        subject: subject.map(str::to_string),
        text_body,
        html_body,
    })
}

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../../stalwart-tests/unit/exchange/src/rules/reply/tests.rs"]
mod tests;
