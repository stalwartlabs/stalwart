/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

use super::RejectedRecipient;
use mail_builder::{
    MessageBuilder,
    headers::{HeaderType, content_type::ContentType, date::Date},
    mime::{BodyPart, MimePart},
};
use mail_parser::{DateTime, MessageParser};
use memchr::{memchr_iter, memrchr};
use std::fmt::Write;
use store::write::now;

const MAX_RETURNED_HEADERS: usize = 16 * 1024;
pub(super) const DEFAULT_FROM_NAME: &str = "Mail Delivery Subsystem";
pub(super) const DEFAULT_FROM_ADDRESS: &str = "MAILER-DAEMON@localhost";
pub(super) const DEFAULT_REPORTING_MTA: &str = "localhost";
const SUBJECT: &str = "Undeliverable";
const INTRO: &str = "Your message could not be delivered to the following recipients:\r\n\r\n";

#[derive(Debug)]
pub(super) struct Undelivered {
    rejected: Vec<RejectedRecipient>,
    headers: Vec<u8>,
    sender: ReportSender,
}

#[derive(Debug)]
pub(super) struct ReportSender {
    pub name: String,
    pub address: String,
    pub reporting_mta: String,
}

impl Undelivered {
    pub fn new(rejected: Vec<RejectedRecipient>, message: &[u8], sender: ReportSender) -> Self {
        Undelivered {
            rejected,
            headers: returned_headers(message).to_vec(),
            sender,
        }
    }

    pub fn into_rejected(self) -> Vec<RejectedRecipient> {
        self.rejected
    }

    pub fn build(&self, message_id: String, recipient: &str) -> Vec<u8> {
        let subject = MessageParser::new()
            .parse_headers(self.headers.as_slice())
            .and_then(|message| {
                message
                    .subject()
                    .map(|subject| format!("{SUBJECT}: {subject}"))
            })
            .unwrap_or_else(|| SUBJECT.to_string());

        let mut text = String::with_capacity(INTRO.len() + self.rejected.len() * 96);
        text.push_str(INTRO);
        let mut status = String::with_capacity(96 + self.rejected.len() * 160);
        let _ = write!(
            status,
            "Reporting-MTA: dns;{}\r\nArrival-Date: {}\r\n",
            self.sender.reporting_mta,
            DateTime::from_timestamp(i64::try_from(now()).unwrap_or_default()).to_rfc822()
        );
        for rejected in &self.rejected {
            let address_type = if rejected.address.is_ascii() {
                "rfc822"
            } else {
                "utf-8"
            };
            let _ = write!(text, "    {}: ", rejected.address);
            write_reply(&mut text, &rejected.reply);
            text.push_str("\r\n");
            let _ = write!(
                status,
                "\r\nFinal-Recipient: {address_type};{}\r\nAction: failed\r\nStatus: ",
                rejected.address
            );
            write_status(&mut status, &rejected.reply);
            status.push_str("\r\nDiagnostic-Code: smtp;");
            write_reply(&mut status, &rejected.reply);
            status.push_str("\r\n");
        }

        let (status_type, status_encoding) = if status.is_ascii() {
            ("message/delivery-status", "7bit")
        } else {
            ("message/global-delivery-status", "8bit")
        };
        let (headers_type, headers_encoding) = if self.headers.is_ascii() {
            ("text/rfc822-headers", "7bit")
        } else {
            ("message/global-headers", "8bit")
        };
        MessageBuilder::new()
            .from((self.sender.name.as_str(), self.sender.address.as_str()))
            .to(recipient)
            .header("Auto-Submitted", HeaderType::Text("auto-generated".into()))
            .message_id(message_id)
            .date(Date::now())
            .subject(subject)
            .body(MimePart::new(
                ContentType::new("multipart/report").attribute("report-type", "delivery-status"),
                BodyPart::Multipart(vec![
                    MimePart::new(ContentType::new("text/plain"), BodyPart::Text(text.into())),
                    MimePart::new(
                        ContentType::new(status_type),
                        BodyPart::Binary(status.into_bytes().into()),
                    )
                    .transfer_encoding(status_encoding),
                    MimePart::new(
                        ContentType::new(headers_type),
                        BodyPart::Binary(self.headers.as_slice().into()),
                    )
                    .transfer_encoding(headers_encoding),
                ]),
            ))
            .write_to_vec()
            .unwrap_or_default()
    }
}

fn returned_headers(message: &[u8]) -> &[u8] {
    let block = memchr_iter(b'\n', message)
        .find_map(|lf| {
            let (head, rest) = message.split_at_checked(lf + 1)?;
            (rest.starts_with(b"\r\n") || rest.starts_with(b"\n")).then_some(head)
        })
        .unwrap_or(message);
    match block.get(..MAX_RETURNED_HEADERS) {
        Some(capped) if capped.len() < block.len() => memrchr(b'\n', capped)
            .and_then(|lf| capped.get(..=lf))
            .unwrap_or(capped),
        _ => block,
    }
}

fn write_reply(out: &mut String, reply: &str) {
    let mut lines = reply.lines().map(str::trim).filter(|line| !line.is_empty());
    let Some(first) = lines.next() else {
        return;
    };
    let (code, text) = split_reply_code(first);
    let mut enhanced = None;
    if let Some(code) = code {
        out.push_str(code);
        out.push(' ');
        enhanced = text
            .split_once(' ')
            .map(|(token, _)| token)
            .filter(|token| is_status_code(token));
    }
    out.push_str(text);
    for line in lines {
        let (_, mut text) = split_reply_code(line);
        if let Some(rest) = enhanced.and_then(|enhanced| text.strip_prefix(enhanced)) {
            text = rest.trim_start();
        }
        out.push(' ');
        out.push_str(text);
    }
}

fn split_reply_code(line: &str) -> (Option<&str>, &str) {
    match line.as_bytes() {
        [a, b, c, b'-' | b' ', ..] if [a, b, c].iter().all(|byte| byte.is_ascii_digit()) => {
            (line.get(..3), line.get(4..).unwrap_or_default())
        }
        _ => (None, line),
    }
}

fn write_status(out: &mut String, reply: &str) {
    let mut tokens = reply
        .lines()
        .last()
        .unwrap_or_default()
        .split_ascii_whitespace();
    let class = tokens
        .next()
        .and_then(|code| code.as_bytes().first().copied())
        .filter(|class| matches!(class, b'4' | b'5'))
        .unwrap_or(b'5');
    match tokens.next().filter(|token| is_status_code(token)) {
        Some(enhanced) => out.push_str(enhanced),
        None => {
            out.push(char::from(class));
            out.push_str(".0.0");
        }
    }
}

fn is_status_code(token: &str) -> bool {
    let mut parts = token.split('.');
    let (Some(class), Some(subject), Some(detail), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    matches!(class.as_bytes(), [b'2' | b'4' | b'5'])
        && [subject, detail].into_iter().all(|part| {
            (1..=3).contains(&part.len()) && part.bytes().all(|byte| byte.is_ascii_digit())
        })
}

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../../stalwart-tests/unit/exchange/src/submit/ndr/tests.rs"]
mod tests;
