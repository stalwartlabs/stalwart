/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::dsn::reply_lines;
use super::{
    ArchivedError, ArchivedErrorDetails, ArchivedRecipient, ArchivedStatus, Error, ErrorDetails,
    MessageWrapper, Recipient, Status,
};
use email::submission::{Delivered, DeliveryResult, DeliveryResults, DeliveryStatus, QUEUED_REPLY};
use std::fmt::Write;
use store::{
    Serialize,
    write::{Archiver, BatchBuilder},
};

const REMOVED_REPLY: &str = "Removed from queue";
const RATE_LIMITED_REPLY: &str = "Rate limited";
const CONCURRENCY_LIMITED_REPLY: &str = "Concurrency limited";
const REPLY_STATUS_LEN: usize = "250 2.1.5 ".len();

impl MessageWrapper {
    pub(crate) fn write_delivery_results(&self, batch: &mut BatchBuilder) {
        let Some(account_id) = self.message.submission_account_id() else {
            return;
        };
        let results = DeliveryResults(
            self.message
                .recipients
                .iter()
                .map(Recipient::delivery_result)
                .collect(),
        );
        match Archiver::new(results).serialize() {
            Ok(value) => {
                DeliveryResults::write(batch, account_id, self.queue_id, value);
            }
            Err(err) => {
                trc::error!(
                    err.details("Failed to serialize delivery results.")
                        .span_id(self.span_id)
                        .account_id(account_id)
                        .caused_by(trc::location!())
                );
            }
        }
    }
}

impl Recipient {
    fn delivery_result(&self) -> DeliveryResult {
        let (delivered, smtp_reply) = match &self.status {
            Status::Scheduled => (
                Delivered::No,
                Failure::Permanent.synthetic_reply(SyntheticStatus::Other, REMOVED_REPLY),
            ),
            Status::Completed(reply) => (
                Delivered::Yes,
                format_response(
                    reply.response.code,
                    reply.response.esc,
                    &reply.response.message,
                ),
            ),
            Status::TemporaryFailure(err) => (Delivered::No, format_error(err, Failure::Temporary)),
            Status::PermanentFailure(err) => (Delivered::No, format_error(err, Failure::Permanent)),
        };
        DeliveryResult {
            address: self.address.clone(),
            delivered,
            smtp_reply: smtp_reply.into_boxed_str(),
        }
    }
}

impl ArchivedRecipient {
    pub fn delivery_status(&self) -> DeliveryStatus {
        let (delivered, smtp_reply) = match &self.status {
            ArchivedStatus::Scheduled => (Delivered::Queued, QUEUED_REPLY.into()),
            ArchivedStatus::Completed(reply) => (
                Delivered::Yes,
                format_response(
                    reply.response.code.into(),
                    reply.response.esc,
                    &reply.response.message,
                ),
            ),
            ArchivedStatus::TemporaryFailure(err) => (
                Delivered::Queued,
                format_archived_error(err, Failure::Temporary),
            ),
            ArchivedStatus::PermanentFailure(err) => (
                Delivered::No,
                format_archived_error(err, Failure::Permanent),
            ),
        };
        DeliveryStatus {
            smtp_reply,
            delivered,
            displayed: false,
        }
    }
}

fn format_error(err: &ErrorDetails, failure: Failure) -> String {
    match &err.details {
        Error::UnexpectedResponse(response) => format_response(
            response.response.code,
            response.response.esc,
            &response.response.message,
        ),
        Error::EncryptionError(details) => {
            failure.synthetic_reply(SyntheticStatus::Security, details)
        }
        Error::DnsError(details)
        | Error::Io(details)
        | Error::ConnectionError(details)
        | Error::TlsError(details)
        | Error::DaneError(details)
        | Error::MtaStsError(details) => failure.synthetic_reply(SyntheticStatus::Other, details),
        Error::RateLimited => failure.synthetic_reply(SyntheticStatus::Other, RATE_LIMITED_REPLY),
        Error::ConcurrencyLimited => {
            failure.synthetic_reply(SyntheticStatus::Other, CONCURRENCY_LIMITED_REPLY)
        }
    }
}

fn format_archived_error(err: &ArchivedErrorDetails, failure: Failure) -> String {
    match &err.details {
        ArchivedError::UnexpectedResponse(response) => format_response(
            response.response.code.into(),
            response.response.esc,
            &response.response.message,
        ),
        ArchivedError::EncryptionError(details) => {
            failure.synthetic_reply(SyntheticStatus::Security, details)
        }
        ArchivedError::DnsError(details)
        | ArchivedError::Io(details)
        | ArchivedError::ConnectionError(details)
        | ArchivedError::TlsError(details)
        | ArchivedError::DaneError(details)
        | ArchivedError::MtaStsError(details) => {
            failure.synthetic_reply(SyntheticStatus::Other, details)
        }
        ArchivedError::RateLimited => {
            failure.synthetic_reply(SyntheticStatus::Other, RATE_LIMITED_REPLY)
        }
        ArchivedError::ConcurrencyLimited => {
            failure.synthetic_reply(SyntheticStatus::Other, CONCURRENCY_LIMITED_REPLY)
        }
    }
}

fn format_response(code: u16, [a, b, c]: [u8; 3], message: &str) -> String {
    let mut reply = String::with_capacity(REPLY_STATUS_LEN + message.len());
    let _ = write!(reply, "{code}");
    if a > 0 {
        let _ = write!(reply, " {a}.{b}.{c}");
    }
    push_reply_text(&mut reply, message);
    reply
}

fn push_reply_text(reply: &mut String, text: &str) {
    for line in reply_lines(text) {
        reply.push(' ');
        reply.push_str(line);
    }
}

#[derive(Clone, Copy)]
enum Failure {
    Temporary,
    Permanent,
}

#[derive(Clone, Copy)]
enum SyntheticStatus {
    Security,
    Other,
}

impl Failure {
    fn synthetic_reply(self, status: SyntheticStatus, text: &str) -> String {
        let status = match (self, status) {
            (Failure::Temporary, SyntheticStatus::Other) => "451 4.0.0",
            (Failure::Temporary, SyntheticStatus::Security) => "451 4.7.5",
            (Failure::Permanent, SyntheticStatus::Other) => "554 5.0.0",
            (Failure::Permanent, SyntheticStatus::Security) => "554 5.7.5",
        };
        let mut reply = String::with_capacity(status.len() + 1 + text.len());
        reply.push_str(status);
        push_reply_text(&mut reply, text);
        reply
    }
}

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../../stalwart-tests/unit/smtp/src/queue/submission/tests.rs"]
mod tests;
