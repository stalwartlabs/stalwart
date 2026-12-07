/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

//! Parsing of ARF feedback reports from their field format and from feedback
//! report email messages.

use crate::{
    DEFAULT_MAX_REPORT_ENTRIES, EntryBudget, ReportError,
    arf::{AuthFailureType, DeliveryResult, FeedbackReport, FeedbackType, IdentityAlignment},
    headers::HeaderIterator,
    utf8::{into_string_lossy, to_str_lossy},
};
use mail_parser::{HeaderForm, MessageParser, MessagePart};
use std::borrow::Cow;

trait PartBody {
    fn body_in<'x>(&self, source: &'x [u8]) -> Cow<'x, [u8]>;
}

impl PartBody for MessagePart<'_> {
    fn body_in<'x>(&self, source: &'x [u8]) -> Cow<'x, [u8]> {
        match self.text() {
            Some(Cow::Borrowed(text)) => reborrow(source, text.as_bytes()),
            Some(Cow::Owned(text)) => Cow::Owned(text.into_bytes()),
            None => match self.decoded() {
                Cow::Borrowed(body) => reborrow(source, body),
                Cow::Owned(body) => Cow::Owned(body),
            },
        }
    }
}

fn reborrow<'x>(source: &'x [u8], bytes: &[u8]) -> Cow<'x, [u8]> {
    bytes
        .as_ptr()
        .addr()
        .checked_sub(source.as_ptr().addr())
        .and_then(|offset| source.get(offset..offset + bytes.len()))
        .map_or_else(|| Cow::Owned(bytes.to_vec()), Cow::Borrowed)
}

impl<'x> FeedbackReport<'x> {
    /// Extracts and parses the feedback report in an RFC 5322 message.
    ///
    /// Reads the `message/feedback-report` part with
    /// [`parse_arf`](Self::parse_arf); when there are several, the last one
    /// wins. A `message/rfc822` part is stored in `message` and a
    /// `text/rfc822-headers` part in `headers`. Strings borrow from `message`
    /// where possible.
    ///
    /// `max_size` caps the length of the raw message, since ARF reports embed
    /// the original message.
    ///
    /// # Errors
    ///
    /// - [`ReportError::TooLarge`] if `message` is longer than `max_size`.
    /// - [`ReportError::MailParse`] if `message` is not a parseable message.
    /// - [`ReportError::NotFound`] if there is no `message/feedback-report`
    ///   part.
    /// - [`ReportError::Parse`] if the feedback report part is invalid (see
    ///   [`parse_arf`](Self::parse_arf)).
    pub fn parse_rfc5322(message: &'x [u8], max_size: usize) -> Result<Self, ReportError> {
        if message.len() > max_size {
            return Err(ReportError::TooLarge);
        }
        let parsed = MessageParser::new()
            .parse(message)
            .ok_or(ReportError::MailParse)?;
        let mut feedback = Err(ReportError::NotFound);
        let mut included_message = None;
        let mut included_headers = None;

        for part in parsed.root().parts() {
            if let Some(nested) = part.nested() {
                included_message = Some(reborrow(message, nested.raw()));
            } else if part.is_content_type("message", "feedback-report") {
                feedback = match part.body_in(message) {
                    Cow::Borrowed(arf) => FeedbackReport::parse_arf(arf),
                    Cow::Owned(arf) => FeedbackReport::parse_arf(&arf).map(|f| f.into_owned()),
                };
            } else if part.is_content_type("text", "rfc822-headers") && part.is_text() {
                included_headers = Some(part.body_in(message));
            }
        }

        feedback.map(|mut feedback| {
            for (feedback, included) in [
                (&mut feedback.message, included_message),
                (&mut feedback.headers, included_headers),
            ] {
                if let Some(included) = included {
                    *feedback = match included {
                        Cow::Borrowed(bytes) => Some(to_str_lossy(bytes)),
                        Cow::Owned(bytes) => Some(into_string_lossy(bytes).into()),
                    };
                }
            }

            feedback
        })
    }

    /// Parses the fields of a `message/feedback-report` part.
    ///
    /// Field names are case-insensitive and unknown fields are ignored.
    /// Fields with unrecognized values keep their default. `incidents`
    /// defaults to 1.
    ///
    /// # Errors
    ///
    /// Returns [`ReportError::Parse`] if there is no `Feedback-Type` field
    /// with a recognized value, or the report holds more than 100,000
    /// `Authentication-Results`, `Reported-Domain` and `Reported-URI` fields
    /// in total.
    pub fn parse_arf(arf: &'x [u8]) -> Result<Self, ReportError> {
        Self::parse_arf_with_limit(arf, DEFAULT_MAX_REPORT_ENTRIES)
    }

    pub fn parse_arf_with_limit(arf: &'x [u8], max_entries: usize) -> Result<Self, ReportError> {
        let mut budget = EntryBudget::new(max_entries);
        let mut f = FeedbackReport {
            incidents: 1,
            ..Default::default()
        };
        let mut has_ft = false;

        let mut fields = HeaderIterator::new(arf);
        fields.seek_start();

        for (key, value) in fields {
            let txt_value = std::str::from_utf8(value).unwrap_or_default().trim();

            hashify::fnc_map_ignore_case!(key,
                b"Arrival-Date" => {
                    if let Some(dt) = HeaderForm::Date.parse(value).value().as_datetime() {
                        f.arrival_date = dt.to_timestamp().into();
                    }
                },
                b"Auth-Failure" => {
                    f.auth_failure = match hashify::map_ignore_case!(txt_value.as_bytes(), AuthFailureType,
                        b"adsp" => AuthFailureType::Adsp,
                        b"bodyhash" => AuthFailureType::BodyHash,
                        b"revoked" => AuthFailureType::Revoked,
                        b"signature" => AuthFailureType::Signature,
                        b"spf" => AuthFailureType::Spf,
                        b"dmarc" => AuthFailureType::Dmarc,
                    ).copied() {
                        Some(auth_failure) => auth_failure,
                        None => continue,
                    };
                },
                b"Authentication-Results" => {
                    budget.take()?;
                    f.authentication_results.push(txt_value.into());
                },
                b"DKIM-ADSP-DNS" => {
                    f.dkim_adsp_dns = Some(txt_value.into());
                },
                b"DKIM-Canonicalized-Body" => {
                    f.dkim_canonicalized_body = Some(txt_value.into());
                },
                b"DKIM-Canonicalized-Header" => {
                    f.dkim_canonicalized_header = Some(txt_value.into());
                },
                b"DKIM-Domain" => {
                    f.dkim_domain = Some(txt_value.into());
                },
                b"DKIM-Identity" => {
                    f.dkim_identity = Some(txt_value.into());
                },
                b"DKIM-Selector" => {
                    f.dkim_selector = Some(txt_value.into());
                },
                b"DKIM-Selector-DNS" => {
                    f.dkim_selector_dns = Some(txt_value.into());
                },
                b"Delivery-Result" => {
                    f.delivery_result = match hashify::map_ignore_case!(txt_value.as_bytes(), DeliveryResult,
                        b"delivered" => DeliveryResult::Delivered,
                        b"spam" => DeliveryResult::Spam,
                        b"policy" => DeliveryResult::Policy,
                        b"reject" => DeliveryResult::Reject,
                        b"other" => DeliveryResult::Other,
                    ).copied() {
                        Some(delivery_result) => delivery_result,
                        None => continue,
                    };
                },
                b"Feedback-Type" => {
                    f.feedback_type = match hashify::map_ignore_case!(txt_value.as_bytes(), FeedbackType,
                        b"abuse" => FeedbackType::Abuse,
                        b"auth-failure" => FeedbackType::AuthFailure,
                        b"fraud" => FeedbackType::Fraud,
                        b"not-spam" => FeedbackType::NotSpam,
                        b"other" => FeedbackType::Other,
                        b"virus" => FeedbackType::Virus,
                    ).copied() {
                        Some(feedback_type) => feedback_type,
                        None => continue,
                    };
                    has_ft = true;
                },
                b"Identity-Alignment" => {
                    for id in txt_value.split(',') {
                        let id = id.trim();
                        hashify::fnc_map_ignore_case!(id.as_bytes(),
                            b"dkim" => {
                                f.identity_alignment =
                                    if f.identity_alignment == IdentityAlignment::Spf {
                                        IdentityAlignment::DkimSpf
                                    } else {
                                        IdentityAlignment::Dkim
                                    };
                            },
                            b"spf" => {
                                f.identity_alignment =
                                    if f.identity_alignment == IdentityAlignment::Dkim {
                                        IdentityAlignment::DkimSpf
                                    } else {
                                        IdentityAlignment::Spf
                                    };
                            },
                            b"none" => {
                                f.identity_alignment = IdentityAlignment::None;
                                break;
                            },
                            _ => ()
                        );
                    }
                },
                b"Incidents" => {
                    f.incidents = txt_value.parse().unwrap_or(1);
                },
                b"Original-Envelope-Id" => {
                    f.original_envelope_id = Some(txt_value.into());
                },
                b"Original-Mail-From" => {
                    f.original_mail_from = Some(txt_value.into());
                },
                b"Original-Rcpt-To" => {
                    f.original_rcpt_to = Some(txt_value.into());
                },
                b"Reported-Domain" => {
                    budget.take()?;
                    f.reported_domains.push(txt_value.into());
                },
                b"Reported-URI" => {
                    budget.take()?;
                    f.reported_uris.push(txt_value.into());
                },
                b"Reporting-MTA" => {
                    f.reporting_mta = Some(if let Some(mta) = txt_value.strip_prefix("dns;") {
                        mta.trim().into()
                    } else {
                        txt_value.into()
                    });
                },
                b"Received-Date" => {
                    if let Some(dt) = HeaderForm::Date.parse(value).value().as_datetime() {
                        f.arrival_date = dt.to_timestamp().into();
                    }
                },
                b"SPF-DNS" => {
                    f.spf_dns = Some(txt_value.into());
                },
                b"Source-IP" => {
                    f.source_ip = if let Some((ip, _)) = txt_value.split_once(' ') {
                        ip.parse().ok()
                    } else {
                        txt_value.parse().ok()
                    };
                },
                b"Source-Port" => {
                    f.source_port = txt_value.parse().unwrap_or(0);
                },
                b"User-Agent" => {
                    f.user_agent = Some(txt_value.into());
                },
                b"Version" => {
                    f.version = txt_value.parse().unwrap_or(0);
                },
                _ => ()
            );
        }

        if has_ft {
            Ok(f)
        } else {
            Err(ReportError::Parse(
                "Missing Feedback-Type field".to_string(),
            ))
        }
    }
}

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../../stalwart-tests/unit/smtp-report/src/arf/parse/test.rs"]
mod test;
