/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

//! Parsing of TLS reports from JSON documents and from report email
//! messages.

use super::{TlsReport, seed::TlsReportSeed};
use crate::{DEFAULT_MAX_REPORT_ENTRIES, EntryBudget, ReportError, read_capped};
use flate2::read::GzDecoder;
use mail_parser::{MessageParser, PartKind};
use serde::de::DeserializeSeed;
use std::io::Cursor;
use zip::ZipArchive;

impl TlsReport {
    /// Parses an RFC 8460 JSON report document.
    ///
    /// Unknown members are ignored. Unrecognized `policy-type` and
    /// `result-type` values map to the `Other` variant.
    ///
    /// # Errors
    ///
    /// Returns [`ReportError::Parse`] if the JSON is malformed or a required
    /// member is missing: `date-range`, or `policy`, `summary`, `policy-type`
    /// or `result-type` inside a `policies` entry, or the report holds more
    /// than 100,000 `policies`, `failure-details`, `policy-string` and
    /// `mx-host` entries in total.
    pub fn parse_json(report: &[u8]) -> Result<Self, ReportError> {
        Self::parse_json_with_limit(report, DEFAULT_MAX_REPORT_ENTRIES)
    }

    pub fn parse_json_with_limit(report: &[u8], max_entries: usize) -> Result<Self, ReportError> {
        let mut deserializer = serde_json::Deserializer::from_slice(report);
        TlsReportSeed(&mut EntryBudget::new(max_entries))
            .deserialize(&mut deserializer)
            .and_then(|report| deserializer.end().map(|_| report))
            .map_err(|err| ReportError::Parse(err.to_string()))
    }

    /// Extracts and parses the TLS report attached to an RFC 5322 message.
    ///
    /// Binary parts are tried in order when their subtype (`tlsrpt+gzip`,
    /// `tlsrpt+zip`, `tlsrpt+json`) or, failing that, file extension (`.gz`,
    /// `.zip`, `.json`) identifies the report. The first part that parses is
    /// returned. `max_size` caps the decompressed size of each gzip stream or
    /// zip member.
    ///
    /// # Errors
    ///
    /// - [`ReportError::MailParse`] if `report` is not a parseable message.
    /// - [`ReportError::TooLarge`] if a decompressed report exceeds `max_size`.
    /// - [`ReportError::Decompress`] if a gzip or zip attachment is corrupt.
    /// - [`ReportError::Parse`] if every candidate part failed to parse; the
    ///   error of the last one is returned.
    /// - [`ReportError::NotFound`] if the message has no candidate part.
    pub fn parse_rfc5322(report: &[u8], max_size: usize) -> Result<Self, ReportError> {
        let message = MessageParser::new()
            .parse(report)
            .ok_or(ReportError::MailParse)?;
        let mut error = ReportError::NotFound;

        for part in message.root().parts() {
            match part.kind() {
                PartKind::Binary | PartKind::InlineBinary => {
                    enum ReportType {
                        Json,
                        Gzip,
                        Zip,
                    }

                    let (_, ext) = part
                        .attachment_name()
                        .unwrap_or("file.none")
                        .rsplit_once('.')
                        .unwrap_or(("file", "none"));
                    let subtype = part
                        .content_type()
                        .and_then(|ct| ct.subtype())
                        .unwrap_or("none");
                    let rt = if subtype.eq_ignore_ascii_case("tlsrpt+gzip") {
                        ReportType::Gzip
                    } else if subtype.eq_ignore_ascii_case("tlsrpt+zip") {
                        ReportType::Zip
                    } else if subtype.eq_ignore_ascii_case("tlsrpt+json") {
                        ReportType::Json
                    } else if ext.eq_ignore_ascii_case("gz") {
                        ReportType::Gzip
                    } else if ext.eq_ignore_ascii_case("zip") {
                        ReportType::Zip
                    } else if ext.eq_ignore_ascii_case("json") {
                        ReportType::Json
                    } else {
                        continue;
                    };
                    let report = part.decoded();

                    match rt {
                        ReportType::Gzip => {
                            let report: &[u8] = report.as_ref();
                            let buf = read_capped(GzDecoder::new(report), 0, max_size)?;

                            match Self::parse_json(&buf) {
                                Ok(report) => return Ok(report),
                                Err(err) => {
                                    error = err;
                                }
                            }
                        }
                        ReportType::Zip => {
                            let mut archive = ZipArchive::new(Cursor::new(report))
                                .map_err(|err| ReportError::Decompress(err.to_string()))?;
                            for i in 0..archive.len() {
                                match archive.by_index(i) {
                                    Ok(mut file) => {
                                        let size_hint = file.size();
                                        let buf = read_capped(&mut file, size_hint, max_size)?;
                                        match Self::parse_json(&buf) {
                                            Ok(report) => return Ok(report),
                                            Err(err) => {
                                                error = err;
                                            }
                                        }
                                    }
                                    Err(err) => {
                                        error = ReportError::Decompress(err.to_string());
                                    }
                                }
                            }
                        }
                        ReportType::Json => match Self::parse_json(&report) {
                            Ok(report) => return Ok(report),
                            Err(err) => {
                                error = err;
                            }
                        },
                    }
                }
                _ => (),
            }
        }

        Err(error)
    }
}

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../../stalwart-tests/unit/smtp-report/src/tlsrpt/parse/tests.rs"]
mod tests;
