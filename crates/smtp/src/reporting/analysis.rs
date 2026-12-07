/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

// SPDX-SnippetBegin
// SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
// SPDX-License-Identifier: LicenseRef-SEL
#[cfg(feature = "enterprise")]
use common::psl;
// SPDX-SnippetEnd
use common::{
    Server,
    network::memory::{MemoryClass, MemoryReservation},
};
use compact_str::{CompactString, ToCompactString, format_compact};
use mail_parser::{Message, MessagePart, PartKind};
use memchr::memmem;
use registry::{
    schema::structs::{ArfExternalReport, DmarcExternalReport, TlsExternalReport},
    types::datetime::UTCDateTime,
};
use smtp_report::{
    arf::FeedbackReport,
    dmarc::AggregateReport,
    flate2::read::GzDecoder,
    tlsrpt::TlsReport,
    zip::{
        ZipArchive,
        read::{ArchiveOffset, Config},
    },
};
use std::{
    borrow::Cow,
    io::{self, Cursor, Read},
};
use store::write::{BatchBuilder, now};
use trc::{EventType, IncomingReportEvent, ServerEvent};
// SPDX-SnippetBegin
// SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
// SPDX-License-Identifier: LicenseRef-SEL
#[cfg(feature = "enterprise")]
use types::id::Id;
// SPDX-SnippetEnd

use crate::reporting::{inbound::LogReport, index::ExternalReportIndex};

const PARSE_AMPLIFICATION: u64 = 32;
const PARSED_ENTRY_SIZE: u64 = 640;
const MAX_REPORT_PARTS: usize = 3;
#[cfg(feature = "enterprise")]
const MAX_TENANT_DOMAINS: usize = 16;
const MAX_ZIP_ENTRIES: u16 = 16;
const MAX_ZIP_DIRECTORY_SIZE: u32 = 64 * 1024;
const ZIP_EOCD_LEN: usize = 22;
const ZIP_EOCD_SIGNATURE: &[u8] = b"PK\x05\x06";
const ZIP_CDFH_SIGNATURE: &[u8] = b"PK\x01\x02";

enum Compression {
    None,
    Gzip,
    Zip,
}

enum Format<D, T, A> {
    Dmarc(D),
    Tls(T),
    Arf(A),
}

pub(crate) struct ReportData<'x> {
    compression: Compression,
    format: Format<(), (), ()>,
    data: Cow<'x, [u8]>,
}

impl<'x> ReportData<'x> {
    fn from_part(part: MessagePart<'x>) -> Option<Self> {
        let (compression, format) = Self::classify(&part)?;
        Some(ReportData {
            compression,
            format,
            data: match part.text() {
                Some(Cow::Borrowed(text)) => Cow::Borrowed(text.as_bytes()),
                Some(Cow::Owned(text)) => Cow::Owned(text.into_bytes()),
                None => part.decoded(),
            },
        })
    }

    fn classify(part: &MessagePart<'_>) -> Option<(Compression, Format<(), (), ()>)> {
        match part.kind() {
            PartKind::Text => {
                if part
                    .content_type()
                    .and_then(|ct| ct.subtype())
                    .is_some_and(|t| t.eq_ignore_ascii_case("xml"))
                    || part
                        .attachment_name()
                        .and_then(|n| n.rsplit_once('.'))
                        .is_some_and(|(_, e)| e.eq_ignore_ascii_case("xml"))
                {
                    Some((Compression::None, Format::Dmarc(())))
                } else if part.is_content_type("message", "feedback-report") {
                    Some((Compression::None, Format::Arf(())))
                } else {
                    None
                }
            }
            PartKind::Binary | PartKind::InlineBinary => {
                if part.is_content_type("message", "feedback-report") {
                    return Some((Compression::None, Format::Arf(())));
                }

                let subtype = part
                    .content_type()
                    .and_then(|ct| ct.subtype())
                    .unwrap_or("");
                let attachment_name = part.attachment_name();
                let ext = attachment_name
                    .and_then(|f| f.rsplit_once('.'))
                    .map_or("", |(_, e)| e);
                let tls_parts = subtype.rsplit_once('+');
                let compression = match (tls_parts.map(|(_, c)| c).unwrap_or(subtype), ext) {
                    ("gzip", _) => Compression::Gzip,
                    ("zip", _) => Compression::Zip,
                    (_, "gz") => Compression::Gzip,
                    (_, "zip") => Compression::Zip,
                    _ => Compression::None,
                };
                let format = match (tls_parts.map(|(c, _)| c).unwrap_or(subtype), ext) {
                    ("xml", _) => Format::Dmarc(()),
                    ("tlsrpt", _) | (_, "json") => Format::Tls(()),
                    _ => {
                        if attachment_name.is_some_and(|n| n.contains(".xml") || n.contains('!')) {
                            Format::Dmarc(())
                        } else {
                            return None;
                        }
                    }
                };

                Some((compression, format))
            }
            _ => None,
        }
    }

    fn extract(message: &'x Message<'x>) -> impl Iterator<Item = Self> {
        message
            .root()
            .parts()
            .filter_map(Self::from_part)
            .take(MAX_REPORT_PARTS)
    }

    pub(crate) fn is_present(message: &Message<'_>) -> bool {
        message
            .root()
            .parts()
            .any(|part| ReportData::classify(&part).is_some())
    }
}

struct ParsedReport {
    from: String,
    to: Vec<String>,
    subject: String,
    report: Format<AggregateReport, TlsReport, FeedbackReport<'static>>,
}

impl ParsedReport {
    fn parse(
        message: &Message<'_>,
        memory: &mut MemoryReservation,
        max_size: usize,
        max_entries: usize,
        session_id: u64,
    ) -> Option<Self> {
        let from: String = message
            .from()
            .and_then(|a| a.last())
            .and_then(|a| a.address())
            .unwrap_or_default()
            .into();

        for report in ReportData::extract(message) {
            let mut memory = memory.scope();
            if !matches!(report.compression, Compression::None)
                && let Err(err) = memory
                    .try_reserve_extra((report.data.len() as u64).saturating_add(max_size as u64))
            {
                trc::error!(err.span_id(session_id).caused_by(trc::location!()));
                continue;
            }
            let decompressed = match report.compression {
                Compression::None => Ok(report.data),
                Compression::Gzip => {
                    read_capped(GzDecoder::new(report.data.as_ref()), 0, max_size).map(Cow::Owned)
                }
                Compression::Zip => read_zip(&report.data, max_size).map(Cow::Owned),
            };
            let data = match decompressed {
                Ok(data) => data,
                Err(err) => {
                    trc::event!(
                        IncomingReport(IncomingReportEvent::DecompressError),
                        SpanId = session_id,
                        From = CompactString::from(&from),
                        Reason = err.to_compact_string(),
                        CausedBy = trc::location!()
                    );
                    continue;
                }
            };

            let parsed_size = (data.len() as u64)
                .saturating_mul(PARSE_AMPLIFICATION)
                .min((max_entries as u64).saturating_mul(PARSED_ENTRY_SIZE));
            if let Err(err) =
                memory.try_reserve_extra((data.len() as u64).saturating_add(parsed_size))
            {
                trc::error!(err.span_id(session_id).caused_by(trc::location!()));
                continue;
            }

            let report = match report.format {
                Format::Dmarc(_) => match AggregateReport::parse_xml_with_limit(&data, max_entries)
                {
                    Ok(report) => {
                        report.log();
                        Format::Dmarc(report)
                    }
                    Err(err) => {
                        trc::event!(
                            IncomingReport(IncomingReportEvent::DmarcParseFailed),
                            SpanId = session_id,
                            From = CompactString::from(&from),
                            Reason = err.to_compact_string(),
                            CausedBy = trc::location!()
                        );
                        continue;
                    }
                },
                Format::Tls(_) => match TlsReport::parse_json_with_limit(&data, max_entries) {
                    Ok(report) => {
                        report.log();
                        Format::Tls(report)
                    }
                    Err(err) => {
                        trc::event!(
                            IncomingReport(IncomingReportEvent::TlsRpcParseFailed),
                            SpanId = session_id,
                            From = CompactString::from(&from),
                            Reason = format_compact!("{err:?}"),
                            CausedBy = trc::location!()
                        );
                        continue;
                    }
                },
                Format::Arf(_) => match FeedbackReport::parse_arf_with_limit(&data, max_entries) {
                    Ok(report) => {
                        report.log();
                        Format::Arf(report.into_owned())
                    }
                    Err(err) => {
                        trc::event!(
                            IncomingReport(IncomingReportEvent::ArfParseFailed),
                            SpanId = session_id,
                            From = CompactString::from(&from),
                            Reason = err.to_compact_string(),
                            CausedBy = trc::location!()
                        );
                        continue;
                    }
                },
            };
            memory.commit();

            return Some(ParsedReport {
                from,
                to: message.to().map_or_else(Vec::new, |a| {
                    a.mailboxes()
                        .filter_map(|a| a.address())
                        .map(|a| a.into())
                        .collect()
                }),
                subject: message.subject().unwrap_or_default().into(),
                report,
            });
        }

        None
    }
}

pub trait AnalyzeReport: Sync + Send {
    fn analyze_report(&self, message: Message<'static>, session_id: u64);
}

impl AnalyzeReport for Server {
    fn analyze_report(&self, message: Message<'static>, session_id: u64) {
        let core = self.clone();
        tokio::spawn(async move {
            let mut memory = core.memory_reservation(MemoryClass::SmtpInbound);
            if let Err(err) = memory.try_reserve_to(message.raw().len() as u64) {
                trc::error!(err.span_id(session_id).caused_by(trc::location!()));
                return;
            }
            let max_size = core.core.smtp.report.analysis.max_size;
            let max_entries = core.core.smtp.report.analysis.max_entries;

            let (parsed, _memory) = match tokio::task::spawn_blocking(move || {
                let parsed =
                    ParsedReport::parse(&message, &mut memory, max_size, max_entries, session_id);
                (parsed, memory)
            })
            .await
            {
                Ok(result) => result,
                Err(err) => {
                    trc::error!(
                        EventType::Server(ServerEvent::ThreadError)
                            .reason(err)
                            .details("Report analysis failed")
                            .span_id(session_id)
                            .caused_by(trc::location!())
                    );
                    return;
                }
            };
            let Some(ParsedReport {
                from,
                to,
                subject,
                report,
            }) = parsed
            else {
                return;
            };

            // Store report
            if let Some(expires_in) = &core.core.smtp.report.analysis.store {
                let expires = now() + expires_in.as_secs();
                let item_id = core.inner.data.queue_id_gen.generate();
                let mut batch = BatchBuilder::new();

                match report {
                    Format::Dmarc(report) => {
                        #[cfg_attr(not(feature = "enterprise"), allow(unused_mut))]
                        let mut report = DmarcExternalReport {
                            from,
                            to: to.into(),
                            subject,
                            // SPDX-SnippetBegin
                            // SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
                            // SPDX-License-Identifier: LicenseRef-SEL
                            #[cfg(feature = "enterprise")]
                            member_tenant_id: None,
                            // SPDX-SnippetEnd
                            expires_at: UTCDateTime::from_timestamp(expires as i64),
                            received_at: UTCDateTime::now(),
                            report: report.into(),
                        };
                        // SPDX-SnippetBegin
                        // SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
                        // SPDX-License-Identifier: LicenseRef-SEL
                        #[cfg(feature = "enterprise")]
                        {
                            report.member_tenant_id = tenant_id(&core, report.domains()).await;
                        }
                        // SPDX-SnippetEnd
                        report.write_ops(&mut batch, item_id, true);
                    }
                    Format::Tls(report) => {
                        #[cfg_attr(not(feature = "enterprise"), allow(unused_mut))]
                        let mut report = TlsExternalReport {
                            from,
                            to: to.into(),
                            subject,
                            // SPDX-SnippetBegin
                            // SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
                            // SPDX-License-Identifier: LicenseRef-SEL
                            #[cfg(feature = "enterprise")]
                            member_tenant_id: None,
                            // SPDX-SnippetEnd
                            expires_at: UTCDateTime::from_timestamp(expires as i64),
                            received_at: UTCDateTime::now(),
                            report: report.into(),
                        };
                        // SPDX-SnippetBegin
                        // SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
                        // SPDX-License-Identifier: LicenseRef-SEL
                        #[cfg(feature = "enterprise")]
                        {
                            report.member_tenant_id = tenant_id(&core, report.domains()).await;
                        }
                        // SPDX-SnippetEnd
                        report.write_ops(&mut batch, item_id, true);
                    }
                    Format::Arf(report) => {
                        #[cfg_attr(not(feature = "enterprise"), allow(unused_mut))]
                        let mut report = ArfExternalReport {
                            from,
                            to: to.into(),
                            subject,
                            // SPDX-SnippetBegin
                            // SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
                            // SPDX-License-Identifier: LicenseRef-SEL
                            #[cfg(feature = "enterprise")]
                            member_tenant_id: None,
                            // SPDX-SnippetEnd
                            expires_at: UTCDateTime::from_timestamp(expires as i64),
                            received_at: UTCDateTime::now(),
                            report: report.into(),
                        };
                        // SPDX-SnippetBegin
                        // SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
                        // SPDX-License-Identifier: LicenseRef-SEL
                        #[cfg(feature = "enterprise")]
                        {
                            report.member_tenant_id = tenant_id(&core, report.domains()).await;
                        }
                        // SPDX-SnippetEnd
                        report.write_ops(&mut batch, item_id, true);
                    }
                }

                if let Err(err) = core.core.storage.data.write_batch(&mut batch).await
                    && !err.is_assertion_failure()
                {
                    trc::error!(
                        err.span_id(session_id)
                            .caused_by(trc::location!())
                            .details("Failed to write report")
                    );
                }
            }
        });
    }
}

// SPDX-SnippetBegin
// SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
// SPDX-License-Identifier: LicenseRef-SEL
#[cfg(feature = "enterprise")]
async fn tenant_id<'x>(server: &Server, domains: impl Iterator<Item = &'x str>) -> Option<Id> {
    let mut seen = Vec::with_capacity(MAX_TENANT_DOMAINS);
    let mut tenant_id = None;
    for domain in domains.filter_map(psl::domain_str) {
        if seen.contains(&domain) {
            continue;
        }
        if seen.len() == MAX_TENANT_DOMAINS {
            return None;
        }
        seen.push(domain);
        if let Some(domain_tenant_id) = server
            .domain(domain)
            .await
            .map_err(|err| {
                trc::error!(
                    err.caused_by(trc::location!())
                        .details("Failed to lookup domain")
                );
            })
            .unwrap_or_default()
            .and_then(|domain| domain.id_tenant)
            .map(Id::from)
        {
            match tenant_id {
                None => tenant_id = Some(domain_tenant_id),
                Some(current) if current != domain_tenant_id => return None,
                Some(_) => {}
            }
        }
    }

    tenant_id
}
// SPDX-SnippetEnd

fn read_zip(data: &[u8], max_size: usize) -> io::Result<Vec<u8>> {
    check_zip_directory(data)?;
    let mut archive = ZipArchive::with_config(
        Config {
            archive_offset: ArchiveOffset::Known(0),
        },
        Cursor::new(data),
    )
    .map_err(io::Error::other)?;
    if archive.is_empty() {
        return Ok(Vec::new());
    }
    let mut file = archive.by_index(0).map_err(io::Error::other)?;
    let size_hint = file.size();
    read_capped(&mut file, size_hint, max_size)
}

fn check_zip_directory(data: &[u8]) -> io::Result<()> {
    let tail_start = data
        .len()
        .saturating_sub(ZIP_EOCD_LEN + usize::from(u16::MAX));
    let eocd = data
        .get(tail_start..)
        .and_then(|tail| memmem::rfind(tail, ZIP_EOCD_SIGNATURE).and_then(|pos| tail.get(pos..)))
        .ok_or_else(|| io::Error::other("Missing zip end of central directory record"))?;
    let Some((
        [
            _,
            _,
            _,
            _,
            disk_0,
            disk_1,
            cd_disk_0,
            cd_disk_1,
            disk_entries_0,
            disk_entries_1,
            entries_0,
            entries_1,
            size_0,
            size_1,
            size_2,
            size_3,
            offset_0,
            offset_1,
            offset_2,
            offset_3,
            comment_0,
            comment_1,
        ],
        comment,
    )) = eocd.split_first_chunk::<ZIP_EOCD_LEN>()
    else {
        return Err(io::Error::other(
            "Truncated zip end of central directory record",
        ));
    };
    let entries = u16::from_le_bytes([*entries_0, *entries_1]);
    let directory_size = u32::from_le_bytes([*size_0, *size_1, *size_2, *size_3]);
    let directory_offset = u32::from_le_bytes([*offset_0, *offset_1, *offset_2, *offset_3]);
    let directory_start = usize::try_from(directory_offset).unwrap_or(usize::MAX);
    let eocd_start = data.len().saturating_sub(eocd.len());
    if [*disk_0, *disk_1, *cd_disk_0, *cd_disk_1] != [0; 4]
        || [*disk_entries_0, *disk_entries_1] != [*entries_0, *entries_1]
        || usize::from(u16::from_le_bytes([*comment_0, *comment_1])) != comment.len()
        || entries == 0
        || entries > MAX_ZIP_ENTRIES
        || directory_size > MAX_ZIP_DIRECTORY_SIZE
        || u64::from(directory_offset) + u64::from(directory_size) != eocd_start as u64
        || data.get(directory_start..directory_start.saturating_add(ZIP_CDFH_SIGNATURE.len()))
            != Some(ZIP_CDFH_SIGNATURE)
    {
        return Err(io::Error::other("Unsupported zip central directory layout"));
    }
    Ok(())
}

fn read_capped(reader: impl Read, size_hint: u64, max_size: usize) -> io::Result<Vec<u8>> {
    let max_size = max_size as u64;
    if size_hint > max_size {
        return Err(io::Error::other(format!(
            "Report is larger than the {max_size} byte limit"
        )));
    }

    let mut buf = Vec::with_capacity(size_hint.min(64 * 1024) as usize);
    reader
        .take(max_size.saturating_add(1))
        .read_to_end(&mut buf)?;

    if buf.len() as u64 > max_size {
        return Err(io::Error::other(format!(
            "Report is larger than the {max_size} byte limit"
        )));
    }

    Ok(buf)
}
