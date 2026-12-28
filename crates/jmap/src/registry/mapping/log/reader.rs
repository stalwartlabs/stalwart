/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::{
    filter::{LogFilter, LogLine},
    line::{is_log_header, log_from_line, strip_ansi, with_log_header},
    rev_lines::RawRevLines,
};
use common::config::telemetry::LogFiles;
use memchr::memmem;
use registry::schema::structs::Log;
use std::{
    fs::File,
    io::{self, BufRead, BufReader, Seek, SeekFrom},
    mem,
};
use store::ahash::AHashMap;
use types::id::Id;

const FILE_SHIFT: u32 = 48;
const OFFSET_MASK: u64 = (1 << FILE_SHIFT) - 1;

pub(super) trait LogReader {
    fn read_offsets(
        &self,
        filter: &LogFilter,
        anchor: Option<u64>,
        skip_anchor: bool,
        limit: usize,
    ) -> io::Result<Option<Vec<Id>>>;

    fn read_entries(&self, ids: Option<Vec<Id>>, limit: usize) -> io::Result<Vec<(Id, Log)>>;
}

impl LogReader for LogFiles {
    fn read_offsets(
        &self,
        filter: &LogFilter,
        anchor: Option<u64>,
        skip_anchor: bool,
        limit: usize,
    ) -> io::Result<Option<Vec<Id>>> {
        if limit == 0 {
            return Ok(Some(Vec::new()));
        }
        let logs = self.newest_first()?;
        let mut entries = Vec::with_capacity(limit);
        let finder = filter.text.as_deref().map(memmem::Finder::new);
        let header_filter = filter.header_filter();
        let mut file_number = 0u64;
        let mut found_anchor = anchor.is_none();
        let file_anchor = anchor.map_or(0, |anchor| anchor >> FILE_SHIFT);

        'outer: for log in logs {
            if !found_anchor && file_anchor != file_number {
                file_number += 1;
                continue;
            }

            let file = File::open(log)?;
            let file_size = file.metadata()?.len();
            let mut rev_lines = RawRevLines::new(file);
            rev_lines.init_reader()?;

            let mut offset = file_size;
            let mut continuation_matches = false;

            for line in rev_lines {
                let line = line?;
                offset = offset.saturating_sub(line.len() as u64 + 1);

                let line_matches = finder
                    .as_ref()
                    .is_some_and(|finder| finder.find(&line).is_some());

                let kind = match &header_filter {
                    None if is_log_header(&line) => LogLine::Entry,
                    None => LogLine::Continuation,
                    Some(header_filter) => with_log_header(&line, |timestamp, rest| {
                        header_filter.classify(timestamp, rest)
                    })
                    .unwrap_or(LogLine::Continuation),
                };

                if matches!(kind, LogLine::Continuation) {
                    continuation_matches |= line_matches;
                    continue;
                }

                let text_matches =
                    finder.is_none() || mem::take(&mut continuation_matches) || line_matches;
                let id = (file_number << FILE_SHIFT) | offset;

                if !found_anchor && let Some(anchor) = anchor {
                    if id > anchor {
                        continue;
                    }
                    found_anchor = id == anchor && text_matches && matches!(kind, LogLine::Entry);
                    if !found_anchor {
                        break 'outer;
                    }
                    if skip_anchor {
                        continue;
                    }
                }

                match kind {
                    LogLine::Entry if text_matches => {
                        entries.push(Id::from(id));
                        if entries.len() == limit {
                            break 'outer;
                        }
                    }
                    LogLine::Older => break 'outer,
                    _ => {}
                }
            }

            file_number += 1;
        }

        Ok(found_anchor.then_some(entries))
    }

    fn read_entries(&self, ids: Option<Vec<Id>>, limit: usize) -> io::Result<Vec<(Id, Log)>> {
        let ids = match ids {
            Some(mut ids) => {
                ids.truncate(limit);
                ids
            }
            None => self
                .read_offsets(&LogFilter::default(), None, false, limit)?
                .unwrap_or_default(),
        };

        let logs = self.newest_first()?;

        let mut entries = Vec::with_capacity(ids.len());

        let mut offset_map = AHashMap::new();
        let total_ids = ids.len();
        for id in ids {
            let file_number = id.id() >> FILE_SHIFT;
            let offset = id.id() & OFFSET_MASK;
            offset_map
                .entry(file_number)
                .or_insert_with(Vec::new)
                .push(offset);
        }

        let mut line = String::with_capacity(256);
        let mut continuation = Vec::with_capacity(256);

        'outer: for (file_number, log) in (0u64..).zip(logs) {
            if let Some(offsets) = offset_map.get(&file_number) {
                let mut reader = BufReader::new(File::open(log)?);

                for offset in offsets {
                    reader.seek(SeekFrom::Start(*offset))?;
                    line.clear();
                    reader.read_line(&mut line)?;

                    if let Some(mut log) = log_from_line(&line) {
                        while reader.fill_buf()?.first() == Some(&b'\t') {
                            continuation.clear();
                            reader.read_until(b'\n', &mut continuation)?;
                            let key = String::from_utf8_lossy(&continuation);
                            let key = strip_ansi(&key);
                            let key = key.trim();
                            if !key.is_empty() {
                                if !log.details.is_empty() {
                                    log.details.push_str(", ");
                                }
                                log.details.push_str(key);
                            }
                        }
                        entries.push((Id::from((file_number << FILE_SHIFT) | *offset), log));

                        if entries.len() == total_ids {
                            break 'outer;
                        }
                    }
                }
            }
        }

        Ok(entries)
    }
}
