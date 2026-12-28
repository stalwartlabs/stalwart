/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use common::Server;
use groupware::calendar::{
    CalendarEventContent,
    publish::{CalendarPublisher, PublishedEvents},
};
use std::{io, mem, time::Duration};
use tokio::{
    sync::mpsc,
    time::{Instant, timeout_at},
};
use trc::AddContext;
use types::{collection::Collection, field::CalendarEventField};

const CHUNK_SIZE: usize = 64 * 1024;
const CHUNK_CAPACITY: usize = CHUNK_SIZE + CHUNK_SIZE / 8;
const MAX_BATCH: usize = 128;
const MAX_DOWNLOAD_TIME: Duration = Duration::from_secs(10 * 60);

pub struct CalendarFeed {
    server: Server,
    account_id: u32,
    events: PublishedEvents,
    publisher: CalendarPublisher,
    buffer: String,
    batch: usize,
}

pub enum FeedBody {
    Complete(String),
    Chunks { first: String, rest: FeedChunks },
}

pub struct FeedChunks {
    chunks: mpsc::Receiver<io::Result<FeedChunk>>,
    is_finished: bool,
}

impl FeedChunks {
    pub async fn next(&mut self) -> Option<io::Result<String>> {
        if self.is_finished {
            return None;
        }
        Some(match self.chunks.recv().await {
            Some(Ok(FeedChunk::More(chunk))) => Ok(chunk),
            Some(Ok(FeedChunk::Last(chunk))) => {
                self.is_finished = true;
                Ok(chunk)
            }
            Some(Err(err)) => {
                self.is_finished = true;
                Err(err)
            }
            None => {
                self.is_finished = true;
                Err(io::ErrorKind::UnexpectedEof.into())
            }
        })
    }
}

enum FeedChunk {
    More(String),
    Last(String),
}

impl CalendarFeed {
    pub(super) fn new(
        server: Server,
        account_id: u32,
        events: PublishedEvents,
        publisher: CalendarPublisher,
        name: &str,
    ) -> Self {
        let mut buffer = String::with_capacity(CHUNK_CAPACITY);
        publisher.write_header(name, &mut buffer);
        CalendarFeed {
            server,
            account_id,
            events,
            publisher,
            buffer,
            batch: MAX_BATCH,
        }
    }

    pub async fn open(mut self: Box<Self>) -> trc::Result<FeedBody> {
        match self.next_chunk().await? {
            FeedChunk::Last(content) => Ok(FeedBody::Complete(content)),
            FeedChunk::More(first) => {
                let (sender, chunks) = mpsc::channel(1);
                tokio::spawn(self.send_rest(sender, Instant::now() + MAX_DOWNLOAD_TIME));
                Ok(FeedBody::Chunks {
                    first,
                    rest: FeedChunks {
                        chunks,
                        is_finished: false,
                    },
                })
            }
        }
    }

    async fn send_rest(
        mut self: Box<Self>,
        chunks: mpsc::Sender<io::Result<FeedChunk>>,
        deadline: Instant,
    ) {
        loop {
            let chunk = self.next_chunk().await.map_err(|err| {
                trc::error!(
                    err.account_id(self.account_id)
                        .details("Failed to read a published calendar")
                        .caused_by(trc::location!())
                );
                io::Error::other("failed to read the calendar")
            });
            let is_last = !matches!(chunk, Ok(FeedChunk::More(_)));
            if !matches!(timeout_at(deadline, chunks.send(chunk)).await, Ok(Ok(()))) || is_last {
                break;
            }
        }
    }

    async fn next_chunk(&mut self) -> trc::Result<FeedChunk> {
        while self.buffer.len() < CHUNK_SIZE {
            let ids = self.events.next_ids(self.batch);
            let Some(last_id) = ids.last().copied() else {
                self.publisher.write_footer(&mut self.buffer);
                return Ok(FeedChunk::Last(mem::take(&mut self.buffer)));
            };
            let mut stopped_at = None;
            let mut read = 0;
            {
                let events = &self.events;
                let publisher = &mut self.publisher;
                let buffer = &mut self.buffer;
                self.server
                    .archives(
                        self.account_id,
                        Collection::CalendarEvent,
                        CalendarEventField::Content.into(),
                        &ids,
                        |document_id, archive| {
                            read += 1;
                            let content = archive.unarchive::<CalendarEventContent>()?;
                            if events.includes(document_id, &content.unfiltered().event) {
                                publisher.write_event(document_id, content.unfiltered(), buffer)?;
                            }
                            if buffer.len() < CHUNK_SIZE {
                                Ok(true)
                            } else {
                                stopped_at = Some(document_id);
                                Ok(false)
                            }
                        },
                    )
                    .await
                    .caused_by(trc::location!())?;
            }
            self.events.skip_through(stopped_at.unwrap_or(last_id));
            self.batch = match stopped_at {
                Some(_) => read,
                None => (self.batch * 2).min(MAX_BATCH),
            };
        }
        Ok(FeedChunk::More(mem::replace(
            &mut self.buffer,
            String::with_capacity(CHUNK_CAPACITY),
        )))
    }
}

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../../stalwart-tests/unit/scheduling/src/publish/feed/tests.rs"]
mod tests;
