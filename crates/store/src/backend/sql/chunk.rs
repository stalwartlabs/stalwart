/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{
    Fetch, ITERATE_BATCH_GROWTH,
    write::{MAX_COMMIT_ATTEMPTS, commit_backoff},
};

pub(crate) const DELETE_CHUNK_SIZE: usize = 1000;
pub(crate) const MIN_DELETE_CHUNK_SIZE: usize = 10;
pub(crate) const ITERATE_CHUNK_SIZE: usize = 1000;
pub(crate) const MIN_ITERATE_CHUNK_SIZE: usize = 10;

pub(crate) struct ChunkedDelete {
    chunk_size: usize,
    retry_count: u32,
}

impl ChunkedDelete {
    pub(crate) fn new() -> Self {
        ChunkedDelete {
            chunk_size: DELETE_CHUNK_SIZE,
            retry_count: 0,
        }
    }

    pub(crate) fn chunk_size(&self) -> usize {
        self.chunk_size
    }

    pub(crate) fn progressed(&mut self) {
        self.retry_count = 0;
    }

    pub(crate) async fn degrade(&mut self) -> bool {
        if self.chunk_size > MIN_DELETE_CHUNK_SIZE {
            self.chunk_size = (self.chunk_size / 2).max(MIN_DELETE_CHUNK_SIZE);
            true
        } else {
            self.retry().await
        }
    }

    pub(crate) async fn retry(&mut self) -> bool {
        backoff(&mut self.retry_count).await
    }
}

pub(crate) async fn backoff(attempt: &mut u32) -> bool {
    if *attempt < MAX_COMMIT_ATTEMPTS {
        tokio::time::sleep(commit_backoff(*attempt)).await;
        *attempt += 1;
        true
    } else {
        false
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ChunkPlan {
    Unbounded,
    Growing { next: u32 },
    Fixed { next: u32 },
    Capped { remaining: u32, next: u32 },
}

impl ChunkPlan {
    pub(crate) fn new(fetch: Fetch) -> Self {
        match fetch {
            Fetch::All => ChunkPlan::Unbounded,
            Fetch::Expect(rows) => ChunkPlan::Growing {
                next: rows.saturating_add(1),
            },
            Fetch::Limit(rows) => ChunkPlan::Capped {
                remaining: rows,
                next: rows,
            },
        }
    }

    pub(crate) fn limit(self, resuming: bool) -> Option<u32> {
        let rows = match self {
            ChunkPlan::Unbounded => return None,
            ChunkPlan::Growing { next } | ChunkPlan::Fixed { next } => next,
            ChunkPlan::Capped { remaining, next } => remaining.min(next),
        };
        Some(rows.saturating_add(u32::from(resuming)))
    }

    pub(crate) fn consume_row(&mut self) -> bool {
        match self {
            ChunkPlan::Capped { remaining, .. } => {
                *remaining = remaining.saturating_sub(1);
                *remaining > 0
            }
            _ => true,
        }
    }

    pub(crate) fn grow(&mut self) {
        if let ChunkPlan::Growing { next } = self {
            *next = next.saturating_mul(ITERATE_BATCH_GROWTH);
        }
    }

    fn shrink(&mut self, first: u32, min: u32) -> bool {
        match *self {
            ChunkPlan::Unbounded => {
                *self = ChunkPlan::Fixed { next: first };
                true
            }
            ChunkPlan::Growing { next } | ChunkPlan::Fixed { next } => {
                *self = ChunkPlan::Fixed {
                    next: Self::halve(next, first, min),
                };
                next > min
            }
            ChunkPlan::Capped { remaining, next } => {
                let current = remaining.min(next);
                *self = ChunkPlan::Capped {
                    remaining,
                    next: Self::halve(current, first, min),
                };
                current > min
            }
        }
    }

    fn halve(current: u32, first: u32, min: u32) -> u32 {
        (current / 2).min(first).max(min).min(current)
    }

    pub(crate) async fn degrade(&mut self, first: usize, min: usize, attempt: &mut u32) -> bool {
        self.shrink(
            u32::try_from(first).unwrap_or(u32::MAX),
            u32::try_from(min).unwrap_or(u32::MAX),
        ) || backoff(attempt).await
    }
}

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../../../stalwart-tests/unit/store/src/backend/sql/chunk/tests.rs"]
mod tests;
