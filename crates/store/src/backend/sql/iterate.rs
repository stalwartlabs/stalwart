/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::chunk::{ChunkPlan, ITERATE_CHUNK_SIZE, MIN_ITERATE_CHUNK_SIZE};
use crate::{IterateParams, Key};
use std::mem;

pub(crate) struct IterateScan {
    pub(crate) from: Vec<u8>,
    pub(crate) to: Vec<u8>,
    ascending: bool,
    plan: ChunkPlan,
    attempt: u32,
    last_key: Vec<u8>,
    resuming: bool,
    chunk: Chunk,
}

#[derive(Default)]
struct Chunk {
    limit: Option<u32>,
    fetched: u64,
    skip_resumed: bool,
    progressed: bool,
}

impl IterateScan {
    pub(crate) fn new<T: Key>(params: &IterateParams<T>) -> Self {
        IterateScan {
            from: params.begin.serialize(0),
            to: params.end.serialize(0),
            ascending: params.ascending,
            plan: ChunkPlan::new(params.fetch),
            attempt: 0,
            last_key: Vec::new(),
            resuming: false,
            chunk: Chunk::default(),
        }
    }

    pub(crate) fn next_chunk(&mut self) -> Option<u32> {
        let limit = self.plan.limit(self.resuming);
        self.chunk = Chunk {
            limit,
            fetched: 0,
            skip_resumed: self.resuming,
            progressed: false,
        };
        limit
    }

    #[inline]
    pub(crate) fn is_repeated(&mut self, key: &[u8]) -> bool {
        self.chunk.fetched += 1;
        mem::take(&mut self.chunk.skip_resumed) && key == self.last_key
    }

    #[inline]
    pub(crate) fn wants_more(&mut self) -> bool {
        self.plan.consume_row()
    }

    #[cfg(feature = "postgres")]
    #[inline]
    pub(crate) fn delivered(&mut self, key: &[u8]) {
        self.last_key.clear();
        self.last_key.extend_from_slice(key);
        self.chunk.progressed = true;
    }

    #[cfg(feature = "mysql")]
    #[inline]
    pub(crate) fn delivered_owned(&mut self, key: Vec<u8>) {
        self.last_key = key;
        self.chunk.progressed = true;
    }

    pub(crate) async fn has_next_chunk(&mut self, timed_out: bool) -> bool {
        if self.chunk.progressed {
            self.attempt = 0;
            if !timed_out {
                if !self.chunk.is_full() {
                    return false;
                }
                self.plan.grow();
            }
            if self.ascending {
                self.from.clone_from(&self.last_key);
            } else {
                self.to.clone_from(&self.last_key);
            }
            self.resuming = true;
            true
        } else if timed_out {
            self.plan
                .degrade(
                    ITERATE_CHUNK_SIZE,
                    MIN_ITERATE_CHUNK_SIZE,
                    &mut self.attempt,
                )
                .await
        } else {
            false
        }
    }
}

impl Chunk {
    fn is_full(&self) -> bool {
        self.limit
            .is_some_and(|limit| self.fetched >= u64::from(limit))
    }
}

#[cfg(all(test, stalwart_tests, feature = "mysql"))]
#[rustfmt::skip]
#[path = "../../../../../../stalwart-tests/unit/store/src/backend/sql/iterate/tests.rs"]
mod tests;
