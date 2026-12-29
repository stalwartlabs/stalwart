/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::{ValueColumn, chunk::backoff};
use crate::{IterateParams, Key, Subspace, write::AnyKey};

const MAX_RANGES_PER_STATEMENT: usize = 64;

pub(crate) type Bounds = (Vec<u8>, Vec<u8>);

pub(crate) type RangeCallback<'y> =
    &'y mut (dyn for<'x> FnMut(&'x [u8], &'x [u8]) -> trc::Result<bool> + Send + Sync);

pub(crate) enum Emitted<E> {
    Done,
    Stopped,
    TimedOut { error: E, delivered: bool },
}

pub(crate) enum Timeout<E> {
    Begin(E),
    Statement(E),
}

pub(crate) enum RangeAttempt {
    Finished,
    TimedOut { delivered: bool },
    BeginTimedOut(trc::Error),
}

pub(crate) enum RangeStep {
    Finished,
    Retry,
    IterateEach,
}

pub(crate) struct RangeScan {
    bounds: Vec<Bounds>,
    pub(crate) cursor: RangeCursor,
    per_statement: usize,
    attempt: u32,
}

#[derive(Default)]
pub(crate) struct RangeCursor {
    pub(crate) start: usize,
    pub(crate) resumed: bool,
    pub(crate) last_key: Vec<u8>,
}

impl RangeScan {
    pub(crate) fn new<T: Key>(ranges: &[IterateParams<T>]) -> Self {
        RangeScan {
            bounds: ranges
                .iter()
                .map(|params| (params.begin.serialize(0), params.end.serialize(0)))
                .collect(),
            cursor: RangeCursor::default(),
            per_statement: MAX_RANGES_PER_STATEMENT,
            attempt: 0,
        }
    }

    pub(crate) fn is_finished(&self) -> bool {
        self.cursor.start >= self.bounds.len()
    }

    pub(crate) fn is_single_statement(&self) -> bool {
        self.chunk_end() == self.bounds.len()
    }

    pub(crate) fn chunk(&self) -> &[Bounds] {
        self.bounds
            .get(self.cursor.start..self.chunk_end())
            .unwrap_or_default()
    }

    pub(crate) fn chunk_done(&mut self) {
        self.cursor.start = self.chunk_end();
        self.cursor.resumed = false;
    }

    pub(crate) fn chunk_timed_out(&mut self, delivered: bool) -> RangeAttempt {
        if delivered {
            let end = self.chunk_end();
            self.cursor.advance(&mut self.bounds, end);
        }
        RangeAttempt::TimedOut { delivered }
    }

    pub(crate) async fn next_step(&mut self, attempt: RangeAttempt) -> trc::Result<RangeStep> {
        match attempt {
            RangeAttempt::Finished => return Ok(RangeStep::Finished),
            RangeAttempt::BeginTimedOut(error) => {
                if !backoff(&mut self.attempt).await {
                    return Err(error);
                }
            }
            RangeAttempt::TimedOut { delivered: true } => self.attempt = 0,
            RangeAttempt::TimedOut { delivered: false } => {
                match self.cursor.halve(self.per_statement, self.bounds.len()) {
                    Some(size) => self.per_statement = size,
                    None => return Ok(RangeStep::IterateEach),
                }
            }
        }
        Ok(RangeStep::Retry)
    }

    pub(crate) fn remaining(
        &self,
        subspace: Subspace,
        column: ValueColumn,
    ) -> impl Iterator<Item = IterateParams<AnyKey<Vec<u8>>>> {
        self.cursor
            .remaining(&self.bounds)
            .map(move |(begin, end)| {
                IterateParams::new(
                    AnyKey {
                        subspace,
                        key: begin,
                    },
                    AnyKey {
                        subspace,
                        key: end.to_vec(),
                    },
                )
                .set_values(column.is_selected())
            })
    }

    fn chunk_end(&self) -> usize {
        self.bounds
            .len()
            .min(self.cursor.start + self.per_statement)
    }
}

impl RangeCursor {
    pub(crate) fn advance(&mut self, bounds: &mut [Bounds], end: usize) {
        let last_key = self.last_key.as_slice();
        self.start = bounds.get(self.start..end).map_or(end, |chunk| {
            self.start + chunk.partition_point(|(_, range_end)| range_end.as_slice() <= last_key)
        });
        self.resumed = match bounds.get_mut(self.start) {
            Some((begin, _)) if begin.as_slice() <= last_key => {
                begin.clone_from(&self.last_key);
                true
            }
            _ => false,
        };
    }

    pub(crate) fn halve(&self, per_statement: usize, total: usize) -> Option<usize> {
        let size = per_statement.min(total.saturating_sub(self.start));
        (size > 1).then_some(size / 2)
    }

    pub(crate) fn remaining<'x>(
        &'x self,
        bounds: &'x [Bounds],
    ) -> impl Iterator<Item = (Vec<u8>, &'x [u8])> + 'x {
        bounds
            .iter()
            .enumerate()
            .skip(self.start)
            .map(|(position, (begin, end))| {
                let mut begin = begin.clone();
                if position == self.start && self.resumed {
                    begin.push(0);
                }
                (begin, end.as_slice())
            })
    }
}

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../../../stalwart-tests/unit/store/src/backend/sql/range_scan/tests.rs"]
mod tests;
