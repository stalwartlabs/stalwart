/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::{
    MAX_VALUE_SIZE,
    known::KnownValues,
    window::{WindowLoad, read_keys},
};
use crate::{
    WITH_SUBSPACE,
    write::{Advance, AssignedIds, Batch, BatchCursor, Operation, ValueOp, assert::AssertValue},
};
use ahash::AHashSet;
use fdb::Transaction;
use std::ops::Range;
use xxhash_rust::xxh3::xxh3_64;

const MIN_PREREAD_MERGES: usize = 2;
const MIN_PREREAD_ASSERTS: usize = 3;

enum Slot {
    Sequential,
    Missing,
    Value(Range<usize>),
    Head(Range<usize>),
    Checked(bool),
}

struct PlannedRead {
    key: Range<usize>,
    slot: usize,
    check: Option<AssertValue>,
}

pub(super) enum Prefetched<'x> {
    Value(Option<&'x [u8]>),
    Head(&'x [u8]),
    Sequential,
}

#[derive(Default)]
pub(super) struct PreRead {
    keys: Vec<u8>,
    reads: Vec<PlannedRead>,
    values: Vec<u8>,
    slots: Vec<Slot>,
    next: usize,
}

fn window_reads<'k>(
    keys: &'k [u8],
    reads: &'k [PlannedRead],
) -> impl Iterator<Item = (usize, &'k [u8])> + use<'k> {
    reads
        .iter()
        .enumerate()
        .filter_map(move |(index, read)| keys.get(read.key.clone()).map(|key| (index, key)))
}

impl PreRead {
    pub(super) fn plan(batch: &mut Batch<'_>, ids: &mut AssignedIds) -> Option<Self> {
        let mut merges = 0;
        let mut asserts = 0;
        let is_worthwhile = batch.ops.iter().any(|op| {
            match op {
                Operation::Value {
                    op: ValueOp::MergeFnc(_),
                    ..
                } => merges += 1,
                Operation::AssertValue { .. } => asserts += 1,
                _ => return false,
            }
            merges >= MIN_PREREAD_MERGES || asserts >= MIN_PREREAD_ASSERTS
        });
        if !is_worthwhile {
            return None;
        }

        let mark = ids.mark();
        let mut plan = PreRead::default();
        let mut cursor = BatchCursor::new(batch);
        let mut touched = AHashSet::with_capacity(batch.ops.len());
        let mut range_cleared = false;
        let mut key = Vec::with_capacity(64);
        for op in batch.ops.iter_mut() {
            match cursor.advance(op, ids) {
                Advance::Value { class, op } => {
                    cursor.value_key(class, &mut key, WITH_SUBSPACE);
                    let is_untouched = touched.insert(xxh3_64(&key)) && !range_cleared;
                    if matches!(op, ValueOp::MergeFnc(_)) {
                        plan.push(&key, is_untouched, None);
                    }
                }
                Advance::Assert {
                    class,
                    assert_value,
                } => {
                    cursor.value_key(class, &mut key, WITH_SUBSPACE);
                    let is_untouched = touched.insert(xxh3_64(&key)) && !range_cleared;
                    plan.push(&key, is_untouched, Some(*assert_value));
                }
                Advance::ClearRange { .. } => range_cleared = true,
                _ => {}
            }
        }
        ids.rollback(mark);
        Some(plan)
    }

    fn push(&mut self, key: &[u8], is_untouched: bool, check: Option<AssertValue>) {
        if is_untouched {
            let start = self.keys.len();
            self.keys.extend_from_slice(key);
            self.reads.push(PlannedRead {
                key: start..self.keys.len(),
                slot: self.slots.len(),
                check,
            });
            self.slots.push(Slot::Missing);
        } else {
            self.slots.push(Slot::Sequential);
        }
    }

    pub(super) async fn read(
        &mut self,
        trx: &mut Transaction<'_>,
        load: &WindowLoad,
        known: &mut KnownValues,
    ) -> fdb::Result<()> {
        let PreRead {
            keys,
            reads,
            values,
            slots,
            next,
            ..
        } = self;
        *next = 0;
        values.clear();
        for read in reads.iter() {
            if let Some(slot) = slots.get_mut(read.slot) {
                *slot = Slot::Missing;
            }
        }
        let checked_key = |index: usize| {
            reads
                .get(index)
                .filter(|read| read.check.is_some())
                .and_then(|read| keys.get(read.key.clone()))
        };
        read_keys(
            trx,
            load,
            window_reads(keys, reads),
            checked_key,
            |index, value| {
                let Some(read) = reads.get(index) else {
                    return;
                };
                let (Some(slot), Some(bytes)) = (slots.get_mut(read.slot), value.bytes()) else {
                    return;
                };
                if let Some(check) = read.check {
                    *slot = Slot::Checked(check.matches(bytes));
                    if let Some(key) = keys.get(read.key.clone()) {
                        known.update(known.slot(key), move || Some(value));
                    }
                } else {
                    let start = values.len();
                    values.extend_from_slice(bytes);
                    *slot = if bytes.len() < MAX_VALUE_SIZE {
                        Slot::Value(start..values.len())
                    } else {
                        Slot::Head(start..values.len())
                    };
                }
            },
        )
        .await
    }

    pub(super) fn prefetched(&self) -> impl Iterator<Item = (&[u8], Option<&[u8]>)> {
        self.reads.iter().filter_map(|read| {
            let key = self.keys.get(read.key.clone())?;
            match self.slots.get(read.slot)? {
                Slot::Value(value) => Some((key, Some(self.values.get(value.clone())?))),
                Slot::Missing => Some((key, None)),
                Slot::Head(_) | Slot::Checked(_) | Slot::Sequential => None,
            }
        })
    }

    pub(super) fn next_merge(&mut self) -> Prefetched<'_> {
        let index = self.next_index();
        match self.slots.get(index) {
            Some(Slot::Value(range)) => self
                .values
                .get(range.clone())
                .map_or(Prefetched::Sequential, |value| {
                    Prefetched::Value(Some(value))
                }),
            Some(Slot::Head(range)) => self
                .values
                .get(range.clone())
                .map_or(Prefetched::Sequential, Prefetched::Head),
            Some(Slot::Missing) => Prefetched::Value(None),
            Some(Slot::Checked(_) | Slot::Sequential) | None => Prefetched::Sequential,
        }
    }

    pub(super) fn next_assert(&mut self, assert_value: &AssertValue) -> Option<bool> {
        let index = self.next_index();
        match self.slots.get(index)? {
            Slot::Checked(matches) => Some(*matches),
            Slot::Missing => Some(assert_value.is_none()),
            Slot::Value(_) | Slot::Head(_) | Slot::Sequential => None,
        }
    }

    fn next_index(&mut self) -> usize {
        let index = self.next;
        self.next += 1;
        index
    }
}

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../../../stalwart-tests/unit/store/src/backend/foundationdb/preread/tests.rs"]
mod tests;
