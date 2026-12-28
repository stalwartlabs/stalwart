/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::CommitError;
use crate::{
    Subspace,
    backend::{
        deserialize_i64_le,
        rocksdb::{
            CfCache,
            slots::{queue_quota_read_options, sum_slots},
        },
    },
    write::{
        Advance, Allocation, AssignedIds, Batch, BatchCursor, LogBuffer, LogCollection, LogSet,
        MergeOperation, MergeResult, ValueClass, ValueOp, assert::AssertValue,
    },
};
use rocksdb::{BoundColumnFamily, OptimisticTransactionDB, ReadOptions, Transaction};
use std::sync::Arc;

pub(super) struct WriteAttempt<'a> {
    txn: &'a Transaction<'a, OptimisticTransactionDB>,
    ids: &'a mut AssignedIds,
    counter_slot: u8,
    cfs: CfCache<'a>,
    cursor: BatchCursor,
    key: Vec<u8>,
    log: LogBuffer,
}

impl<'a> WriteAttempt<'a> {
    pub(super) fn apply(
        db: &'a OptimisticTransactionDB,
        txn: &'a Transaction<'a, OptimisticTransactionDB>,
        batch: &mut Batch<'_>,
        ids: &'a mut AssignedIds,
        counter_slot: u8,
    ) -> Result<(), CommitError> {
        let mut attempt = WriteAttempt {
            txn,
            ids,
            counter_slot,
            cfs: CfCache::new(db),
            cursor: BatchCursor::new(batch),
            key: Vec::with_capacity(64),
            log: LogBuffer::default(),
        };
        if batch.has_allocations() {
            attempt.allocate(batch)?;
        }

        for op in batch.ops.iter_mut() {
            match attempt.cursor.advance(op, attempt.ids) {
                Advance::Cursor => {}
                Advance::Value { class, op } => attempt.value(class, op)?,
                Advance::Index { field, key, set } => attempt.index(field, key, set)?,
                Advance::Log { collection, set } => attempt.log(collection, set)?,
                Advance::ClearRange { subspace, from, to } => {
                    attempt.clear_range(subspace, from, to)?
                }
                Advance::Assert {
                    class,
                    assert_value,
                } => attempt.assert(class, assert_value)?,
            }
        }
        Ok(())
    }

    fn allocate(&mut self, batch: &Batch<'_>) -> Result<(), CommitError> {
        let cf = self.cfs.get(Subspace::Counter);
        let key = &mut self.key;
        let mut slots = None;

        for allocation in batch.allocations() {
            key.clear();
            allocation.serialize_key_into(key, 0);
            match allocation {
                Allocation::Bounded(bound) if bound.allows_overshoot() => {
                    let iter = slots.get_or_insert_with(|| {
                        self.txn.raw_iterator_cf_opt(cf, queue_quota_read_options())
                    });
                    let sum = sum_slots(iter, key, self.counter_slot)?;
                    bound.verify(sum.total.saturating_add(bound.by))?;
                    key.push(self.counter_slot);
                    let value = sum.own.saturating_add(bound.by);
                    self.txn.put_cf(cf, &*key, &value.to_le_bytes()[..])?;
                }
                _ => {
                    let last_id = read_counter(self.txn, cf, key)? + allocation.increment_by();
                    self.txn.put_cf(cf, &*key, &last_id.to_le_bytes()[..])?;
                    self.ids.apply(allocation, last_id)?;
                }
            }
        }
        Ok(())
    }

    fn value(&mut self, class: &ValueClass, op: &mut ValueOp) -> Result<(), CommitError> {
        self.cursor.value_key(class, &mut self.key, 0);
        let subspace = self.cursor.subspace(class);

        match op {
            ValueOp::Set(value) => {
                let value = value.resolve(self.ids)?;
                self.txn
                    .put_cf(self.cfs.get(subspace), &self.key, &*value)?;
            }
            ValueOp::MergeFnc(merge) => self.merge(subspace, merge)?,
            ValueOp::AtomicAdd(by) => {
                if class.is_queue_quota() {
                    self.key.push(self.counter_slot);
                }
                self.atomic_add(subspace, *by)?;
            }
            ValueOp::AddAndGet(by) => self.add_and_get(subspace, *by)?,
            ValueOp::Clear => self.txn.delete_cf(self.cfs.get(subspace), &self.key)?,
        }
        Ok(())
    }

    fn merge(&mut self, subspace: Subspace, merge: &MergeOperation) -> Result<(), CommitError> {
        let cf = self.cfs.get(subspace);
        let merged = (merge.0)(
            self.ids,
            self.txn
                .get_pinned_for_update_cf(cf, &self.key, true)?
                .as_deref(),
        )?;

        match merged {
            MergeResult::Update(value) => self.txn.put_cf(cf, &self.key, value)?,
            MergeResult::Delete => self.txn.delete_cf(cf, &self.key)?,
            MergeResult::Skip => (),
        }
        Ok(())
    }

    fn atomic_add(&mut self, subspace: Subspace, by: i64) -> Result<(), CommitError> {
        let cf = self.cfs.get(subspace);
        let value = read_counter(self.txn, cf, &self.key)?.saturating_add(by);
        self.txn
            .put_cf(cf, &self.key, &value.to_le_bytes()[..])
            .map_err(Into::into)
    }

    fn add_and_get(&mut self, subspace: Subspace, by: i64) -> Result<(), CommitError> {
        let cf = self.cfs.get(subspace);
        let value = read_counter(self.txn, cf, &self.key)? + by;
        self.txn.put_cf(cf, &self.key, &value.to_le_bytes()[..])?;
        self.ids.push_counter_id(value);
        Ok(())
    }

    fn index(&mut self, field: u8, key: &[u8], set: bool) -> Result<(), CommitError> {
        self.cursor.index_key(field, key, &mut self.key, 0);
        let cf = self.cfs.get(Subspace::Indexes);
        if set {
            self.txn.put_cf(cf, &self.key, [])
        } else {
            self.txn.delete_cf(cf, &self.key)
        }
        .map_err(Into::into)
    }

    fn log(&mut self, collection: LogCollection, set: &LogSet) -> Result<(), CommitError> {
        self.cursor.log_key(collection, self.ids, &mut self.key, 0);
        self.txn
            .put_cf(
                self.cfs.get(Subspace::Logs),
                &self.key,
                self.log.resolve(collection, set, self.ids),
            )
            .map_err(Into::into)
    }

    fn clear_range(
        &mut self,
        subspace: Subspace,
        from: &[u8],
        to: &[u8],
    ) -> Result<(), CommitError> {
        let cf = self.cfs.get(subspace);
        let mut options = ReadOptions::default();
        options.set_iterate_upper_bound(to.to_vec());
        let mut iter = self.txn.raw_iterator_cf_opt(cf, options);
        iter.seek(from);
        let mut keys = Vec::new();
        while let Some(key) = iter.key() {
            keys.push(key.to_vec());
            iter.next();
        }
        iter.status()?;
        drop(iter);
        for key in keys {
            self.txn.delete_cf(cf, key)?;
        }
        Ok(())
    }

    fn assert(
        &mut self,
        class: &ValueClass,
        assert_value: &AssertValue,
    ) -> Result<(), CommitError> {
        self.cursor.value_key(class, &mut self.key, 0);
        let cf = self.cfs.get(self.cursor.subspace(class));
        let matches = self
            .txn
            .get_pinned_for_update_cf(cf, &self.key, true)?
            .map_or_else(
                || assert_value.is_none(),
                |value| assert_value.matches(&value),
            );
        if matches {
            Ok(())
        } else if assert_value.is_none() && self.is_absent_at_snapshot(class)? {
            Err(CommitError::KeyTaken)
        } else {
            Err(CommitError::Internal(
                trc::StoreEvent::AssertValueFailed.into(),
            ))
        }
    }

    #[cold]
    fn is_absent_at_snapshot(&mut self, class: &ValueClass) -> Result<bool, CommitError> {
        let snapshot = self.txn.snapshot();
        let mut options = ReadOptions::default();
        options.set_snapshot(&snapshot);
        let cf = self.cfs.get(self.cursor.subspace(class));
        Ok(self
            .txn
            .get_pinned_cf_opt(cf, &self.key, &options)?
            .is_none())
    }
}

fn read_counter(
    txn: &Transaction<'_, OptimisticTransactionDB>,
    cf: &Arc<BoundColumnFamily<'_>>,
    key: &[u8],
) -> Result<i64, CommitError> {
    match txn.get_pinned_for_update_cf(cf, key, true)? {
        Some(bytes) => deserialize_i64_le(key, &bytes).map_err(CommitError::from),
        None => Ok(0),
    }
}
