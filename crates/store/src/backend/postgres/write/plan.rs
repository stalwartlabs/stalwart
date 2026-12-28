/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::{
    CommitError, KEY_LEN_HINT,
    flight::{Param, Request, StatementId, StatementKind, Transaction},
    reads::{ReadSet, missing_read, unprefixed},
};
use crate::{
    Shape, Subspace, WITH_SUBSPACE,
    write::{
        Advance, AssignedIds, Batch, BatchCursor, CounterBound, LogCollection, LogSet,
        MergeOperation, MergeResult, SetValue, ValueClass, ValueOp, assert::AssertValue,
    },
};
use std::{borrow::Cow, iter::Peekable, mem, ops::Range, vec::IntoIter};
use tokio_postgres::error::SqlState;

const MIN_DELETE_RUN: usize = 16;
const MAX_DELETE_KEYS: usize = 1000;

pub(super) struct WritePlan<'x> {
    pub(super) writes: Vec<Write<'x>>,
    keys: Vec<u8>,
    deletes: Vec<Range<usize>>,
}

pub(super) struct Write<'x> {
    pub(super) statement: StatementId,
    target: Target,
    pub(super) param: Param<'x>,
}

enum Target {
    Key(Range<usize>),
    Keys(Range<usize>),
}

#[derive(Clone, Copy)]
pub(super) struct Keys<'r> {
    keys: &'r [u8],
    deletes: &'r [&'r [u8]],
}

struct PlanBuilder<'a, 's, 'x> {
    trx: &'a mut Transaction<'s>,
    ids: &'a mut AssignedIds,
    cursor: BatchCursor,
    reads: ReadSet,
    checked_by_insert: Peekable<IntoIter<usize>>,
    key: Vec<u8>,
    log_scratch: Vec<u64>,
    plan: WritePlan<'x>,
}

impl<'x> WritePlan<'x> {
    pub(super) fn build(
        trx: &mut Transaction<'_>,
        batch: &'x mut Batch<'_>,
        ids: &mut AssignedIds,
        mut reads: ReadSet,
        key: Vec<u8>,
    ) -> Result<Self, CommitError> {
        let mut builder = PlanBuilder {
            trx,
            ids,
            cursor: BatchCursor::new(batch),
            checked_by_insert: mem::take(&mut reads.checked_by_insert)
                .into_iter()
                .peekable(),
            reads,
            key,
            log_scratch: Vec::new(),
            plan: WritePlan {
                writes: Vec::with_capacity(batch.ops.len()),
                keys: Vec::with_capacity(batch.ops.len() * KEY_LEN_HINT),
                deletes: Vec::new(),
            },
        };

        for (index, op) in batch.ops.iter_mut().enumerate() {
            match builder.cursor.advance(op, builder.ids) {
                Advance::Cursor => {}
                Advance::Value { class, op } => builder.value(class, op)?,
                Advance::Index { field, key, set } => builder.index(field, key, set),
                Advance::Log { collection, set } => builder.log(collection, set),
                Advance::ClearRange { subspace, from, to } => {
                    builder.clear_range(subspace, from, to)
                }
                Advance::Assert {
                    class,
                    assert_value,
                } => builder.assert(class, assert_value, index)?,
            }
        }
        if !batch.bounds.is_empty() {
            builder.bounds(batch.bounds);
        }

        Ok(builder.plan)
    }

    pub(super) fn delete_keys(&self) -> Vec<&[u8]> {
        self.deletes
            .iter()
            .map(|key| self.keys.get(key.clone()).unwrap_or_default())
            .collect()
    }

    pub(super) fn keys<'r>(&'r self, deletes: &'r [&'r [u8]]) -> Keys<'r> {
        Keys {
            keys: &self.keys,
            deletes,
        }
    }

    fn push_key(&mut self, key: &[u8]) -> Range<usize> {
        let start = self.keys.len();
        self.keys.extend_from_slice(key);
        start..self.keys.len()
    }

    fn push(&mut self, statement: StatementId, key: &[u8], param: Param<'x>) -> usize {
        let key = self.push_key(key);
        self.writes.push(Write {
            statement,
            target: Target::Key(key),
            param,
        });
        self.writes.len() - 1
    }

    fn push_delete(&mut self, trx: &mut Transaction<'_>, subspace: Subspace, key: &[u8]) {
        let key = self.push_key(key);

        if let Some(Write {
            statement,
            target: Target::Keys(run),
            ..
        }) = self.writes.last_mut()
            && run.len() < MAX_DELETE_KEYS
            && trx.is_statement(*statement, subspace, StatementKind::DeleteMany)
        {
            self.deletes.push(key);
            run.end = self.deletes.len();
            return;
        }

        let delete = trx.statement_id(subspace, StatementKind::Delete);
        self.writes.push(Write {
            statement: delete,
            target: Target::Key(key),
            param: Param::Key,
        });

        let run = self
            .writes
            .iter()
            .rev()
            .take(MIN_DELETE_RUN)
            .take_while(|write| write.statement == delete && matches!(write.target, Target::Key(_)))
            .count();
        if run == MIN_DELETE_RUN {
            let from = self.deletes.len();
            self.deletes.extend(
                self.writes
                    .drain(self.writes.len() - MIN_DELETE_RUN..)
                    .filter_map(|write| match write.target {
                        Target::Key(key) => Some(key),
                        Target::Keys(_) => None,
                    }),
            );
            self.writes.push(Write {
                statement: trx.statement_id(subspace, StatementKind::DeleteMany),
                target: Target::Keys(from..self.deletes.len()),
                param: Param::Key,
            });
        }
    }
}

impl<'x> PlanBuilder<'_, '_, 'x> {
    fn value(&mut self, class: &ValueClass, op: &'x mut ValueOp) -> Result<(), CommitError> {
        self.cursor.value_key(class, &mut self.key, WITH_SUBSPACE);
        let subspace = self.cursor.subspace(class);

        match op {
            ValueOp::Set(value) => self.set(subspace, value)?,
            ValueOp::MergeFnc(merge) => self.merge(subspace, merge)?,
            ValueOp::AtomicAdd(by) if *by >= 0 => {
                self.push(subspace, StatementKind::Increment, Param::Add(*by));
            }
            ValueOp::AtomicAdd(by) => {
                self.push(subspace, StatementKind::Decrement, Param::Subtract(*by));
            }
            ValueOp::AddAndGet(by) => {
                self.push(
                    subspace,
                    StatementKind::IncrementReturning,
                    Param::AddAndGet(*by),
                );
            }
            ValueOp::Clear => self.clear(subspace),
        }
        Ok(())
    }

    fn set(&mut self, subspace: Subspace, value: &'x mut SetValue) -> Result<(), CommitError> {
        let value = value.resolve(self.ids)?;
        if matches!(subspace.shape(), Shape::Presence) {
            self.push(subspace, StatementKind::InsertPresence, Param::Key);
            return Ok(());
        }

        let slot = self.reads.keys.find(subspace, &self.key);
        let kind = match slot {
            Some(slot) if self.reads.values.is_asserted(slot) => self.replace_kind(slot),
            _ => StatementKind::Upsert,
        };
        let write = self.push(subspace, kind, Param::Value(value));
        if let Some(slot) = slot {
            self.reads.values.written(slot, write);
        }
        Ok(())
    }

    fn merge(&mut self, subspace: Subspace, merge: &MergeOperation) -> Result<(), CommitError> {
        let slot = self
            .reads
            .keys
            .find(subspace, &self.key)
            .ok_or_else(missing_read)?;
        let previous = self.reads.values.value(slot, &self.plan.writes)?;

        match (merge.0)(self.ids, previous)? {
            MergeResult::Update(value) => {
                let kind = self.replace_kind(slot);
                let write = self.push(subspace, kind, Param::Value(Cow::Owned(value)));
                self.reads.values.written(slot, write);
            }
            MergeResult::Delete if self.reads.values.exists(slot) => {
                self.push_delete(subspace);
                self.reads.values.cleared(slot);
            }
            MergeResult::Delete | MergeResult::Skip => {}
        }
        Ok(())
    }

    fn clear(&mut self, subspace: Subspace) {
        self.push_delete(subspace);
        if let Some(slot) = self.reads.keys.find(subspace, &self.key) {
            self.reads.values.cleared(slot);
        }
    }

    fn index(&mut self, field: u8, key: &[u8], set: bool) {
        self.cursor
            .index_key(field, key, &mut self.key, WITH_SUBSPACE);
        if set {
            self.push(Subspace::Indexes, StatementKind::InsertPresence, Param::Key);
        } else {
            self.push_delete(Subspace::Indexes);
        }
    }

    fn log(&mut self, collection: LogCollection, set: &'x LogSet) {
        self.cursor
            .log_key(collection, self.ids, &mut self.key, WITH_SUBSPACE);
        let value = match set {
            LogSet::Bytes(bytes) => Cow::Borrowed(bytes.as_slice()),
            LogSet::Pending(changes) => {
                let mut value = Vec::new();
                changes.serialize_into(
                    collection.is_prefixed(),
                    self.ids,
                    &mut self.log_scratch,
                    &mut value,
                );
                Cow::Owned(value)
            }
        };
        let write = self.push(Subspace::Logs, StatementKind::Upsert, Param::Value(value));
        if let Some(slot) = self.reads.keys.find(Subspace::Logs, &self.key) {
            self.reads.values.written(slot, write);
        }
    }

    fn clear_range(&mut self, subspace: Subspace, from: &[u8], to: &'x [u8]) {
        self.reads.clear_range(subspace, from, to);
        let statement = self.trx.statement_id(subspace, StatementKind::DeleteRange);
        self.plan
            .push(statement, from, Param::Until(Cow::Borrowed(to)));
    }

    fn assert(
        &mut self,
        class: &ValueClass,
        assert_value: &AssertValue,
        index: usize,
    ) -> Result<(), CommitError> {
        self.cursor.value_key(class, &mut self.key, WITH_SUBSPACE);
        let subspace = self.cursor.subspace(class);
        let checked = self.checked_by_insert.next_if_eq(&index).is_some();
        let slot = match self.reads.keys.find(subspace, &self.key) {
            Some(slot) => slot,
            None if checked => self.reads.assume_absent(subspace, &self.key),
            None => return Err(missing_read()),
        };
        let matches = match self.reads.values.value(slot, &self.plan.writes)? {
            Some(value) => assert_value.matches(value),
            None => assert_value.is_none(),
        };
        if !matches {
            return Err(trc::StoreEvent::AssertValueFailed
                .into_err()
                .caused_by(trc::location!())
                .into());
        }
        self.reads.values.asserted(slot);
        Ok(())
    }

    fn bounds(&mut self, bounds: &[CounterBound]) {
        let statement = self
            .trx
            .statement_id(Subspace::Counter, StatementKind::IncrementBounded);
        for bound in bounds {
            let start = self.plan.keys.len();
            bound.serialize_key_into(&mut self.plan.keys, 0);
            self.plan.writes.push(Write {
                statement,
                target: Target::Key(start..self.plan.keys.len()),
                param: Param::Bounded(*bound),
            });
        }
    }

    fn push(&mut self, subspace: Subspace, kind: StatementKind, param: Param<'x>) -> usize {
        let statement = self.trx.statement_id(subspace, kind);
        self.plan.push(statement, unprefixed(&self.key), param)
    }

    fn push_delete(&mut self, subspace: Subspace) {
        self.plan
            .push_delete(self.trx, subspace, unprefixed(&self.key));
    }

    fn replace_kind(&self, slot: usize) -> StatementKind {
        if self.reads.values.exists(slot) {
            StatementKind::Update
        } else {
            StatementKind::Insert
        }
    }
}

impl<'x> Write<'x> {
    #[inline]
    pub(super) fn request<'r>(&'r self, trx: &'r Transaction<'_>, keys: Keys<'r>) -> Request<'r> {
        let statement = trx.statement(self.statement);
        match &self.target {
            Target::Key(key) => Request::Write {
                statement,
                key: keys.keys.get(key.clone()).unwrap_or_default(),
                param: &self.param,
            },
            Target::Keys(run) => Request::WriteMany {
                statement,
                keys: keys.deletes.get(run.clone()).unwrap_or_default(),
            },
        }
    }

    #[inline]
    pub(super) fn value(&self) -> Option<&[u8]> {
        self.param.value()
    }

    pub(super) fn map_error(&self, err: CommitError) -> CommitError {
        match (&self.param, err) {
            (Param::Bounded(bound), CommitError::Postgres(err))
                if err.code() == Some(&SqlState::NOT_NULL_VIOLATION) =>
            {
                CommitError::Internal(bound.exceeded())
            }
            (_, err) => err,
        }
    }
}
