/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::execute;
use crate::{
    Shape, Subspace,
    backend::sqlite::{into_error, sql::SqlStatements},
    write::{
        Advance, AssignedIds, Batch, BatchCursor, LogBuffer, LogCollection, LogSet, MergeOperation,
        MergeResult, SetValue, ValueClass, ValueOp, assert::AssertValue,
    },
};
use rusqlite::{OptionalExtension, Transaction, params};
use trc::AddContext;

pub(super) struct WriteAttempt<'a> {
    trx: &'a Transaction<'a>,
    sql: &'a SqlStatements,
    ids: &'a mut AssignedIds,
    cursor: BatchCursor,
    key: Vec<u8>,
    log: LogBuffer,
}

impl<'a> WriteAttempt<'a> {
    pub(super) fn apply(
        trx: &'a Transaction<'a>,
        sql: &'a SqlStatements,
        batch: &mut Batch<'_>,
        ids: &'a mut AssignedIds,
    ) -> trc::Result<()> {
        let mut attempt = WriteAttempt {
            trx,
            sql,
            ids,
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
                    execute(trx, &sql.get(subspace).delete_range, [from, to])
                        .caused_by(trc::location!())?;
                }
                Advance::Assert {
                    class,
                    assert_value,
                } => attempt.assert(class, assert_value)?,
            }
        }
        Ok(())
    }

    fn allocate(&mut self, batch: &Batch<'_>) -> trc::Result<()> {
        for allocation in batch.allocations() {
            self.key.clear();
            allocation.serialize_key_into(&mut self.key, 0);
            let last_id = add_and_get(
                self.trx,
                self.sql,
                Subspace::Counter,
                &self.key,
                allocation.increment_by(),
            )
            .caused_by(trc::location!())?;
            self.ids.apply(allocation, last_id)?;
        }
        Ok(())
    }

    fn value(&mut self, class: &ValueClass, op: &mut ValueOp) -> trc::Result<()> {
        self.cursor.value_key(class, &mut self.key, 0);
        let subspace = self.cursor.subspace(class);
        let stmts = self.sql.get(subspace);
        let key = self.key.as_slice();

        match op {
            ValueOp::Set(value) => return self.set(subspace, value),
            ValueOp::MergeFnc(merge) => return self.merge(subspace, merge),
            ValueOp::AtomicAdd(by) if *by >= 0 => {
                execute(self.trx, &stmts.increment, params![key, *by])
                    .caused_by(trc::location!())?
            }
            ValueOp::AtomicAdd(by) => execute(self.trx, &stmts.decrement, params![*by, key])
                .caused_by(trc::location!())?,
            ValueOp::AddAndGet(by) => {
                let value = add_and_get(self.trx, self.sql, subspace, key, *by)
                    .caused_by(trc::location!())?;
                self.ids.push_counter_id(value);
                return Ok(());
            }
            ValueOp::Clear => {
                execute(self.trx, &stmts.delete_key, [key]).caused_by(trc::location!())?
            }
        };
        Ok(())
    }

    fn set(&mut self, subspace: Subspace, value: &mut SetValue) -> trc::Result<()> {
        let stmts = self.sql.get(subspace);
        let value = value.resolve(self.ids)?;
        if matches!(subspace.shape(), Shape::Presence) {
            execute(self.trx, &stmts.insert_presence, [&self.key]).caused_by(trc::location!())?;
        } else {
            execute(self.trx, &stmts.upsert_value, [self.key.as_slice(), &value])
                .caused_by(trc::location!())?;
        }
        Ok(())
    }

    fn merge(&mut self, subspace: Subspace, merge: &MergeOperation) -> trc::Result<()> {
        let stmts = self.sql.get(subspace);
        let ids = &*self.ids;
        let merged = self
            .trx
            .prepare_cached(&stmts.get_value)
            .map_err(into_error)
            .caused_by(trc::location!())?
            .query_row([&self.key], |row| {
                Ok((merge.0)(ids, Some(row.get_ref(0)?.as_bytes()?)))
            })
            .optional()
            .map_err(into_error)
            .caused_by(trc::location!())?
            .unwrap_or_else(|| (merge.0)(ids, None))?;

        match merged {
            MergeResult::Update(value) => {
                execute(self.trx, &stmts.upsert_value, [&self.key, &value])
                    .caused_by(trc::location!())?;
            }
            MergeResult::Delete => {
                execute(self.trx, &stmts.delete_key, [&self.key]).caused_by(trc::location!())?;
            }
            MergeResult::Skip => (),
        }
        Ok(())
    }

    fn index(&mut self, field: u8, key: &[u8], set: bool) -> trc::Result<()> {
        self.cursor.index_key(field, key, &mut self.key, 0);
        let stmts = self.sql.get(Subspace::Indexes);
        let sql = if set {
            &stmts.insert_presence
        } else {
            &stmts.delete_key
        };
        execute(self.trx, sql, [&self.key]).caused_by(trc::location!())?;
        Ok(())
    }

    fn log(&mut self, collection: LogCollection, set: &LogSet) -> trc::Result<()> {
        self.cursor.log_key(collection, self.ids, &mut self.key, 0);
        execute(
            self.trx,
            &self.sql.get(Subspace::Logs).upsert_value,
            [
                self.key.as_slice(),
                self.log.resolve(collection, set, self.ids),
            ],
        )
        .caused_by(trc::location!())?;
        Ok(())
    }

    fn assert(&mut self, class: &ValueClass, assert_value: &AssertValue) -> trc::Result<()> {
        self.cursor.value_key(class, &mut self.key, 0);
        let matches = self
            .trx
            .prepare_cached(&self.sql.get(self.cursor.subspace(class)).get_value)
            .map_err(into_error)
            .caused_by(trc::location!())?
            .query_row([&self.key], |row| {
                Ok(assert_value.matches(row.get_ref(0)?.as_bytes()?))
            })
            .optional()
            .map_err(into_error)
            .caused_by(trc::location!())?
            .unwrap_or_else(|| assert_value.is_none());
        if matches {
            Ok(())
        } else {
            Err(trc::StoreEvent::AssertValueFailed
                .into_err()
                .caused_by(trc::location!()))
        }
    }
}

fn add_and_get(
    trx: &Transaction<'_>,
    sql: &SqlStatements,
    subspace: Subspace,
    key: &[u8],
    by: i64,
) -> trc::Result<i64> {
    trx.prepare_cached(&sql.get(subspace).increment_returning)
        .map_err(into_error)
        .caused_by(trc::location!())?
        .query_row(params![key, by], |row| row.get::<_, i64>(0))
        .map_err(into_error)
        .caused_by(trc::location!())
}
