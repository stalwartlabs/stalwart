/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::{
    CommitError,
    reads::{ReadSet, missing_read, unprefixed},
};
use crate::{
    Shape, Subspace, WITH_SUBSPACE,
    backend::mysql::sql::SqlStatements,
    write::{
        Advance, AssignedIds, Batch, BatchCursor, CounterBound, LogBuffer, LogCollection, LogSet,
        MergeOperation, MergeResult, NewKeyAsserts, SetValue, ValueClass, ValueOp,
        assert::AssertValue,
    },
};
use mysql_async::{Conn, Error, Params, Transaction, TxOpts, prelude::Queryable};
use std::borrow::Cow;

struct WriteAttempt<'a, 't> {
    trx: &'a mut Transaction<'t>,
    sql: &'a SqlStatements,
    ids: &'a mut AssignedIds,
    cursor: BatchCursor,
    reads: ReadSet,
    key: Vec<u8>,
    log: LogBuffer,
}

pub(super) async fn write_transaction(
    conn: &mut Conn,
    sql: &SqlStatements,
    batch: &mut Batch<'_>,
    ids: &mut AssignedIds,
    new_key_asserts: NewKeyAsserts,
) -> Result<(), CommitError> {
    let mut trx = conn.start_transaction(TxOpts::default()).await?;
    match apply(&mut trx, sql, batch, ids, new_key_asserts).await {
        Ok(()) => trx.commit().await.map_err(Into::into),
        Err(err) => {
            if err.keeps_connection() {
                let _ = trx.rollback().await;
            }
            Err(err)
        }
    }
}

async fn apply(
    trx: &mut Transaction<'_>,
    sql: &SqlStatements,
    batch: &mut Batch<'_>,
    ids: &mut AssignedIds,
    new_key_asserts: NewKeyAsserts,
) -> Result<(), CommitError> {
    let mut key = Vec::with_capacity(64);
    if batch.has_id_allocations() {
        allocate_ids(trx, sql, batch, ids, &mut key).await?;
    }
    let mut reads = ReadSet::collect(batch, ids, &mut key, new_key_asserts);
    if reads.needs_fetch() {
        reads.fetch(trx, sql).await?;
    }

    let mut attempt = WriteAttempt {
        trx,
        sql,
        ids,
        cursor: BatchCursor::new(batch),
        reads,
        key,
        log: LogBuffer::default(),
    };
    for (op_index, op) in batch.ops.iter_mut().enumerate() {
        match attempt.cursor.advance(op, attempt.ids) {
            Advance::Cursor => {}
            Advance::Value { class, op } => attempt.value(class, op, op_index).await?,
            Advance::Index { field, key, set } => attempt.index(field, key, set).await?,
            Advance::Log { collection, set } => attempt.log(collection, set, op_index).await?,
            Advance::ClearRange { subspace, from, to } => {
                attempt.clear_range(subspace, from, to).await?
            }
            Advance::Assert {
                class,
                assert_value,
            } => attempt.assert(class, assert_value)?,
        }
    }

    if !batch.bounds.is_empty() {
        attempt.bounds(batch.bounds).await?;
    }
    Ok(())
}

async fn allocate_ids(
    trx: &mut Transaction<'_>,
    sql: &SqlStatements,
    batch: &Batch<'_>,
    ids: &mut AssignedIds,
    key: &mut Vec<u8>,
) -> Result<(), CommitError> {
    let incr = trx
        .prep(&*sql.get(Subspace::Counter).increment_returning)
        .await?;
    for allocation in batch.id_allocations() {
        key.clear();
        allocation.serialize_key_into(key, 0);
        let increment_by = allocation.increment_by();
        trx.exec_drop(&incr, (&*key, increment_by, increment_by))
            .await?;
        let counter = trx.last_insert_id().ok_or_else(missing_last_insert_id)? as i64;
        ids.apply(allocation, counter)?;
    }
    Ok(())
}

impl WriteAttempt<'_, '_> {
    async fn value(
        &mut self,
        class: &ValueClass,
        op: &mut ValueOp,
        op_index: usize,
    ) -> Result<(), CommitError> {
        self.cursor.value_key(class, &mut self.key, WITH_SUBSPACE);
        let subspace = self.cursor.subspace(class);

        match op {
            ValueOp::Set(value) => self.set(subspace, value, op_index).await,
            ValueOp::MergeFnc(merge) => self.merge(subspace, merge, op_index).await,
            ValueOp::AtomicAdd(by) => self.atomic_add(subspace, *by).await,
            ValueOp::AddAndGet(by) => self.add_and_get(subspace, *by).await,
            ValueOp::Clear => self.clear(subspace).await,
        }
    }

    async fn set(
        &mut self,
        subspace: Subspace,
        value: &mut SetValue,
        op_index: usize,
    ) -> Result<(), CommitError> {
        let value = value.resolve(self.ids)?;
        let value = &*value;
        let stmts = self.sql.get(subspace);
        let key = unprefixed(&self.key);
        if matches!(subspace.shape(), Shape::Presence) {
            return execute(self.trx, &stmts.insert_presence, (key,)).await;
        }

        let slot = self.reads.find(&self.key);
        match slot.filter(|slot| self.reads.is_asserted(*slot)) {
            Some(slot) if self.reads.exists(slot) => {
                execute(self.trx, &stmts.update_value, (value, key)).await?
            }
            Some(_) => execute(self.trx, &stmts.insert_value, (key, value)).await?,
            None => execute(self.trx, &stmts.upsert_value, (key, value)).await?,
        }
        if self.trx.affected_rows() == 0 {
            return Err(assert_failed(trc::location!()));
        }
        if let Some(slot) = slot {
            self.reads.written(slot, op_index, Cow::Borrowed(value));
        }
        Ok(())
    }

    async fn merge(
        &mut self,
        subspace: Subspace,
        merge: &MergeOperation,
        op_index: usize,
    ) -> Result<(), CommitError> {
        let stmts = self.sql.get(subspace);
        let key = unprefixed(&self.key);
        let slot = self.reads.find(&self.key).ok_or_else(missing_read)?;
        let exists = self.reads.exists(slot);

        match (merge.0)(self.ids, self.reads.value(slot)?)? {
            MergeResult::Update(value) => {
                if exists {
                    execute(self.trx, &stmts.update_value, (&value, key)).await?;
                } else {
                    execute(self.trx, &stmts.insert_value, (key, &value)).await?;
                }
                self.reads.written(slot, op_index, Cow::Owned(value));
            }
            MergeResult::Delete if exists => {
                execute(self.trx, &stmts.delete_key, (key,)).await?;
                self.reads.cleared(slot);
            }
            MergeResult::Delete | MergeResult::Skip => (),
        }
        Ok(())
    }

    async fn atomic_add(&mut self, subspace: Subspace, by: i64) -> Result<(), CommitError> {
        let stmts = self.sql.get(subspace);
        let key = unprefixed(&self.key);
        if by >= 0 {
            execute(self.trx, &stmts.increment, (key, by)).await
        } else {
            execute(self.trx, &stmts.decrement, (by, key)).await
        }
    }

    async fn add_and_get(&mut self, subspace: Subspace, by: i64) -> Result<(), CommitError> {
        let stmts = self.sql.get(subspace);
        let key = unprefixed(&self.key);
        execute(self.trx, &stmts.increment_returning, (key, by, by)).await?;
        self.ids
            .push_counter_id(self.trx.last_insert_id().unwrap_or_default() as i64);
        Ok(())
    }

    async fn clear(&mut self, subspace: Subspace) -> Result<(), CommitError> {
        let stmts = self.sql.get(subspace);
        execute(self.trx, &stmts.delete_key, (unprefixed(&self.key),)).await?;
        if let Some(slot) = self.reads.find(&self.key) {
            self.reads.cleared(slot);
        }
        Ok(())
    }

    async fn index(&mut self, field: u8, key: &[u8], set: bool) -> Result<(), CommitError> {
        self.cursor.index_key(field, key, &mut self.key, 0);
        let stmts = self.sql.get(Subspace::Indexes);
        let sql = if set {
            &stmts.insert_presence
        } else {
            &stmts.delete_key
        };
        execute(self.trx, sql, (&self.key,)).await
    }

    async fn log(
        &mut self,
        collection: LogCollection,
        set: &LogSet,
        op_index: usize,
    ) -> Result<(), CommitError> {
        self.cursor
            .log_key(collection, self.ids, &mut self.key, WITH_SUBSPACE);
        let value = self.log.resolve(collection, set, self.ids);
        let stmts = self.sql.get(Subspace::Logs);
        execute(
            self.trx,
            &stmts.upsert_value,
            (unprefixed(&self.key), value),
        )
        .await?;
        if let Some(slot) = self.reads.find(&self.key) {
            self.reads.written(slot, op_index, Cow::Borrowed(value));
        }
        Ok(())
    }

    async fn clear_range(
        &mut self,
        subspace: Subspace,
        from: &[u8],
        to: &[u8],
    ) -> Result<(), CommitError> {
        self.reads.clear_range(subspace, from, to);
        execute(self.trx, &self.sql.get(subspace).delete_range, (from, to)).await
    }

    fn assert(
        &mut self,
        class: &ValueClass,
        assert_value: &AssertValue,
    ) -> Result<(), CommitError> {
        self.cursor.value_key(class, &mut self.key, WITH_SUBSPACE);
        let slot = self.reads.find(&self.key).ok_or_else(missing_read)?;
        let matches = match self.reads.value(slot)? {
            Some(value) => assert_value.matches(value),
            None => assert_value.is_none(),
        };
        if !matches {
            return Err(assert_failed(trc::location!()));
        }
        self.reads.asserted(slot);
        Ok(())
    }

    async fn bounds(&mut self, bounds: &[CounterBound]) -> Result<(), CommitError> {
        let incr = self
            .trx
            .prep(&*self.sql.get(Subspace::Counter).increment_returning)
            .await?;
        for bound in bounds {
            self.key.clear();
            bound.serialize_key_into(&mut self.key, 0);
            self.trx
                .exec_drop(&incr, (&self.key, bound.by, bound.by))
                .await?;
            bound.verify(self.trx.last_insert_id().unwrap_or_default() as i64)?;
        }
        Ok(())
    }
}

async fn execute(
    trx: &mut Transaction<'_>,
    sql: &str,
    params: impl Into<Params> + Send,
) -> Result<(), CommitError> {
    let statement = trx.prep(sql).await?;
    trx.exec_drop(&statement, params).await.map_err(Into::into)
}

#[cold]
fn assert_failed(location: &'static str) -> CommitError {
    trc::StoreEvent::AssertValueFailed
        .into_err()
        .caused_by(location)
        .into()
}

fn missing_last_insert_id() -> Error {
    Error::Io(mysql_async::IoError::Io(std::io::Error::other(
        "LAST_INSERT_ID() did not return a value",
    )))
}
