/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::CommitError;
use crate::{
    Shape, Subspace,
    backend::mysql::sql::SqlStatements,
    write::{Advance, AssignedIds, Batch, BatchCursor, Operation, SetValue, ValueOp},
};
use mysql_async::{Conn, prelude::Queryable};

pub(super) struct AutocommitWrite<'x> {
    subspace: Subspace,
    key: Vec<u8>,
    op: AutocommitOp<'x>,
}

enum AutocommitOp<'x> {
    Set(&'x mut SetValue),
    SetPresence,
    Add(i64),
    AddAndGet(i64),
    Clear,
}

impl<'x> AutocommitWrite<'x> {
    pub(super) fn parse(batch: &'x mut Batch<'_>, ids: &mut AssignedIds) -> Option<Self> {
        if batch.has_allocations() {
            return None;
        }

        let mut writes = batch.ops.iter().filter(|op| {
            !matches!(
                op,
                Operation::AccountId { .. }
                    | Operation::Collection { .. }
                    | Operation::DocumentId { .. }
            )
        });
        if writes.next().is_none() || writes.next().is_some() {
            return None;
        }

        let mut cursor = BatchCursor::new(batch);
        for op in batch.ops.iter_mut() {
            match cursor.advance(op, ids) {
                Advance::Cursor => {}
                Advance::Value { class, op } => {
                    let subspace = cursor.subspace(class);
                    let op = match op {
                        ValueOp::Set(_) if matches!(subspace.shape(), Shape::Presence) => {
                            AutocommitOp::SetPresence
                        }
                        ValueOp::Set(value) => AutocommitOp::Set(value),
                        ValueOp::AtomicAdd(by) => AutocommitOp::Add(*by),
                        ValueOp::AddAndGet(by) => AutocommitOp::AddAndGet(*by),
                        ValueOp::Clear => AutocommitOp::Clear,
                        ValueOp::MergeFnc(_) => return None,
                    };
                    return Some(AutocommitWrite {
                        subspace,
                        key: cursor.value_key_owned(class, 0),
                        op,
                    });
                }
                Advance::Index { field, key, set } => {
                    return Some(AutocommitWrite {
                        subspace: Subspace::Indexes,
                        key: cursor.index_key_owned(field, key, 0),
                        op: if set {
                            AutocommitOp::SetPresence
                        } else {
                            AutocommitOp::Clear
                        },
                    });
                }
                Advance::Log { .. } | Advance::Assert { .. } | Advance::ClearRange { .. } => {
                    return None;
                }
            }
        }

        None
    }

    pub(super) async fn execute(
        &mut self,
        conn: &mut Conn,
        sql: &SqlStatements,
        ids: &mut AssignedIds,
    ) -> Result<(), CommitError> {
        let stmts = sql.get(self.subspace);
        let key = &self.key;

        match &mut self.op {
            AutocommitOp::Set(value) => {
                let value = value.resolve(ids)?;
                let s = conn.prep(&*stmts.upsert_value).await?;
                conn.exec_drop(&s, (key, &*value)).await?;
                if conn.affected_rows() == 0 {
                    return Err(trc::StoreEvent::AssertValueFailed
                        .into_err()
                        .caused_by(trc::location!())
                        .into());
                }
            }
            AutocommitOp::SetPresence => {
                let s = conn.prep(&*stmts.insert_presence).await?;
                conn.exec_drop(&s, (key,)).await?;
            }
            AutocommitOp::Add(by) if *by >= 0 => {
                let s = conn.prep(&*stmts.increment).await?;
                conn.exec_drop(&s, (key, *by)).await?;
            }
            AutocommitOp::Add(by) => {
                let s = conn.prep(&*stmts.decrement).await?;
                conn.exec_drop(&s, (*by, key)).await?;
            }
            AutocommitOp::AddAndGet(by) => {
                let s = conn.prep(&*stmts.increment_returning).await?;
                conn.exec_drop(&s, (key, *by, *by)).await?;
                ids.push_counter_id(conn.last_insert_id().unwrap_or_default() as i64);
            }
            AutocommitOp::Clear => {
                let s = conn.prep(&*stmts.delete_key).await?;
                conn.exec_drop(&s, (key,)).await?;
            }
        }

        Ok(())
    }
}

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../../../../stalwart-tests/unit/store/src/backend/mysql/write/autocommit/tests.rs"]
mod tests;
