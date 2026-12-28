/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

mod attempt;
mod flight;
mod plan;
mod purge;
mod reads;

use self::{attempt::write_pipelined, flight::Transaction};
use super::{PostgresStore, into_error, into_pool_error};
use crate::write::{AssignedIds, Batch, CommitRetry, NewKeyAsserts};
use tokio_postgres::error::SqlState;

const KEY_LEN_HINT: usize = 32;

#[derive(Debug)]
enum CommitError {
    Postgres(tokio_postgres::Error),
    Internal(trc::Error),
}

impl PostgresStore {
    pub(crate) async fn write(
        &self,
        mut batch: Batch<'_>,
        assigned_ids: &mut AssignedIds,
    ) -> trc::Result<()> {
        let mut retry = CommitRetry::new();
        let mut new_key_asserts = NewKeyAsserts::CheckedByInsert;
        let mark = assigned_ids.mark();

        loop {
            assigned_ids.rollback(mark);
            let mut trx = Transaction::new(
                self.conn_pool.get().await.map_err(into_pool_error)?,
                &self.sql,
            );
            let result = write_pipelined(&mut trx, &mut batch, assigned_ids, new_key_asserts).await;
            let poisoned = trx.previous_rollback_failed();
            if result.is_err() && !poisoned {
                trx.rollback();
            }
            drop(trx);

            let err = match result {
                Ok(()) => return Ok(()),
                Err(CommitError::Postgres(err)) => err,
                Err(CommitError::Internal(err)) => return Err(err),
            };

            let is_contention = poisoned
                || match err.code() {
                    Some(&SqlState::UNIQUE_VIOLATION) => {
                        new_key_asserts = NewKeyAsserts::Read;
                        false
                    }
                    Some(
                        &SqlState::T_R_SERIALIZATION_FAILURE
                        | &SqlState::T_R_DEADLOCK_DETECTED
                        | &SqlState::LOCK_NOT_AVAILABLE
                        | &SqlState::QUERY_CANCELED
                        | &SqlState::IDLE_IN_TRANSACTION_SESSION_TIMEOUT,
                    ) => true,
                    _ => return Err(into_error(err)),
                };

            if !retry.is_allowed() {
                return Err(if is_contention {
                    retry.exhausted(into_error(err))
                } else {
                    trc::StoreEvent::AssertValueFailed
                        .into_err()
                        .reason("Unique violation")
                        .caused_by(trc::location!())
                });
            }

            retry.wait().await;
        }
    }
}

impl From<trc::Error> for CommitError {
    fn from(err: trc::Error) -> Self {
        CommitError::Internal(err)
    }
}

impl From<tokio_postgres::Error> for CommitError {
    fn from(err: tokio_postgres::Error) -> Self {
        CommitError::Postgres(err)
    }
}
