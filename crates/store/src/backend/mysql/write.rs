/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

mod attempt;
mod autocommit;
mod purge;
mod reads;

use self::{attempt::write_transaction, autocommit::AutocommitWrite};
use super::{ER_DUP_ENTRY, ER_LOCK_DEADLOCK, ER_LOCK_WAIT_TIMEOUT, MysqlStore, into_error};
use crate::write::{AssignedIds, Batch, CommitRetry, NewKeyAsserts};
use mysql_async::{Error, ServerError};

#[derive(Debug)]
enum CommitError {
    Mysql(Error),
    Internal(trc::Error),
}

enum WriteShape<'x, 'y> {
    Autocommit(AutocommitWrite<'x>),
    Transaction(&'x mut Batch<'y>),
}

impl MysqlStore {
    pub(crate) async fn write(
        &self,
        mut batch: Batch<'_>,
        assigned_ids: &mut AssignedIds,
    ) -> trc::Result<()> {
        let mut retry = CommitRetry::new();
        let mut new_key_asserts = NewKeyAsserts::CheckedByInsert;
        let mut conn = self.conn_pool.get_conn().await.map_err(into_error)?;
        let mark = assigned_ids.mark();
        let mut shape = match AutocommitWrite::parse(&mut batch, assigned_ids) {
            Some(write) => WriteShape::Autocommit(write),
            None => WriteShape::Transaction(&mut batch),
        };

        loop {
            assigned_ids.rollback(mark);
            let result = match &mut shape {
                WriteShape::Autocommit(write) => {
                    write.execute(&mut conn, &self.sql, assigned_ids).await
                }
                WriteShape::Transaction(batch) => {
                    write_transaction(&mut conn, &self.sql, batch, assigned_ids, new_key_asserts)
                        .await
                }
            };
            let err = match result {
                Ok(()) => return Ok(()),
                Err(CommitError::Mysql(err)) => err,
                Err(CommitError::Internal(err)) => return Err(err),
            };

            let is_contention = match &err {
                Error::Server(err) if err.code == ER_DUP_ENTRY => {
                    new_key_asserts = NewKeyAsserts::Read;
                    false
                }
                Error::Server(ServerError {
                    code: ER_LOCK_DEADLOCK,
                    ..
                }) => {
                    retry.start_at_first_failure();
                    true
                }
                Error::Server(ServerError {
                    code: ER_LOCK_WAIT_TIMEOUT,
                    ..
                }) => true,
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

impl CommitError {
    fn keeps_connection(&self) -> bool {
        matches!(
            self,
            CommitError::Internal(_) | CommitError::Mysql(Error::Server(_))
        )
    }
}

impl From<trc::Error> for CommitError {
    fn from(err: trc::Error) -> Self {
        CommitError::Internal(err)
    }
}

impl From<Error> for CommitError {
    fn from(err: Error) -> Self {
        CommitError::Mysql(err)
    }
}
