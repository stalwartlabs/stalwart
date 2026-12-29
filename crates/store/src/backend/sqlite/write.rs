/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

mod attempt;
mod purge;

use self::attempt::WriteAttempt;
use super::{SqliteStore, into_error};
use crate::write::{AssignedIds, Batch, CommitRetry};
use rusqlite::{Connection, ErrorCode, Params, TransactionBehavior};
use trc::AddContext;

enum Commit {
    Done,
    Busy,
}

impl SqliteStore {
    pub(crate) async fn write(
        &self,
        mut batch: Batch<'_>,
        assigned_ids: &mut AssignedIds,
    ) -> trc::Result<()> {
        let mut retry = CommitRetry::new();
        let mark = assigned_ids.mark();

        loop {
            let attempt = self
                .block_writer(|| {
                    assigned_ids.rollback(mark);
                    self.write_once(&mut batch, assigned_ids)
                })
                .await?;

            match attempt {
                Commit::Done => return Ok(()),
                Commit::Busy if retry.is_allowed() => retry.wait().await,
                Commit::Busy => {
                    return Err(trc::StoreEvent::SqliteError
                        .into_err()
                        .details("Database is locked")
                        .caused_by(trc::location!()));
                }
            }
        }
    }

    fn write_once(&self, batch: &mut Batch<'_>, ids: &mut AssignedIds) -> trc::Result<Commit> {
        let mut conn = self.conn_pool.get().map_err(into_error)?;
        let trx = match conn.transaction_with_behavior(TransactionBehavior::Immediate) {
            Ok(trx) => trx,
            Err(err) if is_busy(&err) => return Ok(Commit::Busy),
            Err(err) => return Err(into_error(err)).caused_by(trc::location!()),
        };

        WriteAttempt::apply(&trx, &self.sql, batch, ids)?;

        match trx.commit() {
            Ok(()) => Ok(Commit::Done),
            Err(err) if is_busy(&err) => Ok(Commit::Busy),
            Err(err) => Err(into_error(err)).caused_by(trc::location!()),
        }
    }
}

fn execute(conn: &Connection, sql: &str, params: impl Params) -> trc::Result<usize> {
    conn.prepare_cached(sql)
        .map_err(into_error)
        .caused_by(trc::location!())?
        .execute(params)
        .map_err(into_error)
        .caused_by(trc::location!())
}

fn is_busy(err: &rusqlite::Error) -> bool {
    matches!(
        err,
        rusqlite::Error::SqliteFailure(err, _)
            if matches!(err.code, ErrorCode::DatabaseBusy | ErrorCode::DatabaseLocked)
    )
}
