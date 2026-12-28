/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

mod attempt;
mod purge;

use self::attempt::WriteAttempt;
use super::{RocksDbStore, into_error, slots::CounterSlot};
use crate::write::{AssignedIds, Batch, CommitRetry};
use rocksdb::{ErrorKind, OptimisticTransactionOptions, WriteOptions};

enum CommitError {
    Internal(trc::Error),
    RocksDB(rocksdb::Error),
    KeyTaken,
}

impl RocksDbStore {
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
                    Ok(self.write_once(&mut batch, assigned_ids))
                })
                .await?;

            let err = match attempt {
                Ok(()) => {
                    #[cfg(stalwart_tests)]
                    self.probe.record_commit(retry.attempts());
                    return Ok(());
                }
                Err(err) => err,
            };

            if !matches!(
                err.kind(),
                ErrorKind::Busy | ErrorKind::MergeInProgress | ErrorKind::TryAgain
            ) {
                return Err(err.into());
            } else if !retry.is_allowed() {
                return Err(retry.exhausted(err.into()));
            }

            #[cfg(stalwart_tests)]
            self.probe.record_retry(err.kind());
            retry.wait().await;
        }
    }

    fn write_once(&self, batch: &mut Batch<'_>, ids: &mut AssignedIds) -> Result<(), CommitError> {
        let slot = self.counter_slots.acquire();
        let mut txn_opts = OptimisticTransactionOptions::default();
        txn_opts.set_snapshot(true);
        let txn = self.db.transaction_opt(&WriteOptions::default(), &txn_opts);

        WriteAttempt::apply(
            &self.db,
            &txn,
            batch,
            ids,
            slot.as_ref().map_or(0, CounterSlot::byte),
        )?;

        #[cfg(stalwart_tests)]
        self.probe.stall();

        txn.commit().map_err(Into::into)
    }
}

impl CommitError {
    fn kind(&self) -> ErrorKind {
        match self {
            CommitError::Internal(_) => ErrorKind::Unknown,
            CommitError::RocksDB(err) => err.kind(),
            CommitError::KeyTaken => ErrorKind::Busy,
        }
    }
}

impl From<CommitError> for trc::Error {
    fn from(err: CommitError) -> Self {
        match err {
            CommitError::Internal(err) => err,
            CommitError::RocksDB(err) => into_error(err),
            CommitError::KeyTaken => trc::StoreEvent::AssertValueFailed.into(),
        }
    }
}

impl From<rocksdb::Error> for CommitError {
    fn from(err: rocksdb::Error) -> Self {
        CommitError::RocksDB(err)
    }
}

impl From<trc::Error> for CommitError {
    fn from(err: trc::Error) -> Self {
        CommitError::Internal(err)
    }
}
