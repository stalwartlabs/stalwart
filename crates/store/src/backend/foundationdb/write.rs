/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

mod attempt;
mod counters;
mod purge;

use self::{attempt::WriteBuffers, counters::CounterKeys};
use super::{FdbStore, MAX_THROTTLED_TIME, into_error};
use crate::write::{AssignedIds, Batch, CommitPriority, CommitRetry};
use fdb::{CommitError, ErrorCode, Priority, Transaction, TransactionOptions};
use std::time::Instant;

struct WriteRetry {
    commit: CommitRetry,
    priority: CommitPriority,
    throttled_since: Option<Instant>,
}

enum ApplyError {
    Retryable(fdb::Error),
    Fatal(trc::Error),
}

impl From<trc::Error> for ApplyError {
    fn from(err: trc::Error) -> Self {
        ApplyError::Fatal(err)
    }
}

impl FdbStore {
    pub(crate) async fn write(
        &self,
        mut batch: Batch<'_>,
        ids: &mut AssignedIds,
    ) -> trc::Result<()> {
        let mut retry = WriteRetry::new(batch.priority);
        let mark = ids.mark();
        let counters = CounterKeys::new(&batch);
        let mut buffers = WriteBuffers::new();
        let mut trx = self.transaction(batch.priority);

        loop {
            ids.rollback(mark);
            match self
                .apply(&mut trx, &mut batch, &counters, ids, &mut buffers)
                .await
            {
                Ok(()) => (),
                Err(ApplyError::Retryable(err)) => {
                    self.on_write_error(&mut trx, err, &mut retry).await?;
                    continue;
                }
                Err(ApplyError::Fatal(err)) => return Err(err),
            }

            let will_retry = retry.commit.is_allowed();
            #[cfg(stalwart_tests)]
            let injected = super::probe::injected_throttle(retry.priority);
            #[cfg(not(stalwart_tests))]
            let injected = None;
            let (err, failed) = match injected {
                Some(err) => (err, None),
                None => match self.try_commit(trx).await {
                    Ok(()) => return Ok(()),
                    Err(failed) => (failed.error(), Some(failed)),
                },
            };
            if retry.is_throttled(err) {
                retry.commit.wait_throttled().await;
            } else {
                retry_not_committed(err, will_retry, &retry.commit)?;
                retry.commit.wait().await;
            }
            trx = failed.map_or_else(
                || self.transaction(retry.priority),
                CommitError::into_transaction,
            );
        }
    }

    fn transaction(&self, priority: CommitPriority) -> Transaction<'_> {
        self.db.transaction(TransactionOptions {
            priority: match priority {
                CommitPriority::Default => Priority::Default,
                CommitPriority::Background => Priority::Batch,
            },
            #[cfg(stalwart_tests)]
            conflict_report: super::probe::conflict_report(),
            ..Default::default()
        })
    }

    async fn on_write_error<'db>(
        &'db self,
        trx: &mut Transaction<'db>,
        err: fdb::Error,
        retry: &mut WriteRetry,
    ) -> trc::Result<()> {
        if retry.is_throttled(err) {
            retry.commit.wait_throttled().await;
            *trx = self.transaction(retry.priority);
            Ok(())
        } else if !err.is_retryable() {
            Err(into_error(err))
        } else if retry.commit.is_allowed() {
            #[cfg(stalwart_tests)]
            retry.commit.record();
            trx.on_error(err).await.map_err(into_error)?;
            retry.commit.advance();
            Ok(())
        } else {
            Err(retry.commit.exhausted(into_error(err)))
        }
    }

    pub(super) async fn commit_or_wait(
        &self,
        trx: Transaction<'_>,
        retry: &mut CommitRetry,
    ) -> trc::Result<bool> {
        let will_retry = retry.is_allowed();

        match self.try_commit(trx).await.map_err(|failed| failed.error()) {
            Ok(()) => Ok(true),
            Err(err) => {
                retry_not_committed(err, will_retry, retry)?;
                retry.wait().await;
                Ok(false)
            }
        }
    }

    async fn try_commit<'db>(&self, trx: Transaction<'db>) -> Result<(), CommitError<'db>> {
        match trx.commit().await {
            Ok(_) => {
                #[cfg(stalwart_tests)]
                super::probe::commit_ok();
                Ok(())
            }
            Err(err) => {
                #[cfg(stalwart_tests)]
                super::probe::commit_failed(&err);
                Err(err)
            }
        }
    }
}

impl WriteRetry {
    fn new(priority: CommitPriority) -> Self {
        WriteRetry {
            commit: CommitRetry::new(),
            priority,
            throttled_since: None,
        }
    }

    fn is_throttled(&mut self, err: fdb::Error) -> bool {
        self.priority == CommitPriority::Background
            && err.error_code() == ErrorCode::BATCH_TRANSACTION_THROTTLED
            && self
                .throttled_since
                .get_or_insert_with(Instant::now)
                .elapsed()
                < MAX_THROTTLED_TIME
    }
}

fn retry_not_committed(err: fdb::Error, will_retry: bool, retry: &CommitRetry) -> trc::Result<()> {
    if !err.is_retryable_not_committed() {
        Err(into_error(err))
    } else if will_retry {
        Ok(())
    } else {
        Err(retry.exhausted(into_error(err)))
    }
}
