/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{
    Key, Shape, Subspace, WITH_SUBSPACE,
    backend::foundationdb::{FdbStore, into_error},
    write::CommitRetry,
};
use fdb::{
    AtomicOp, KeyValue, Priority, RangeCursor, RangeOptions, ReadOptions, TransactionOptions,
};
use std::{mem::swap, ops::Bound};

const PURGE_BATCH_SIZE: usize = 1024;

impl FdbStore {
    pub(crate) async fn purge_store(&self) -> trc::Result<()> {
        for subspace in Subspace::ALL
            .iter()
            .copied()
            .filter(|subspace| matches!(subspace.shape(), Shape::Counter))
        {
            let from_key = [subspace.byte()];
            let to_key = [subspace.byte() + 1];
            let mut delete_keys: Vec<Vec<u8>> = Vec::new();
            let mut last_key: Vec<u8> = Vec::new();
            let mut read_key: Vec<u8> = Vec::new();
            let mut retry = CommitRetry::new();
            let mut next_trx = None;

            'scan: loop {
                let mut trx = match next_trx.take() {
                    Some(trx) => trx,
                    None => {
                        self.read(ReadOptions {
                            priority: Priority::Batch,
                            ..Default::default()
                        })
                        .await?
                    }
                };
                let mut made_progress = false;
                let begin = if last_key.is_empty() {
                    Bound::Included(&from_key[..])
                } else {
                    Bound::Excluded(last_key.as_slice())
                };
                let mut values =
                    RangeCursor::new(begin, Bound::Excluded(&to_key[..]), RangeOptions::default())
                        .map_err(into_error)?;
                read_key.clear();

                loop {
                    match values.next(trx.snapshot()).await {
                        Ok(Some(page)) => {
                            for KeyValue { key, value } in &page {
                                made_progress = true;
                                read_key.clear();
                                read_key.extend_from_slice(key);

                                if value.iter().all(|byte| *byte == 0) {
                                    delete_keys.push(key.to_vec());

                                    if delete_keys.len() >= PURGE_BATCH_SIZE {
                                        drop(values);
                                        swap(&mut last_key, &mut read_key);
                                        self.purge_counters(&mut delete_keys).await?;
                                        retry = CommitRetry::new();
                                        continue 'scan;
                                    }
                                }
                            }
                        }
                        Ok(None) => break 'scan,
                        Err(err) => {
                            drop(values);
                            if made_progress {
                                swap(&mut last_key, &mut read_key);
                                retry = CommitRetry::new();
                            }
                            if err.is_retryable() && retry.is_allowed() {
                                trx.on_error(err).await.map_err(into_error)?;
                                next_trx = Some(trx);
                                retry.advance();
                                continue 'scan;
                            }
                            return Err(into_error(err));
                        }
                    }
                }
            }

            self.purge_counters(&mut delete_keys).await?;
        }

        Ok(())
    }

    async fn purge_counters(&self, delete_keys: &mut Vec<Vec<u8>>) -> trc::Result<()> {
        if delete_keys.is_empty() {
            return Ok(());
        }

        let integer = 0i64.to_le_bytes();
        let mut retry = CommitRetry::new();

        loop {
            let mut trx = self.db.transaction(TransactionOptions {
                priority: Priority::Batch,
                ..Default::default()
            });
            for key in delete_keys.iter() {
                trx.atomic_op(key, &integer, AtomicOp::CompareAndClear)
                    .map_err(into_error)?;
            }

            if self.commit_or_wait(trx, &mut retry).await? {
                delete_keys.clear();
                return Ok(());
            }
        }
    }

    pub(crate) async fn delete_range(&self, from: impl Key, to: impl Key) -> trc::Result<()> {
        let from = from.serialize(WITH_SUBSPACE);
        let to = to.serialize(WITH_SUBSPACE);
        let mut retry = CommitRetry::new();

        loop {
            let mut trx = self.db.transaction(TransactionOptions::default());
            trx.clear_range(&from, &to).map_err(into_error)?;

            if self.commit_or_wait(trx, &mut retry).await? {
                return Ok(());
            }
        }
    }
}
