/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{
    Deserialize, Key, Shape, Subspace,
    backend::{
        deserialize_i64_le,
        rocksdb::{CfHandle, RocksDbStore, into_error, slots::SlotGroups},
    },
};
use rocksdb::{
    ErrorKind, IteratorMode, OptimisticTransactionDB, OptimisticTransactionOptions, WriteOptions,
};

impl RocksDbStore {
    pub(crate) fn delete_range(
        &self,
        from: impl Key,
        to: impl Key,
    ) -> impl Future<Output = trc::Result<()>> {
        let db = self.db.clone();
        let subspace = from.subspace();
        let from = from.serialize(0);
        let to = to.serialize(0);

        self.spawn_worker(move || {
            db.delete_range_cf(
                &db.subspace_handle(subspace),
                from.as_slice(),
                to.as_slice(),
            )
            .map_err(into_error)
        })
    }

    pub(crate) async fn purge_store(&self) -> trc::Result<()> {
        let db = self.db.clone();
        self.spawn_worker(move || {
            for subspace in Subspace::ALL
                .iter()
                .copied()
                .filter(|subspace| matches!(subspace.shape(), Shape::Counter))
            {
                let cf = db.subspace_handle(subspace);

                let mut delete_keys = Vec::new();
                let mut slots = SlotGroups::default();

                for row in db.iterator_cf(&cf, IteratorMode::Start) {
                    let (key, value) = row.map_err(into_error)?;

                    if i64::deserialize(&value)? == 0 {
                        delete_keys.push(key);
                    } else if subspace == Subspace::Counter {
                        let value = deserialize_i64_le(&key, &value)?;
                        slots.add(key, value);
                    }
                }

                let txn_opts = OptimisticTransactionOptions::default();
                for keys in slots.zero_sum() {
                    let txn = db.transaction_opt(&WriteOptions::default(), &txn_opts);
                    let mut total = 0i64;
                    for key in keys {
                        if let Some(value) = txn
                            .get_pinned_for_update_cf(&cf, key, true)
                            .map_err(into_error)?
                        {
                            total = total.saturating_add(deserialize_i64_le(key, &value)?);
                        }
                    }
                    if total == 0 {
                        for key in keys {
                            txn.delete_cf(&cf, key).map_err(into_error)?;
                        }
                        commit_unless_busy(txn)?;
                    } else {
                        txn.rollback().map_err(into_error)?;
                    }
                }

                for key in delete_keys {
                    let txn = db.transaction_opt(&WriteOptions::default(), &txn_opts);
                    if txn
                        .get_pinned_for_update_cf(&cf, &key, true)
                        .map_err(into_error)?
                        .map(|value| i64::deserialize(&value).map(|v| v == 0).unwrap_or(false))
                        .unwrap_or(false)
                    {
                        txn.delete_cf(&cf, key).map_err(into_error)?;
                        commit_unless_busy(txn)?;
                    } else {
                        txn.rollback().map_err(into_error)?;
                    }
                }
            }

            Ok(())
        })
        .await?;
        self.collect_blob_garbage().await
    }
}

fn commit_unless_busy(txn: rocksdb::Transaction<'_, OptimisticTransactionDB>) -> trc::Result<()> {
    match txn.commit() {
        Ok(()) => Ok(()),
        Err(err) if matches!(err.kind(), ErrorKind::Busy | ErrorKind::TryAgain) => Ok(()),
        Err(err) => Err(into_error(err)),
    }
}
