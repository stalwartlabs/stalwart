/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{
    Deserialize, IterateParams, Key, QueryResult, Store, Subspace, U32_LEN, Value, ValueKey,
    dispatch::macros::dispatch,
    write::{
        AnyKey, AssignedIds, Batch, BatchBuilder, ValueClass,
        key::{CounterKind, KeySerializer},
    },
};
use compact_str::ToCompactString;
use std::time::Instant;
use trc::{AddContext, StoreEvent};

impl Store {
    pub async fn get_value<U>(&self, key: impl Key) -> trc::Result<Option<U>>
    where
        U: Deserialize + 'static,
    {
        #[cfg(stalwart_tests)]
        let key = crate::dispatch::StoreOps::count_get_value(key);
        #[cfg(stalwart_tests)]
        crate::dispatch::ops::wait(crate::dispatch::Latency::GetValue).await;

        let result =
            dispatch!(self, store => store.get_value(key).await).caused_by(trc::location!());

        #[cfg(stalwart_tests)]
        crate::dispatch::StoreOps::count_get_value_hit(&result);

        result
    }

    pub async fn get_value_fresh<U>(&self, key: impl Key) -> trc::Result<Option<U>>
    where
        U: Deserialize + 'static,
    {
        match self {
            #[cfg(feature = "foundationdb")]
            Self::FoundationDb(store) => {
                #[cfg(stalwart_tests)]
                let key = {
                    let key = crate::dispatch::StoreOps::count_get_value(key);
                    crate::dispatch::ops::wait(crate::dispatch::Latency::GetValue).await;
                    key
                };
                let result = store.get_value_fresh(key).await.caused_by(trc::location!());
                #[cfg(stalwart_tests)]
                crate::dispatch::StoreOps::count_get_value_hit(&result);
                result
            }
            // SPDX-SnippetBegin
            // SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
            // SPDX-License-Identifier: LicenseRef-SEL
            #[cfg(all(feature = "enterprise", any(feature = "postgres", feature = "mysql")))]
            Self::SQLReadReplica(store) => Box::pin(store.primary_store().get_value(key)).await,
            // SPDX-SnippetEnd
            _ => self.get_value(key).await,
        }
    }

    pub async fn key_exists(&self, key: impl Key) -> trc::Result<bool> {
        #[cfg(stalwart_tests)]
        {
            crate::dispatch::StoreOps::count_key_exists(&key);
            crate::dispatch::ops::wait(crate::dispatch::Latency::GetValue).await;
        }

        dispatch!(self, store => store.key_exists(key).await).caused_by(trc::location!())
    }

    pub async fn iterate<T: Key>(
        &self,
        params: IterateParams<T>,
        cb: impl for<'x> FnMut(&'x [u8], &'x [u8]) -> trc::Result<bool> + Sync + Send,
    ) -> trc::Result<()> {
        if params.fetch == crate::Fetch::Limit(0) {
            return Ok(());
        }
        #[cfg(stalwart_tests)]
        let params = crate::dispatch::StoreOps::count_iterate(params);
        #[cfg(stalwart_tests)]
        let rows = crate::dispatch::ops::RowCounter::new(params.begin.subspace());
        #[cfg(stalwart_tests)]
        let cb = rows.wrap(cb);
        #[cfg(stalwart_tests)]
        crate::dispatch::ops::wait(crate::dispatch::Latency::Iterate).await;
        #[cfg(stalwart_tests)]
        let skips = crate::dispatch::rocksdb_skips::SkipProbe::begin(self, params.begin.subspace());

        let start_time = Instant::now();
        let result =
            dispatch!(self, store => store.iterate(params, cb).await).caused_by(trc::location!());

        #[cfg(stalwart_tests)]
        if let Some(skips) = skips {
            skips.finish();
        }
        #[cfg(stalwart_tests)]
        rows.finish().await;

        trc::event!(
            Store(StoreEvent::DataIterate),
            Elapsed = start_time.elapsed(),
        );

        result
    }

    pub async fn iterate_many<T: Key>(
        &self,
        ranges: Vec<IterateParams<T>>,
        cb: impl for<'x> FnMut(&'x [u8], &'x [u8]) -> trc::Result<bool> + Sync + Send,
    ) -> trc::Result<()> {
        debug_assert!(ranges.iter().all(|params| {
            params.ascending
                && params.fetch == crate::Fetch::All
                && params.values == ranges[0].values
                && params.begin.subspace() == ranges[0].begin.subspace()
                && params.end.subspace() == ranges[0].begin.subspace()
        }));
        debug_assert!(
            ranges.windows(2).all(|pair| match pair {
                [previous, next] => previous.end.serialize(0) < next.begin.serialize(0),
                _ => true,
            }),
            "iterate_many ranges must be ascending and disjoint"
        );
        if ranges.is_empty() {
            return Ok(());
        }
        let start_time = Instant::now();
        let total = ranges.len();

        #[cfg(stalwart_tests)]
        crate::dispatch::StoreOps::count_iterate_many(&ranges);
        #[cfg(stalwart_tests)]
        let rows = crate::dispatch::ops::RowCounter::new(ranges[0].begin.subspace());
        #[cfg(stalwart_tests)]
        let cb = rows.wrap(cb);
        #[cfg(stalwart_tests)]
        crate::dispatch::ops::wait(crate::dispatch::Latency::Iterate).await;

        let result = dispatch!(self, store => store.iterate_many(ranges, cb).await)
            .caused_by(trc::location!());

        #[cfg(stalwart_tests)]
        rows.finish().await;

        trc::event!(
            Store(StoreEvent::DataIterate),
            Elapsed = start_time.elapsed(),
            Total = total,
        );

        result
    }

    pub async fn get_counter(
        &self,
        key: impl Into<ValueKey<ValueClass>> + Sync + Send,
    ) -> trc::Result<i64> {
        #[cfg(stalwart_tests)]
        let key = {
            let key = key.into();
            crate::dispatch::StoreOps::count_get_counter(&key);
            crate::dispatch::ops::wait(crate::dispatch::Latency::GetValue).await;
            key
        };

        dispatch!(self, store => store.get_counter(key).await).caused_by(trc::location!())
    }

    #[allow(unreachable_patterns)]
    #[allow(unused_variables)]
    pub async fn sql_query<T: QueryResult + std::fmt::Debug>(
        &self,
        query: &str,
        params: Vec<Value<'_>>,
    ) -> trc::Result<T> {
        let result = match self {
            #[cfg(feature = "sqlite")]
            Self::SQLite(store) => store.sql_query(query, &params).await,
            #[cfg(feature = "postgres")]
            Self::PostgreSQL(store) => store.sql_query(query, &params).await,
            #[cfg(feature = "mysql")]
            Self::MySQL(store) => store.sql_query(query, &params).await,
            _ => Err(trc::StoreEvent::NotSupported.into_err()),
        };

        trc::event!(
            Store(trc::StoreEvent::SqlQuery),
            Query = query.to_compact_string(),
            Value = params.as_slice(),
            Result = &result,
        );

        result.caused_by(trc::location!())
    }

    pub async fn write_batch(&self, builder: &mut BatchBuilder) -> trc::Result<AssignedIds> {
        #[cfg(stalwart_tests)]
        crate::dispatch::StoreOps::count_write_batch();

        let mut assigned_ids = AssignedIds::default();
        let mut commit_points = builder.commit_points();

        for (stored_commits, commit_point) in commit_points.iter().enumerate() {
            let batch = builder.build_one(commit_point);
            self.write(batch, &mut assigned_ids)
                .await
                .map_err(|err| err.after_commits(stored_commits))?;
        }

        Ok(assigned_ids)
    }

    pub(crate) async fn write(
        &self,
        batch: Batch<'_>,
        assigned_ids: &mut AssignedIds,
    ) -> trc::Result<()> {
        #[cfg(stalwart_tests)]
        {
            crate::dispatch::StoreOps::count_commit(&batch);
            crate::dispatch::ops::wait(crate::dispatch::Latency::Write).await;
            if let Some(err) = crate::dispatch::ops::injected_commit_failure() {
                return Err(err);
            }
        }

        let start_time = Instant::now();
        let ops = batch.ops.len();

        let result = dispatch!(self, store => store.write(batch, assigned_ids).await);

        #[cfg(stalwart_tests)]
        crate::dispatch::StoreOps::count_commit_result(&result);

        trc::event!(
            Store(StoreEvent::DataWrite),
            Elapsed = start_time.elapsed(),
            Total = ops,
        );

        result
    }

    pub async fn purge_store(&self) -> trc::Result<()> {
        dispatch!(self, store => store.purge_store().await).caused_by(trc::location!())
    }

    pub async fn delete_range(&self, from: impl Key, to: impl Key) -> trc::Result<()> {
        #[cfg(stalwart_tests)]
        crate::dispatch::StoreOps::count_delete_range();

        dispatch!(self, store => store.delete_range(from, to).await).caused_by(trc::location!())
    }

    pub async fn danger_destroy_account(&self, account_id: u32) -> trc::Result<()> {
        for kind in CounterKind::ACCOUNT_KINDS {
            self.delete_range(
                AnyKey {
                    subspace: Subspace::Counter,
                    key: KeySerializer::new(U32_LEN + 1)
                        .write(kind.byte())
                        .write(account_id)
                        .finalize(),
                },
                AnyKey {
                    subspace: Subspace::Counter,
                    key: KeySerializer::new(U32_LEN + 1)
                        .write(kind.byte())
                        .write(account_id + 1)
                        .finalize(),
                },
            )
            .await
            .caused_by(trc::location!())?;
        }

        for subspace in [
            Subspace::Logs,
            Subspace::Indexes,
            Subspace::Property,
            Subspace::Immutable,
            Subspace::IndexProperty,
        ] {
            self.delete_range(
                AnyKey {
                    subspace,
                    key: KeySerializer::new(U32_LEN).write(account_id).finalize(),
                },
                AnyKey {
                    subspace,
                    key: KeySerializer::new(U32_LEN).write(account_id + 1).finalize(),
                },
            )
            .await
            .caused_by(trc::location!())?;
        }

        self.delete_range(
            ValueKey {
                account_id: 0,
                collection: 0,
                document_id: 0,
                class: ValueClass::Acl(account_id),
            },
            ValueKey {
                account_id: 0,
                collection: 0,
                document_id: 0,
                class: ValueClass::Acl(account_id + 1),
            },
        )
        .await
        .caused_by(trc::location!())?;

        Ok(())
    }

    pub async fn create_tables(&self) -> trc::Result<()> {
        match self {
            #[cfg(feature = "sqlite")]
            Self::SQLite(store) => store.create_tables(),
            #[cfg(feature = "postgres")]
            Self::PostgreSQL(store) => store.create_storage_tables().await,
            #[cfg(feature = "mysql")]
            Self::MySQL(store) => store.create_storage_tables().await,
            // SPDX-SnippetBegin
            // SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
            // SPDX-License-Identifier: LicenseRef-SEL
            #[cfg(all(feature = "enterprise", any(feature = "postgres", feature = "mysql")))]
            Store::SQLReadReplica(store) => Box::pin(store.primary_store().create_tables()).await,
            // SPDX-SnippetEnd
            _ => Ok(()),
        }
    }

    pub fn invalidate_read_snapshot(&self) {
        #[cfg(feature = "foundationdb")]
        if let Self::FoundationDb(store) = self {
            store.invalidate_read_snapshot();
        }
    }

    pub fn read_snapshot_version(&self) -> Option<u64> {
        match self {
            #[cfg(feature = "foundationdb")]
            Self::FoundationDb(store) => store.read_snapshot_version(),
            _ => None,
        }
    }

    pub fn advance_read_snapshot(&self, version: u64) {
        #[cfg(feature = "foundationdb")]
        if let Self::FoundationDb(store) = self {
            store.advance_read_snapshot(version);
        }
        #[cfg(not(feature = "foundationdb"))]
        let _ = version;
    }
}

#[cfg(any(feature = "postgres", feature = "mysql"))]
pub(crate) fn point_keys<T: Key>(ranges: &[IterateParams<T>]) -> Option<Vec<Vec<u8>>> {
    let mut keys = Vec::with_capacity(ranges.len());
    let mut end = Vec::new();
    for params in ranges {
        let begin = params.begin.serialize(0);
        end.clear();
        params.end.serialize_into(&mut end, 0);
        if begin != end {
            return None;
        }
        keys.push(begin);
    }
    Some(keys)
}
