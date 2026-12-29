/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: LicenseRef-SEL
 *
 * This file is subject to the Stalwart Enterprise License Agreement (SEL) and
 * is NOT open source software.
 *
 */

use crate::{
    Deserialize, IterateParams, Key, Store, ValueKey,
    search::{IndexDocument, SearchFilter, SearchQuery, SearchResults},
    write::{AssignedIds, Batch, SearchIndex, ValueClass},
};
use roaring::RoaringBitmap;
use std::{
    future::Future,
    ops::Range,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};

macro_rules! dispatch_sql {
    ($target:expr, $store:ident => $call:expr) => {
        match $target {
            #[cfg(feature = "postgres")]
            Store::PostgreSQL($store) => $call,
            #[cfg(feature = "mysql")]
            Store::MySQL($store) => $call,
            _ => Err(trc::StoreEvent::NotSupported.into_err()),
        }
    };
}

pub struct SQLReadReplica {
    primary: Store,
    replicas: Vec<Store>,
    last_used_replica: AtomicUsize,
}

impl SQLReadReplica {
    pub fn is_responsive(&self) -> bool {
        self.primary.is_responsive()
    }

    pub fn open(primary: Store, replicas: Vec<Store>) -> Result<Store, String> {
        Ok(Store::SQLReadReplica(Arc::new(Self {
            primary,
            replicas,
            last_used_replica: AtomicUsize::new(0),
        })))
    }

    async fn run_op<'x, F, T, R>(&'x self, f: F) -> trc::Result<T>
    where
        F: Fn(&'x Store) -> R,
        R: Future<Output = trc::Result<T>>,
        T: 'static,
    {
        let mut last_error = None;
        for store in [
            &self.replicas
                [self.last_used_replica.fetch_add(1, Ordering::Relaxed) % self.replicas.len()],
            &self.primary,
        ] {
            match f(store).await {
                Ok(result) => return Ok(result),
                Err(err) => {
                    if err.is_assertion_failure() {
                        return Err(err);
                    } else {
                        last_error = Some(err);
                    }
                }
            }
        }

        Err(last_error.unwrap())
    }

    pub async fn get_blob(&self, key: &[u8], range: Range<usize>) -> trc::Result<Option<Vec<u8>>> {
        self.run_op(move |store| {
            let range = range.clone();

            async move { dispatch_sql!(store, store => store.get_blob(key, range).await) }
        })
        .await
    }

    pub async fn put_blob(&self, key: &[u8], data: &[u8]) -> trc::Result<()> {
        dispatch_sql!(&self.primary, store => store.put_blob(key, data).await)
    }

    pub async fn delete_blob(&self, key: &[u8]) -> trc::Result<bool> {
        dispatch_sql!(&self.primary, store => store.delete_blob(key).await)
    }

    pub async fn get_value<U>(&self, key: impl Key) -> trc::Result<Option<U>>
    where
        U: Deserialize + 'static,
    {
        self.run_op(move |store| {
            let key = key.clone();

            async move { dispatch_sql!(store, store => store.get_value(key).await) }
        })
        .await
    }

    pub(crate) async fn key_exists(&self, key: impl Key) -> trc::Result<bool> {
        self.run_op(move |store| {
            let key = key.clone();

            async move { dispatch_sql!(store, store => store.key_exists(key).await) }
        })
        .await
    }

    pub async fn iterate_many<T: Key>(
        &self,
        ranges: Vec<IterateParams<T>>,
        mut cb: impl for<'x> FnMut(&'x [u8], &'x [u8]) -> trc::Result<bool> + Sync + Send,
    ) -> trc::Result<()> {
        let mut delivered = false;
        match iterate_many(self.replica(), ranges.clone(), |key, value| {
            delivered = true;
            cb(key, value)
        })
        .await
        {
            Err(_) if !delivered => iterate_many(&self.primary, ranges, cb).await,
            result => result,
        }
    }

    pub async fn iterate<T: Key>(
        &self,
        params: IterateParams<T>,
        mut cb: impl for<'x> FnMut(&'x [u8], &'x [u8]) -> trc::Result<bool> + Sync + Send,
    ) -> trc::Result<()> {
        let mut delivered = false;
        match iterate(self.replica(), params.clone(), |key, value| {
            delivered = true;
            cb(key, value)
        })
        .await
        {
            Err(_) if !delivered => iterate(&self.primary, params, cb).await,
            result => result,
        }
    }

    pub async fn get_counter(
        &self,
        key: impl Into<ValueKey<ValueClass>> + Sync + Send,
    ) -> trc::Result<i64> {
        let key = key.into();
        self.run_op(move |store| {
            let key = key.clone();

            async move { dispatch_sql!(store, store => store.get_counter(key).await) }
        })
        .await
    }

    pub async fn write(&self, batch: Batch<'_>, assigned_ids: &mut AssignedIds) -> trc::Result<()> {
        dispatch_sql!(&self.primary, store => store.write(batch, assigned_ids).await)
    }

    pub async fn delete_range(&self, from: impl Key, to: impl Key) -> trc::Result<()> {
        dispatch_sql!(&self.primary, store => store.delete_range(from, to).await)
    }

    pub async fn purge_store(&self) -> trc::Result<()> {
        dispatch_sql!(&self.primary, store => store.purge_store().await)
    }

    pub async fn index(&self, documents: Vec<IndexDocument>) -> trc::Result<()> {
        dispatch_sql!(&self.primary, store => store.index(documents).await)
    }

    pub async fn unindex(&self, query: SearchQuery) -> trc::Result<u64> {
        dispatch_sql!(&self.primary, store => store.unindex(query).await)
    }

    pub async fn query<R: SearchResults>(
        &self,
        index: SearchIndex,
        filters: &[SearchFilter],
    ) -> trc::Result<R> {
        dispatch_sql!(&self.primary, store => store.query(index, filters).await)
    }

    pub(crate) async fn filter_candidates(
        &self,
        index: SearchIndex,
        filters: &[SearchFilter],
        candidates: &[u32],
    ) -> trc::Result<RoaringBitmap> {
        dispatch_sql!(
            &self.primary,
            store => store.filter_candidates(index, filters, candidates).await
        )
    }

    pub(crate) async fn create_search_tables(&self) -> trc::Result<()> {
        dispatch_sql!(&self.primary, store => store.create_search_tables().await)
    }

    pub fn primary_store(&self) -> &Store {
        &self.primary
    }

    fn replica(&self) -> &Store {
        self.last_used_replica
            .fetch_add(1, Ordering::Relaxed)
            .checked_rem(self.replicas.len())
            .and_then(|index| self.replicas.get(index))
            .unwrap_or(&self.primary)
    }
}

async fn iterate_many<T: Key>(
    store: &Store,
    ranges: Vec<IterateParams<T>>,
    cb: impl for<'x> FnMut(&'x [u8], &'x [u8]) -> trc::Result<bool> + Sync + Send,
) -> trc::Result<()> {
    dispatch_sql!(store, store => store.iterate_many(ranges, cb).await)
}

async fn iterate<T: Key>(
    store: &Store,
    params: IterateParams<T>,
    cb: impl for<'x> FnMut(&'x [u8], &'x [u8]) -> trc::Result<bool> + Sync + Send,
) -> trc::Result<()> {
    dispatch_sql!(store, store => store.iterate(params, cb).await)
}
