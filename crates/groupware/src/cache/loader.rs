/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::DavResourceName;
use common::{
    GroupwareResources, Server, UpdateLock, Verification,
    cache::swap::{
        BLOCKING_CODEC_THRESHOLD, SwapKey, SwapPart,
        writer::{SwapChanges, SwapTarget},
    },
};
use std::{sync::Arc, time::Instant};
use trc::CacheEvent;
use types::collection::SyncCollection;

pub(super) struct CacheLoader<'x> {
    pub server: &'x Server,
    pub account_id: u32,
    pub collection: SyncCollection,
}

pub(super) enum LoadedCache {
    Resident(Arc<GroupwareResources>),
    Built(Arc<GroupwareResources>),
}

impl CacheLoader<'_> {
    pub async fn load(&self, access_account_id: u32) -> trc::Result<LoadedCache> {
        Box::pin(self.load_missing(access_account_id)).await
    }

    async fn load_missing(&self, access_account_id: u32) -> trc::Result<LoadedCache> {
        let CacheLoader {
            server,
            account_id,
            collection,
        } = *self;
        let caches = &server.inner.cache;
        let Some(resources) = caches.resources(collection) else {
            return Err(self.unsupported_collection());
        };
        let guard = match resources.get_value_or_guard_async(&account_id).await {
            Ok(cache) => return Ok(LoadedCache::Resident(cache)),
            Err(guard) => guard,
        };

        if let Some(cache) = caches
            .resources_large
            .lookup(SwapTarget::new(account_id, collection))
        {
            drop(guard);
            return Ok(LoadedCache::Resident(cache));
        }

        let start_time = Instant::now();
        if let Some(cache) = self.restore().await {
            caches.publish_loaded_resources(guard, account_id, collection, &cache, None);
            return Ok(LoadedCache::Resident(cache));
        }

        let cache = self
            .build(
                access_account_id,
                Arc::new(UpdateLock::new()),
                Verification::default(),
            )
            .await?;
        caches.publish_loaded_resources(
            guard,
            account_id,
            collection,
            &cache,
            Some(SwapChanges::rebuilt(
                cache.highest_change_id,
                cache.resources.len(),
            )),
        );

        trc::event!(
            Cache(CacheEvent::Miss),
            AccountId = account_id,
            Collection = collection.as_str(),
            Total = cache.resources.len(),
            ChangeId = cache.highest_change_id,
            Elapsed = start_time.elapsed(),
        );

        Ok(LoadedCache::Built(cache))
    }

    async fn restore(&self) -> Option<Arc<GroupwareResources>> {
        if !self.server.inner.cache.swap.is_enabled() {
            return None;
        }

        Box::pin(self.restore_swapped()).await
    }

    async fn restore_swapped(&self) -> Option<Arc<GroupwareResources>> {
        let CacheLoader {
            server,
            account_id,
            collection,
        } = *self;
        let start_time = Instant::now();
        let key = SwapKey::new(account_id, collection, SwapPart::Resources);
        let snapshot = match server.inner.cache.swap.load(key).await {
            Ok(Some(snapshot)) => snapshot,
            Ok(None) => return None,
            Err(err) => {
                trc::error!(
                    err.details("Failed to read the resource cache snapshot")
                        .ctx(trc::Key::AccountId, account_id)
                        .ctx(trc::Key::Collection, collection.as_str())
                );
                return None;
            }
        };

        let snapshot_len = snapshot.len();
        let restored = if snapshot_len >= BLOCKING_CODEC_THRESHOLD {
            tokio::task::spawn_blocking(move || GroupwareResources::from_snapshot(&snapshot))
                .await
                .ok()
                .flatten()
        } else {
            GroupwareResources::from_snapshot(&snapshot)
        }
        .or_else(|| {
            trc::event!(
                Cache(CacheEvent::SwapMiss),
                AccountId = account_id,
                Collection = collection.as_str(),
                Details = "Discarded an unreadable resource cache snapshot",
            );
            None
        })?;

        let base_path = DavResourceName::from(collection)
            .account_base_path(server.account(account_id).await.ok()?.name());
        if restored.base_path != base_path {
            trc::event!(
                Cache(CacheEvent::SwapMiss),
                AccountId = account_id,
                Collection = collection.as_str(),
                Details = "Discarded a resource cache snapshot with a stale base path",
            );
            return None;
        }

        trc::event!(
            Cache(CacheEvent::SwapHit),
            AccountId = account_id,
            Collection = collection.as_str(),
            ChangeId = restored.highest_change_id,
            Total = restored.resources.len(),
            Size = snapshot_len,
            Elapsed = start_time.elapsed(),
        );

        Some(Arc::new(restored))
    }

    pub async fn build(
        &self,
        access_account_id: u32,
        update_lock: Arc<UpdateLock>,
        verification: Verification,
    ) -> trc::Result<Arc<GroupwareResources>> {
        Box::pin(self.build_resources(access_account_id, update_lock, verification)).await
    }

    async fn build_resources(
        &self,
        access_account_id: u32,
        update_lock: Arc<UpdateLock>,
        verification: Verification,
    ) -> trc::Result<Arc<GroupwareResources>> {
        match self.collection {
            SyncCollection::Calendar | SyncCollection::AddressBook => {
                self.build_calcard_resources(access_account_id, update_lock)
                    .await
            }
            SyncCollection::FileNode => self.build_file_resources(update_lock).await,
            SyncCollection::CalendarEventNotification => {
                self.build_scheduling_resources(update_lock).await
            }
            _ => Err(self.unsupported_collection()),
        }
        .map(|mut cache| {
            cache.verification = verification;
            Arc::new(cache)
        })
    }

    pub fn unsupported_collection(&self) -> trc::Error {
        trc::StoreEvent::UnexpectedError
            .into_err()
            .details("Unsupported groupware collection")
            .caused_by(trc::location!())
    }
}
