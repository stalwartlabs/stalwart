/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{
    DavResourceName, RFC_3986,
    calendar::{CALENDAR_SUBSCRIBED, Calendar, CalendarPreferences},
    contact::{AddressBook, AddressBookPreferences},
};
use changes::{RebuiltResources, StagedChanges};
use common::{
    DAV_CHUNK, GroupwareResources, Server, Verification,
    auth::AccountCache,
    cache::{LockResult, swap::writer::SwapChanges},
    config::groupware::DISPLAY_NAME_ACCOUNT,
    storage::dav::ResourceChunkBuilder,
};
use loader::{CacheLoader, LoadedCache};
use registry::schema::enums::StorageQuota;
use std::{sync::Arc, time::Instant};
use store::{
    IterateParams, U32_LEN, ValueKey,
    query::log::Query,
    write::{BatchBuilder, PendingId, ValueClass, assert::AssertValue, key::DeserializeBigEndian},
};
use trc::{AddContext, CacheEvent};
use types::{
    collection::{Collection, SyncCollection},
    field::PrincipalField,
};

mod calcard;
mod changes;
pub mod contents;
mod file;
mod loader;
mod paths;

impl DavResourceName {
    pub fn account_base_path(&self, account_name: &str) -> String {
        format!(
            "{}/{}/",
            self.base_path(),
            percent_encoding::utf8_percent_encode(account_name, RFC_3986)
        )
    }
}

#[derive(Default)]
pub struct ChunkAccumulator {
    full: Vec<ResourceChunkBuilder>,
    current: ResourceChunkBuilder,
}

pub trait CachedRecord {
    fn push_record(&self, document_id: u32, etag: u32, builder: &mut ResourceChunkBuilder);
}

impl ChunkAccumulator {
    pub fn current(&mut self) -> &mut ResourceChunkBuilder {
        if self.current.len() >= DAV_CHUNK {
            self.full.push(std::mem::replace(
                &mut self.current,
                ResourceChunkBuilder::with_capacity(64),
            ));
        }
        &mut self.current
    }

    pub fn is_empty(&self) -> bool {
        self.full.is_empty() && self.current.is_empty()
    }

    pub fn len(&self) -> usize {
        self.full
            .iter()
            .chain([&self.current])
            .map(|builder| builder.len())
            .sum()
    }

    pub fn finish(self) -> Vec<ResourceChunkBuilder> {
        let mut builders = self.full;
        if !self.current.is_empty() {
            builders.push(self.current);
        }
        builders
    }
}

pub trait GroupwareCache: Sync + Send {
    fn fetch_groupware_resources(
        &self,
        access_account_id: u32,
        account_id: u32,
        collection: SyncCollection,
    ) -> impl Future<Output = trc::Result<Arc<GroupwareResources>>> + Send;

    fn fetch_groupware_resources_at(
        &self,
        access_account_id: u32,
        account_id: u32,
        collection: SyncCollection,
        min_change_id: u64,
    ) -> impl Future<Output = trc::Result<Arc<GroupwareResources>>> + Send;

    fn fetch_current_groupware_resources(
        &self,
        access_account_id: u32,
        account_id: u32,
        collection: SyncCollection,
    ) -> impl Future<Output = trc::Result<Arc<GroupwareResources>>> + Send;

    fn create_default_addressbook(
        &self,
        account_info_access: &AccountCache,
        account_info_owner: &AccountCache,
    ) -> impl Future<Output = trc::Result<Option<u32>>> + Send;

    fn create_default_calendar(
        &self,
        account_info_access: &AccountCache,
        account_info_owner: &AccountCache,
    ) -> impl Future<Output = trc::Result<Option<u32>>> + Send;

    fn get_or_create_default_calendar(
        &self,
        account_info_access: &AccountCache,
        account_info_owner: &AccountCache,
    ) -> impl Future<Output = trc::Result<Option<u32>>> + Send;

    fn get_or_create_default_addressbook(
        &self,
        account_info_access: &AccountCache,
        account_info_owner: &AccountCache,
    ) -> impl Future<Output = trc::Result<Option<u32>>> + Send;

    fn default_calendar_id(
        &self,
        account_id: u32,
    ) -> impl Future<Output = trc::Result<Option<u32>>> + Send;

    fn any_container_id(
        &self,
        account_id: u32,
        collection: Collection,
        default_field: PrincipalField,
    ) -> impl Future<Output = trc::Result<Option<u32>>> + Send;

    fn cached_groupware_resources(
        &self,
        account_id: u32,
        collection: SyncCollection,
    ) -> Option<Arc<GroupwareResources>>;

    fn count_documents(
        &self,
        account_id: u32,
        collection: Collection,
        limit: usize,
    ) -> impl Future<Output = trc::Result<usize>> + Send;
}

impl GroupwareCache for Server {
    fn fetch_groupware_resources(
        &self,
        access_account_id: u32,
        account_id: u32,
        collection: SyncCollection,
    ) -> impl Future<Output = trc::Result<Arc<GroupwareResources>>> + Send {
        self.fetch_groupware_resources_at(access_account_id, account_id, collection, 0)
    }

    fn fetch_current_groupware_resources(
        &self,
        access_account_id: u32,
        account_id: u32,
        collection: SyncCollection,
    ) -> impl Future<Output = trc::Result<Arc<GroupwareResources>>> + Send {
        self.fetch_groupware_resources_at(access_account_id, account_id, collection, u64::MAX)
    }

    async fn fetch_groupware_resources_at(
        &self,
        access_account_id: u32,
        account_id: u32,
        collection: SyncCollection,
        min_change_id: u64,
    ) -> trc::Result<Arc<GroupwareResources>> {
        let caches = &self.inner.cache;
        let loader = CacheLoader {
            server: self,
            account_id,
            collection,
        };
        let mut cache = match caches.resident_resources(account_id, collection) {
            Some(cache) => cache,
            None => match loader.load(access_account_id).await? {
                LoadedCache::Resident(cache) => cache,
                LoadedCache::Built(cache) => return Ok(cache),
            },
        };

        let start_time = Instant::now();
        let revalidate = &self.inner.cache.revalidate;
        if cache.is_fresh(revalidate) && cache.highest_change_id >= min_change_id {
            trc::event!(
                Cache(CacheEvent::Hit),
                AccountId = account_id,
                Collection = collection.as_str(),
                ChangeId = cache.highest_change_id,
                Elapsed = start_time.elapsed(),
            );

            return Ok(cache);
        }

        let verification = Verification::capture(revalidate, &cache.update_lock);
        let changes = self
            .core
            .storage
            .data
            .changes(
                account_id,
                collection.into(),
                Query::Since(cache.highest_change_id),
            )
            .await
            .caused_by(trc::location!())?;

        if changes.needs_full_rebuild(cache.highest_change_id) {
            let cache = loader
                .build(access_account_id, cache.update_lock.clone(), verification)
                .await?;
            caches.publish_resources(
                account_id,
                collection,
                &cache,
                Some(SwapChanges::rebuilt(
                    cache.highest_change_id,
                    cache.resources.len(),
                )),
            );

            trc::event!(
                Cache(CacheEvent::Stale),
                AccountId = account_id,
                Collection = collection.as_str(),
                ChangeId = cache.highest_change_id,
                Total = cache.resources.len(),
                Elapsed = start_time.elapsed(),
            );

            return Ok(cache);
        }

        if changes.changes.is_empty() {
            let cache = if verification.is_current(&cache.update_lock) {
                let mut verified = cache.as_ref().clone();
                verified.verification = verification;
                let verified = Arc::new(verified);
                caches.publish_resources(account_id, collection, &verified, None);
                verified
            } else {
                cache
            };

            trc::event!(
                Cache(CacheEvent::Hit),
                AccountId = account_id,
                Collection = collection.as_str(),
                ChangeId = cache.highest_change_id,
                Elapsed = start_time.elapsed(),
            );

            return Ok(cache);
        }

        let lock = cache.update_lock.clone();
        let _permit = match lock.acquire(cache.highest_change_id).await? {
            LockResult::Acquired(permit) => permit,
            LockResult::Stale(permit) => {
                cache = caches
                    .peek_resources(account_id, collection)
                    .unwrap_or(cache);
                if cache.highest_change_id >= changes.to_change_id {
                    trc::event!(
                        Cache(CacheEvent::Hit),
                        AccountId = account_id,
                        Collection = collection.as_str(),
                        ChangeId = cache.highest_change_id,
                        Elapsed = start_time.elapsed(),
                    );
                    return Ok(cache);
                }

                permit
            }
        };

        let num_changes = changes.changes.len();
        let base_change_id = cache.highest_change_id;
        let mut staged = StagedChanges::new();
        staged.fetch(&loader, changes.changes).await?;

        let mut cache = cache.rebuild(collection, &staged.records.finish(), &staged.updated);
        let item_change_id = if collection == SyncCollection::FileNode {
            changes.item_change_id.max(changes.container_change_id)
        } else {
            changes.item_change_id
        };
        cache.item_change_id = item_change_id.unwrap_or(cache.item_change_id);
        cache.container_change_id = changes
            .container_change_id
            .unwrap_or(cache.container_change_id);
        cache.highest_change_id = changes.to_change_id;
        cache.update_lock = lock.clone();
        cache.verification = verification;

        cache.update_lock.set_revision(cache.highest_change_id);
        let cache = Arc::new(cache);
        let swap_changes = SwapChanges::applied(
            num_changes,
            base_change_id,
            cache.highest_change_id,
            cache.resources.len(),
        );
        caches.publish_resources(account_id, collection, &cache, Some(swap_changes));

        trc::event!(
            Cache(CacheEvent::Update),
            AccountId = account_id,
            Collection = collection.as_str(),
            ChangeId = cache.highest_change_id,
            Details = num_changes,
            Total = cache.resources.len(),
            Elapsed = start_time.elapsed(),
        );

        Ok(cache)
    }

    async fn create_default_addressbook(
        &self,
        account_info_access: &AccountCache,
        account_info_owner: &AccountCache,
    ) -> trc::Result<Option<u32>> {
        if let Some(name) = &self.core.groupware.default_addressbook_name {
            let mut batch = BatchBuilder::new();
            let account_id = account_info_owner.account_id();
            let account_name = account_info_owner.name();
            let document_id = batch.reserve_document_id(account_id, Collection::AddressBook);
            AddressBook {
                name: name.clone(),
                preferences: vec![AddressBookPreferences {
                    account_id,
                    name: self
                        .core
                        .groupware
                        .default_addressbook_display_name
                        .as_ref()
                        .unwrap_or(name)
                        .replace(DISPLAY_NAME_ACCOUNT, account_name),
                    ..Default::default()
                }],
                subscribers: vec![account_id],
                ..Default::default()
            }
            .insert(
                account_info_access
                    .changed_by()
                    .charged_to(account_info_owner),
                account_id,
                document_id,
                &mut batch,
            )?;

            batch
                .with_collection(Collection::Principal)
                .with_document(0)
                .assert_value(PrincipalField::DefaultAddressBookId, AssertValue::None)
                .set(
                    PrincipalField::DefaultAddressBookId,
                    PendingId::Slot(document_id),
                );

            let ids = self.commit_batch(batch).await?;
            Ok(Some(ids.slot(document_id)))
        } else {
            Ok(None)
        }
    }

    async fn create_default_calendar(
        &self,
        account_info_access: &AccountCache,
        account_info_owner: &AccountCache,
    ) -> trc::Result<Option<u32>> {
        if let Some(name) = &self.core.groupware.default_calendar_name {
            let mut batch = BatchBuilder::new();
            let account_id = account_info_owner.account_id();
            let account_name = account_info_owner.name();
            let document_id = batch.reserve_document_id(account_id, Collection::Calendar);
            Calendar {
                name: name.clone(),
                preferences: vec![CalendarPreferences {
                    account_id,
                    name: self
                        .core
                        .groupware
                        .default_calendar_display_name
                        .as_ref()
                        .unwrap_or(name)
                        .replace(DISPLAY_NAME_ACCOUNT, account_name),
                    flags: CALENDAR_SUBSCRIBED,
                    ..Default::default()
                }],
                ..Default::default()
            }
            .insert(
                account_info_access
                    .changed_by()
                    .charged_to(account_info_owner),
                account_id,
                document_id,
                &mut batch,
            )?;

            batch
                .with_collection(Collection::Principal)
                .with_document(0)
                .assert_value(PrincipalField::DefaultCalendarId, AssertValue::None)
                .set(
                    PrincipalField::DefaultCalendarId,
                    PendingId::Slot(document_id),
                );

            let ids = self.commit_batch(batch).await?;
            Ok(Some(ids.slot(document_id)))
        } else {
            Ok(None)
        }
    }

    async fn default_calendar_id(&self, account_id: u32) -> trc::Result<Option<u32>> {
        self.any_container_id(
            account_id,
            Collection::Calendar,
            PrincipalField::DefaultCalendarId,
        )
        .await
    }

    async fn get_or_create_default_calendar(
        &self,
        account_info_access: &AccountCache,
        account_info_owner: &AccountCache,
    ) -> trc::Result<Option<u32>> {
        let account_id = account_info_owner.account_id();
        if let Some(calendar_id) = self.default_calendar_id(account_id).await? {
            return Ok(Some(calendar_id));
        }

        match self
            .create_default_calendar(account_info_access, account_info_owner)
            .await
        {
            Err(err) if err.is_assertion_failure() => self.default_calendar_id(account_id).await,
            result => result,
        }
    }

    async fn get_or_create_default_addressbook(
        &self,
        account_info_access: &AccountCache,
        account_info_owner: &AccountCache,
    ) -> trc::Result<Option<u32>> {
        let account_id = account_info_owner.account_id();
        let find = || {
            self.any_container_id(
                account_id,
                Collection::AddressBook,
                PrincipalField::DefaultAddressBookId,
            )
        };
        if let Some(addressbook_id) = find().await? {
            return Ok(Some(addressbook_id));
        }

        match self
            .create_default_addressbook(account_info_access, account_info_owner)
            .await
        {
            Err(err) if err.is_assertion_failure() => find().await,
            result => result,
        }
    }

    async fn count_documents(
        &self,
        account_id: u32,
        collection: Collection,
        limit: usize,
    ) -> trc::Result<usize> {
        let caches = &self.inner.cache;
        let counted = match collection {
            Collection::CalendarEvent => {
                Some((SyncCollection::Calendar, StorageQuota::MaxCalendarEvents))
            }
            Collection::CalendarEventNotification => Some((
                SyncCollection::CalendarEventNotification,
                StorageQuota::MaxCalendarEventNotifications,
            )),
            _ => None,
        };
        if let Some((collection, object)) = counted {
            return match caches
                .peek_resources(account_id, collection)
                .filter(|resources| resources.is_fresh(&caches.revalidate))
            {
                Some(resources) => Ok(resources.resources.count(false)),
                None => self
                    .object_count(account_id, object)
                    .await
                    .caused_by(trc::location!()),
            };
        }

        let cached = match collection {
            Collection::Calendar => Some(SyncCollection::Calendar),
            Collection::AddressBook | Collection::ContactCard => Some(SyncCollection::AddressBook),
            _ => None,
        }
        .filter(|collection| caches.has_resources(account_id, *collection));
        if let Some(sync_collection) = cached {
            let is_container = matches!(collection, Collection::Calendar | Collection::AddressBook);
            return self
                .fetch_groupware_resources(account_id, account_id, sync_collection)
                .await
                .map(|resources| resources.resources.count(is_container));
        }

        let mut count = 0;
        self.store()
            .iterate(
                IterateParams::new(
                    ValueKey::archive(account_id, collection, 0),
                    ValueKey::archive(account_id, collection, u32::MAX),
                )
                .no_values()
                .limit(limit),
                |_, _| {
                    count += 1;
                    Ok(count < limit)
                },
            )
            .await
            .caused_by(trc::location!())
            .map(|_| count)
    }

    #[inline(always)]
    fn cached_groupware_resources(
        &self,
        account_id: u32,
        collection: SyncCollection,
    ) -> Option<Arc<GroupwareResources>> {
        self.inner.cache.resident_resources(account_id, collection)
    }

    async fn any_container_id(
        &self,
        account_id: u32,
        collection: Collection,
        default_field: PrincipalField,
    ) -> trc::Result<Option<u32>> {
        if let Some(container_id) = self
            .store()
            .get_value::<u32>(ValueKey {
                account_id,
                collection: Collection::Principal.into(),
                document_id: 0,
                class: ValueClass::Property(default_field.into()),
            })
            .await
            .caused_by(trc::location!())?
        {
            return Ok(Some(container_id));
        }

        let mut container_id = None;
        self.store()
            .iterate(
                IterateParams::new(
                    ValueKey::archive(account_id, collection, 0),
                    ValueKey::archive(account_id, collection, u32::MAX),
                )
                .no_values()
                .ascending()
                .only_first(),
                |key, _| {
                    container_id = key.deserialize_be_u32(key.len() - U32_LEN).map(Some)?;
                    Ok(false)
                },
            )
            .await
            .caused_by(trc::location!())
            .map(|_| container_id)
    }
}

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../../stalwart-tests/unit/groupware/src/cache/tests.rs"]
mod tests;
