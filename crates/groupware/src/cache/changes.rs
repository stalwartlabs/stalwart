/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::{CachedRecord, loader::CacheLoader, paths::ResourcePaths};
use crate::{
    calendar::{Calendar, CalendarEvent, CalendarEventNotification},
    contact::{AddressBook, ContactCard},
    file::FileNode,
};
use common::{
    GroupwareResources, ResourceChunk,
    storage::{
        batch::MAX_BATCH_DOCUMENTS,
        dav::{ResourceChunkBuilder, hierarchy::PathUpdate},
    },
};
use std::{collections::hash_map::Entry, sync::Arc};
use store::{
    ValueKey,
    ahash::AHashMap,
    query::log::Change,
    write::{Archive, ArchiveBytes},
};
use trc::AddContext;
use types::collection::SyncCollection;

pub(super) struct StagedChanges {
    pub records: ResourceChunkBuilder,
    pub updated: AHashMap<(bool, u32), Option<u32>>,
}

pub(super) trait RebuiltResources {
    fn rebuild(
        &self,
        collection: SyncCollection,
        staging: &ResourceChunk,
        changes: &AHashMap<(bool, u32), Option<u32>>,
    ) -> GroupwareResources;
}

impl StagedChanges {
    pub fn new() -> Self {
        StagedChanges {
            records: ResourceChunkBuilder::with_capacity(8),
            updated: AHashMap::with_capacity(8),
        }
    }

    pub async fn fetch(
        &mut self,
        loader: &CacheLoader<'_>,
        changes: Vec<Change>,
    ) -> trc::Result<()> {
        let CacheLoader {
            server,
            account_id,
            collection,
        } = *loader;
        let has_no_children = collection == SyncCollection::FileNode;
        let mut item_ids = Vec::new();
        for change in changes.into_iter().rev() {
            match change {
                Change::InsertItem(id)
                | Change::UpdateItem(id)
                | Change::UpdateItemMetadata(id) => {
                    let document_id = id as u32;
                    if let Entry::Vacant(entry) = self.updated.entry((has_no_children, document_id))
                    {
                        entry.insert(None);
                        item_ids.push(document_id);
                    }
                }
                Change::DeleteItem(id) => {
                    self.updated
                        .entry((has_no_children, id as u32))
                        .or_insert(None);
                }
                Change::UpdateContainer(_) if has_no_children => (),
                Change::InsertContainer(id) | Change::UpdateContainer(id) => {
                    self.fetch_container(loader, id as u32).await?;
                }
                Change::UpdateContainerPartial(id, partial) if partial.has_metadata() => {
                    self.fetch_container(loader, id as u32).await?;
                }
                Change::DeleteContainer(id) => {
                    self.updated.entry((true, id as u32)).or_insert(None);
                }
                Change::UpdateContainerPartial(..) => (),
            }
        }

        item_ids.sort_unstable();
        for chunk in item_ids.chunks(MAX_BATCH_DOCUMENTS) {
            let mut archives = server
                .archive_chunk(account_id, collection.collection(false), chunk, None)
                .await
                .caused_by(trc::location!())?;
            for &document_id in chunk {
                if let Some(archive) = archives.take_archive(document_id) {
                    let slot = self.push(loader, archive, document_id, false)?;
                    self.updated
                        .insert((has_no_children, document_id), Some(slot));
                }
            }
        }
        Ok(())
    }

    async fn fetch_container(
        &mut self,
        loader: &CacheLoader<'_>,
        document_id: u32,
    ) -> trc::Result<()> {
        let CacheLoader {
            server,
            account_id,
            collection,
        } = *loader;
        if self.updated.contains_key(&(true, document_id)) {
            return Ok(());
        }
        let slot = if let Some(archive) = server
            .store()
            .get_value::<Archive<ArchiveBytes>>(ValueKey::archive(
                account_id,
                collection.collection(true),
                document_id,
            ))
            .await
            .caused_by(trc::location!())?
        {
            Some(self.push(loader, archive, document_id, true)?)
        } else {
            None
        };
        self.updated.insert((true, document_id), slot);
        Ok(())
    }

    fn push(
        &mut self,
        loader: &CacheLoader<'_>,
        archive: Archive<ArchiveBytes>,
        document_id: u32,
        is_container: bool,
    ) -> trc::Result<u32> {
        let slot = self.records.len() as u32;
        let etag = archive.version.hash().unwrap_or_default();
        let builder = &mut self.records;
        match (loader.collection, is_container) {
            (SyncCollection::Calendar, true) => archive
                .unarchive::<Calendar>()
                .caused_by(trc::location!())?
                .push_record(document_id, etag, builder),
            (SyncCollection::Calendar, false) => archive
                .unarchive::<CalendarEvent>()
                .caused_by(trc::location!())?
                .push_record(document_id, etag, builder),
            (SyncCollection::AddressBook, true) => archive
                .unarchive::<AddressBook>()
                .caused_by(trc::location!())?
                .push_record(document_id, etag, builder),
            (SyncCollection::AddressBook, false) => archive
                .unarchive::<ContactCard>()
                .caused_by(trc::location!())?
                .push_record(document_id, etag, builder),
            (SyncCollection::FileNode, _) => archive
                .unarchive::<FileNode>()
                .caused_by(trc::location!())?
                .push_record(document_id, etag, builder),
            (SyncCollection::CalendarEventNotification, _) => archive
                .unarchive::<CalendarEventNotification>()
                .caused_by(trc::location!())?
                .push_record(document_id, etag, builder),
            _ => return Err(loader.unsupported_collection()),
        }
        Ok(slot)
    }
}

impl RebuiltResources for GroupwareResources {
    fn rebuild(
        &self,
        collection: SyncCollection,
        staging: &ResourceChunk,
        changes: &AHashMap<(bool, u32), Option<u32>>,
    ) -> GroupwareResources {
        let mut updated = GroupwareResources {
            base_path: self.base_path.clone(),
            paths: self.paths.clone(),
            resources: self.resources.rebuild(staging, changes),
            item_change_id: self.item_change_id,
            container_change_id: self.container_change_id,
            highest_change_id: self.highest_change_id,
            size: 0,
            update_lock: self.update_lock.clone(),
            verification: Default::default(),
        };

        match updated.patch_paths(&self.resources, staging, changes) {
            PathUpdate::Shared => {}
            PathUpdate::Patched(paths) => updated.paths = Arc::new(paths),
            PathUpdate::Rebuild => {
                updated.paths = Arc::new(updated.resources.build_paths(collection))
            }
        }

        updated.recompute_size();
        updated
    }
}
