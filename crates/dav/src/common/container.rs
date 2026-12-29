/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::{
    dead::{ContainerRequest, ContainerWrites, DeadContainers},
    moved::MovedSource,
    vanished::VanishedLog,
};
use crate::DavError;
use common::{
    ArchivedDavName, DavName, GroupwareResources, Server,
    auth::{AccessToken, AccountCache, ChangedBy},
    storage::{batch::MAX_BATCH_DOCUMENTS, metadata::ContainerCleanup, quota::VacatedQuota},
};
use groupware::metadata::containers::CopiedMetadata;
use http_proto::HttpResponse;
use hyper::StatusCode;
use registry::schema::enums::StorageQuota;
use std::sync::Arc;
use store::{
    ValueKey,
    ahash::AHashSet,
    roaring::RoaringBitmap,
    write::{Archive, ArchiveBytes, BatchBuilder, PendingId, Slot, metadata::MetadataBuf},
};
use trc::AddContext;
use types::{
    collection::{Collection, SyncCollection, VanishedCollection},
    metadata::MetadataKinds,
};

#[derive(Debug, Clone, Copy)]
pub(crate) struct ContainerKind {
    container: Collection,
    item: Collection,
    vanished: VanishedCollection,
    max_containers: StorageQuota,
    max_items: StorageQuota,
}

pub(crate) struct ContainerSource<'x> {
    pub account_id: u32,
    pub document_id: u32,
    pub item_ids: Vec<u32>,
    pub vanished_path: String,
    pub resources: &'x Arc<GroupwareResources>,
}

#[derive(Clone, Copy)]
pub(crate) struct ContainerTarget<'x> {
    pub account_id: u32,
    pub overwritten: Option<u32>,
    pub name: &'x str,
    pub resources: &'x Arc<GroupwareResources>,
}

pub(crate) struct ContainerTransfer<'x> {
    pub server: &'x Server,
    pub access_token: &'x AccessToken,
    pub from: ContainerSource<'x>,
    pub to: ContainerTarget<'x>,
    pub is_move: bool,
}

pub(crate) struct ContainerCopy<'x> {
    pub transfer: ContainerTransfer<'x>,
    pub from_changed_by: ChangedBy,
    pub to_changed_by: ChangedBy,
    pub metadata: CopiedMetadata,
    kind: ContainerKind,
    to_account: Arc<AccountCache>,
    item_metadata: DeadContainers,
    item_cleanup: ContainerCleanup,
    item_writes: ContainerWrites,
    copied_items: usize,
    copied_size: u64,
    vacated_size: u64,
    pub replaced_size: u64,
}

pub(crate) struct MovedItem {
    pub document_id: u32,
    pub item: Archive<ArchiveBytes>,
    pub content: Archive<ArchiveBytes>,
}

pub(crate) struct ContainerItems {
    pub kept: Vec<u32>,
    added: Vec<u32>,
}

impl ContainerKind {
    pub const CALENDAR: Self = ContainerKind {
        container: Collection::Calendar,
        item: Collection::CalendarEvent,
        vanished: VanishedCollection::Calendar,
        max_containers: StorageQuota::MaxCalendars,
        max_items: StorageQuota::MaxCalendarEvents,
    };

    pub const ADDRESS_BOOK: Self = ContainerKind {
        container: Collection::AddressBook,
        item: Collection::ContactCard,
        vanished: VanishedCollection::AddressBook,
        max_containers: StorageQuota::MaxAddressBooks,
        max_items: StorageQuota::MaxContactCards,
    };
}

impl<'x> ContainerTransfer<'x> {
    pub fn is_relocation(&self) -> bool {
        self.is_move && !self.is_cross_account()
    }

    pub fn is_cross_account(&self) -> bool {
        self.from.account_id != self.to.account_id
    }

    pub async fn read_source(&self, kind: ContainerKind) -> crate::Result<Archive<ArchiveBytes>> {
        self.read(kind, self.from.account_id, self.from.document_id)
            .await?
            .ok_or(DavError::Code(StatusCode::NOT_FOUND))
    }

    pub async fn read_overwritten(
        &self,
        kind: ContainerKind,
        document_id: u32,
    ) -> trc::Result<Option<Archive<ArchiveBytes>>> {
        self.read(kind, self.to.account_id, document_id).await
    }

    pub fn log_moved_items(&self, kind: ContainerKind, batch: &mut BatchBuilder) {
        let from = &self.from;
        batch
            .with_account_id(from.account_id)
            .with_collection(kind.item);
        for document_id in from.resources.children_ids(from.document_id) {
            batch
                .with_document(document_id)
                .log_item_update(SyncCollection::from(kind.container), None);
        }
    }

    pub fn log_lost_items(
        &self,
        kind: ContainerKind,
        overwritten: u32,
        document_id: u32,
        is_new_item: impl Fn(u32) -> bool,
        batch: &mut BatchBuilder,
    ) {
        let ContainerTransfer { from, to, .. } = self;
        let new_items = from
            .resources
            .children(from.document_id)
            .filter(|item| is_new_item(item.document_id()))
            .collect::<Vec<_>>();
        let names = new_items
            .iter()
            .filter_map(|item| Some(item.path().rsplit_once('/')?.1))
            .collect::<AHashSet<_>>();
        let container = kind.container;
        let mut vanished = VanishedLog::new(to.account_id, kind.vanished, batch, |batch| {
            batch
                .with_collection(container)
                .with_document(document_id)
                .log_container_update(SyncCollection::from(container));
        });
        for item in to.resources.children(overwritten) {
            if item
                .path()
                .rsplit_once('/')
                .is_some_and(|(_, name)| !names.contains(name))
            {
                vanished.push(to.resources.format_resource(item));
            }
        }
    }

    async fn read(
        &self,
        kind: ContainerKind,
        account_id: u32,
        document_id: u32,
    ) -> trc::Result<Option<Archive<ArchiveBytes>>> {
        self.server
            .store()
            .get_value::<Archive<ArchiveBytes>>(ValueKey::archive(
                account_id,
                kind.container,
                document_id,
            ))
            .await
            .caused_by(trc::location!())
    }

    pub async fn prepare(
        mut self,
        kind: ContainerKind,
        metadata_kinds: MetadataKinds,
    ) -> crate::Result<(ContainerCopy<'x>, ContainerItems)> {
        let server = self.server;
        let from_account_id = self.from.account_id;
        let items = ContainerItems::new(std::mem::take(&mut self.from.item_ids), &self);

        let metadata = CopiedMetadata::read(
            server,
            from_account_id,
            kind.container,
            self.from.document_id,
            metadata_kinds,
        )
        .await
        .caused_by(trc::location!())?;
        let item_metadata = if self.is_cross_account() {
            let mut request = ContainerRequest::default();
            for &document_id in &items.added {
                if self
                    .from
                    .resources
                    .item_by_id(document_id)
                    .is_some_and(|item| !item.metadata_kinds().is_empty())
                {
                    request.insert(from_account_id, kind.item, document_id);
                }
            }
            request.load(server).await.caused_by(trc::location!())?
        } else {
            DeadContainers::default()
        };
        let from_changed_by = server
            .charged_to(self.access_token.changed_by(), from_account_id)
            .await?;
        let item_cleanup = server
            .container_cleanup_from(
                from_changed_by,
                from_account_id,
                kind.item,
                item_metadata
                    .stored_entries(from_account_id, kind.item)
                    .filter(|_| self.is_move),
            )
            .await
            .caused_by(trc::location!())?;

        let to_account = server.account(self.to.account_id).await?;
        if self.to.overwritten.is_none() {
            server.assert_object_quota(&to_account, kind.max_containers, 1, || {
                self.to.resources.resources.count(true)
            })?;
        }

        let copied_size = metadata.stored_len();
        Ok((
            ContainerCopy {
                from_changed_by,
                to_changed_by: self.access_token.changed_by().charged_to(&to_account),
                vacated_size: if self.is_move { copied_size } else { 0 },
                item_writes: ContainerWrites::new(self.to.account_id, kind.item),
                transfer: self,
                kind,
                to_account,
                metadata,
                item_metadata,
                item_cleanup,
                copied_items: 0,
                copied_size,
                replaced_size: 0,
            },
            items,
        ))
    }
}

impl ContainerItems {
    fn new(mut item_ids: Vec<u32>, transfer: &ContainerTransfer<'_>) -> Self {
        item_ids.sort_unstable();
        item_ids.dedup();
        let kept = match transfer.to.overwritten {
            Some(document_id) if !transfer.is_cross_account() => {
                let target_ids = transfer
                    .to
                    .resources
                    .children_ids(document_id)
                    .collect::<RoaringBitmap>();
                item_ids
                    .extract_if(.., |document_id| target_ids.contains(*document_id))
                    .collect()
            }
            _ => Vec::new(),
        };
        ContainerItems {
            kept,
            added: item_ids,
        }
    }

    pub fn chunks(&self) -> impl Iterator<Item = &[u32]> {
        self.kept
            .chunks(MAX_BATCH_DOCUMENTS)
            .chain(self.added.chunks(MAX_BATCH_DOCUMENTS))
    }
}

impl ContainerCopy<'_> {
    pub fn item_metadata_kinds(&self, document_id: u32) -> MetadataKinds {
        self.item_metadata
            .get(self.transfer.from.account_id, self.kind.item, document_id)
            .map_or(MetadataKinds::NONE, MetadataBuf::kinds)
    }

    pub fn item_cleanup(&self) -> &ContainerCleanup {
        &self.item_cleanup
    }

    pub fn item_name(&self, names: &[ArchivedDavName], parent_id: PendingId) -> Option<DavName> {
        names
            .iter()
            .rfind(|name| name.parent_id == self.transfer.from.document_id)
            .map(|name| DavName {
                name: name.name.to_string(),
                parent_id: parent_id.assigned().unwrap_or_default(),
            })
    }

    pub fn unlink(&self, names: &mut Vec<DavName>) {
        names.retain(|name| self.transfer.to.overwritten != Some(name.parent_id));
    }

    pub fn log_vanishing_source(&self, batch: &mut BatchBuilder) {
        let from = &self.transfer.from;
        batch.log_vanishing_path(
            from.account_id,
            self.kind.vanished,
            from.vanished_path.clone(),
        );
    }

    pub fn log_lost_items(&self, items: &ContainerItems, batch: &mut BatchBuilder) {
        let Some(document_id) = self.transfer.to.overwritten else {
            return;
        };
        let item_ids = items
            .kept
            .iter()
            .chain(&items.added)
            .copied()
            .collect::<RoaringBitmap>();
        self.transfer.log_lost_items(
            self.kind,
            document_id,
            document_id,
            |item_id| item_ids.contains(item_id),
            batch,
        );
    }

    pub async fn write_item_metadata(
        &mut self,
        from_document_id: u32,
        to_document_id: Slot,
        batch: &mut BatchBuilder,
    ) -> trc::Result<()> {
        if let Some(metadata) = self.item_metadata.get(
            self.transfer.from.account_id,
            self.kind.item,
            from_document_id,
        ) {
            self.item_writes
                .copy(self.transfer.server, metadata, to_document_id, None, batch)
                .await
                .caused_by(trc::location!())?;
        }
        Ok(())
    }

    pub fn count_item(&mut self, document_id: u32, size: u32, names: usize) {
        let metadata = self
            .item_metadata
            .get(self.transfer.from.account_id, self.kind.item, document_id)
            .map_or(0, MetadataBuf::stored_len);
        let size = u64::from(size) + u64::from(metadata);
        self.copied_items += 1;
        self.copied_size += size;
        if self.transfer.is_move && names == 1 {
            self.vacated_size += size;
        }
    }

    pub async fn assert_quota(&self) -> trc::Result<()> {
        let ContainerTransfer {
            server, from, to, ..
        } = &self.transfer;
        let resources = to.resources;
        if self.copied_items > 0
            && server
                .object_quota_limit(&self.to_account, self.kind.max_items)
                .is_some()
        {
            let replaced_items = to.overwritten.map_or(0, |document_id| {
                resources
                    .children(document_id)
                    .filter(|child| child.resource.child_names().len() <= 1)
                    .count()
            });
            if self.copied_items > replaced_items {
                server.assert_object_quota(
                    &self.to_account,
                    self.kind.max_items,
                    self.copied_items - replaced_items,
                    || resources.resources.count(false),
                )?;
            }
        }
        server
            .has_available_transfer_quota(
                &self.to_account,
                self.copied_size.saturating_sub(self.replaced_size),
                VacatedQuota {
                    account_id: from.account_id,
                    size: self.vacated_size,
                },
            )
            .await
    }

    pub async fn commit(
        self,
        batch: BatchBuilder,
        copy_commits: usize,
        items: &ContainerItems,
    ) -> crate::Result<HttpResponse> {
        let ContainerTransfer {
            server,
            access_token,
            from,
            ..
        } = &self.transfer;
        let response = MovedSource {
            server,
            access_token,
            account_id: from.account_id,
            collection: SyncCollection::from(self.kind.container),
            copy_commits,
        }
        .commit(batch, |resources| {
            let mut hrefs = resources
                .children(from.document_id)
                .filter(|item| items.added.binary_search(&item.document_id()).is_ok())
                .map(|item| resources.format_resource(item))
                .collect::<Vec<_>>();
            if hrefs.is_empty() {
                hrefs.extend(
                    resources
                        .container_resource_path_by_id(from.document_id)
                        .map(|container| resources.format_resource(container)),
                );
            }
            hrefs
        })
        .await?;

        Ok(response.unwrap_or_else(|| self.response()))
    }

    fn response(&self) -> HttpResponse {
        HttpResponse::new(if self.transfer.to.overwritten.is_some() {
            StatusCode::NO_CONTENT
        } else {
            StatusCode::CREATED
        })
    }
}
