/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{
    DavError,
    common::{
        ExtractETag,
        dead::{ContainerRequest, ContainerWrites},
        moved::MovedSource,
        vanished::VanishedLog,
    },
    file::FileResourcePath,
    request::DavRequest,
};
use common::{
    DavResourcePath, GroupwareResources, Server,
    storage::{
        dav::FilePresence, index::ObjectIndexBuilder, metadata::StoredContainer,
        parent_ref::ParentRef, quota::VacatedQuota,
    },
};
use groupware::{
    Disposal,
    file::{
        FileNode,
        storage::{ModifiedTime, ServerTimes},
        write::{CopiedTree, CopyTarget, FileReject, FileTree, NodeRef},
    },
    metadata::containers::{CopiedMetadata, MetadataCopy, ReplacedMetadata},
    removal::ContainerRemoval,
};
use http_proto::HttpResponse;
use hyper::StatusCode;
use store::{
    ahash::AHashSet,
    roaring::RoaringBitmap,
    write::{Archive, ArchiveBytes, BatchBuilder, PendingId},
};
use trc::AddContext;
use types::collection::{Collection, SyncCollection, VanishedCollection};

pub(super) struct FileSource<'x> {
    pub account_id: u32,
    pub resources: &'x GroupwareResources,
    pub node: DavResourcePath<'x>,
}

pub(super) struct FileTarget<'x> {
    pub account_id: u32,
    pub resources: &'x GroupwareResources,
    pub parent: ParentRef,
    pub name: String,
    pub overwritten: Option<DavResourcePath<'x>>,
}

pub(super) struct FileTransfer<'x> {
    pub request: &'x DavRequest<'x>,
    pub tree: FileTree<'x>,
    pub from: FileSource<'x>,
    pub to: FileTarget<'x>,
    pub depth: usize,
    pub is_move: bool,
}

impl FileSource<'_> {
    fn vanished_path(&self) -> String {
        self.resources.format_resource(self.node)
    }

    fn log_folders_above(&self, batch: &mut BatchBuilder) {
        if self
            .resources
            .subtree_of(self.node.document_id(), self.node.path())
            .any(|member| !member.resource.acls().is_empty())
        {
            batch
                .with_account_id(self.account_id)
                .with_collection(Collection::FileNode);
            for document_id in self.resources.stored_ancestors(self.node.document_id()) {
                batch
                    .with_document(document_id)
                    .log_container_update(SyncCollection::FileNode);
            }
        }
    }

    fn has_member(
        &self,
        member: DavResourcePath<'_>,
        root: DavResourcePath<'_>,
        depth: usize,
        path: &mut String,
    ) -> bool {
        member
            .path()
            .strip_prefix(root.path())
            .is_some_and(|relative| {
                relative.matches('/').count() <= depth && {
                    path.clear();
                    path.push_str(self.node.path());
                    path.push_str(relative);
                    self.resources
                        .by_path(path)
                        .is_some_and(|node| !node.is_symlink())
                }
            })
    }
}

impl FileTarget<'_> {
    fn log_lost_members(
        &self,
        from: &FileSource<'_>,
        depth: usize,
        new_root: PendingId,
        batch: &mut BatchBuilder,
    ) {
        let Some(existing) = self.overwritten else {
            return;
        };
        let mut lost_folders = AHashSet::new();
        let mut source_path = String::new();
        let mut vanished = VanishedLog::new(
            self.account_id,
            VanishedCollection::FileNode,
            batch,
            |batch| {
                batch
                    .with_collection(Collection::FileNode)
                    .with_pending_document(new_root)
                    .log_item_update(SyncCollection::FileNode, None);
            },
        );
        for member in self
            .resources
            .subtree_of(existing.document_id(), existing.path())
            .skip(1)
        {
            let is_covered = member
                .parent_id()
                .is_some_and(|parent_id| lost_folders.contains(&parent_id));
            if member.is_symlink()
                || (!is_covered && from.has_member(member, existing, depth, &mut source_path))
            {
                continue;
            }
            if member.is_container() {
                lost_folders.insert(member.document_id());
            }
            if !is_covered {
                vanished.push(self.resources.format_resource(member));
            }
        }
    }

    fn response(&self, etag: Option<String>) -> HttpResponse {
        HttpResponse::new(if self.overwritten.is_some() {
            StatusCode::NO_CONTENT
        } else {
            StatusCode::CREATED
        })
        .with_etag_opt(etag)
    }
}

impl FileTransfer<'_> {
    pub async fn commit(self) -> crate::Result<HttpResponse> {
        match self.to.overwritten {
            Some(existing) if !existing.is_container() && !self.from.node.is_container() => {
                self.replace_file(existing.document_id()).await
            }
            _ if self.is_move && !self.is_cross_account() => self.relocate().await,
            _ => self.copy_tree().await,
        }
    }

    fn is_cross_account(&self) -> bool {
        self.from.account_id != self.to.account_id
    }

    async fn read(
        server: &Server,
        account_id: u32,
        document_id: u32,
    ) -> crate::Result<Archive<ArchiveBytes>> {
        FileNode::read(server, account_id, document_id)
            .await
            .caused_by(trc::location!())?
            .ok_or(DavError::Code(StatusCode::NOT_FOUND))
    }

    async fn replace_file(self, to_document_id: u32) -> crate::Result<HttpResponse> {
        let is_copy = !self.is_move || self.is_cross_account();
        let FileTransfer {
            request,
            tree,
            from,
            mut to,
            is_move,
            ..
        } = self;
        let server = request.server;
        let from_document_id = from.node.document_id();
        let current_ = Self::read(server, to.account_id, to_document_id).await?;
        let current = current_
            .to_unarchived::<FileNode>()
            .caused_by(trc::location!())?;
        tree.assert_in_place(to_document_id, current.inner)?;
        let source_ = Self::read(server, from.account_id, from_document_id).await?;
        let source = source_
            .to_unarchived::<FileNode>()
            .caused_by(trc::location!())?;
        if !is_copy {
            tree.assert_in_place(from_document_id, source.inner)?;
        }

        let metadata_copy = if is_copy {
            MetadataCopy::from_rights(tree.inherited_rights(to.parent))
        } else {
            MetadataCopy::Full
        };
        let metadata = CopiedMetadata::read_as(
            server,
            from.account_id,
            Collection::FileNode,
            from_document_id,
            source.inner.metadata_kinds(),
            metadata_copy,
            is_move,
        )
        .await?;
        let replaced = ReplacedMetadata::read(
            server,
            to.account_id,
            Collection::FileNode,
            to_document_id,
            current.inner.metadata_kinds(),
        )
        .await?;
        let mut node = source
            .deserialize::<FileNode>()
            .caused_by(trc::location!())?;
        node.name = std::mem::take(&mut to.name);
        node.parent_id = current.inner.parent_id.into();
        node.set_presence(metadata.file_presence());
        if is_copy {
            node.acls.clear();

            let node_size = node.size() as u64;
            let size = node_size + metadata.stored_len();
            let growth = size.saturating_sub(current.inner.size() as u64 + replaced.stored_len());
            if growth > 0 {
                server
                    .has_available_transfer_quota(
                        &*server.account(to.account_id).await?,
                        growth,
                        VacatedQuota {
                            account_id: from.account_id,
                            size: if is_move {
                                node_size + metadata.source_len()
                            } else {
                                0
                            },
                        },
                    )
                    .await?;
            }
        }

        let mut batch = BatchBuilder::new();
        metadata.replace(server, replaced, &mut batch).await?;
        let etag = node
            .update(
                tree.changed_by(),
                current,
                to.account_id,
                to_document_id,
                if is_copy {
                    ModifiedTime::Now
                } else {
                    ModifiedTime::Keep
                },
                &mut batch,
            )
            .caused_by(trc::location!())?
            .etag();
        if is_move {
            let from_changed_by = request.changed_by(from.account_id).await?;
            let cleanup = metadata.source_cleanup(server, from_changed_by).await?;
            ContainerRemoval::new(server, from_changed_by, from.account_id)
                .with_cleanup(&cleanup)
                .remove_file(
                    from_document_id,
                    source,
                    from.vanished_path(),
                    Disposal::Discard,
                    &mut batch,
                )
                .await
                .caused_by(trc::location!())?;
        }
        server
            .commit_batch(batch)
            .await
            .caused_by(trc::location!())?;

        Ok(to.response(etag))
    }

    async fn relocate(self) -> crate::Result<HttpResponse> {
        let FileTransfer {
            request,
            mut tree,
            from,
            mut to,
            ..
        } = self;
        let server = request.server;
        let document_id = from.node.document_id();
        if let Some(existing) = to.overwritten {
            tree.overwrite(existing.document_id(), NodeRef::Node(document_id))?;
        }
        let current_ = Self::read(server, from.account_id, document_id).await?;
        let current = current_
            .to_unarchived::<FileNode>()
            .caused_by(trc::location!())?;
        tree.assert_in_place(document_id, current.inner)?;
        let mut node = current
            .deserialize::<FileNode>()
            .caused_by(trc::location!())?;
        node.parent_id = to.parent.as_stored();
        node.name = std::mem::take(&mut to.name);

        let mut batch = BatchBuilder::new();
        tree.register_updated(document_id, Some(to.parent));
        tree.release_vacated(to.parent, &node.name, &mut batch);
        let etag = node
            .update(
                tree.changed_by(),
                current,
                from.account_id,
                document_id,
                ModifiedTime::Keep,
                &mut batch,
            )
            .caused_by(trc::location!())?
            .etag();
        batch.log_vanished_item(VanishedCollection::FileNode, from.vanished_path());
        if to.overwritten.is_some() {
            tree.execute_destroys(Vec::new(), &mut batch)
                .await?
                .assert_in_place()?;
            to.log_lost_members(&from, usize::MAX, document_id.into(), &mut batch);
        }
        if from.node.is_container() {
            tree.relist_subtree(document_id);
        }
        tree.log_relisted(&mut batch);
        server
            .commit_batch(batch)
            .await
            .caused_by(trc::location!())?;

        Ok(to.response(etag))
    }

    async fn copy_tree(self) -> crate::Result<HttpResponse> {
        let FileTransfer {
            request,
            tree,
            from,
            mut to,
            depth,
            is_move,
        } = self;
        let server = request.server;
        if depth > 0
            && from
                .resources
                .holds_any_file(from.node.document_id(), &from.resources.shadowed_files())
        {
            return Err(FileReject::CopyHasSameNames.into());
        }
        let mut tree = if is_move {
            tree.with_move_quota(from.account_id).await?
        } else {
            tree.with_quota().await?
        };

        let copy = CopiedTree::new(
            from.account_id,
            from.resources
                .subtree_of_with_depth(from.node.document_id(), from.node.path(), depth)
                .collect(),
        );
        let mut batch = BatchBuilder::new();
        let slots = batch.reserve_document_ids(
            to.account_id,
            Collection::FileNode,
            copy.nodes().len() as u32,
        );
        if let Some(existing) = to.overwritten
            && let Some(slot) = slots.iter().next()
        {
            tree.overwrite(existing.document_id(), NodeRef::Pending(slot))?;
        }

        let targets = copy.place(&mut tree, &slots, to.parent)?;
        let metadata_copy = MetadataCopy::from_rights(tree.inherited_rights(to.parent));
        let mut request_metadata = ContainerRequest::default();
        for node in copy.nodes() {
            let stored = node.resource.metadata_kinds();
            if !metadata_copy.loaded_kinds(stored, is_move).is_empty() {
                request_metadata.insert(from.account_id, Collection::FileNode, node.document_id());
            }
        }
        let metadata = request_metadata
            .load(server)
            .await
            .caused_by(trc::location!())?;
        let stripped = match metadata_copy {
            MetadataCopy::Full => None,
            MetadataCopy::WithoutJmap => Some(metadata.without_jmap().caused_by(trc::location!())?),
        };
        let copied_metadata = stripped.as_ref().unwrap_or(&metadata);
        tree.validate_disk_quota(copy.size() + copied_metadata.stored_len())?;

        let mut name = Some(std::mem::take(&mut to.name));
        let mut etag = None;
        let mut writes = ContainerWrites::new(to.account_id, Collection::FileNode);
        let mut sources = Vec::with_capacity(if is_move { copy.nodes().len() } else { 0 });
        let mut targets = targets.into_iter();
        for chunk in copy.chunks() {
            let mut archives = copy.read(server, chunk).await?;
            for (copied, target) in chunk.iter().zip(&mut targets) {
                let document_id = copied.document_id();
                let CopyTarget { slot, parent } = target;
                let source = archives
                    .take_archive(document_id)
                    .ok_or(DavError::Code(StatusCode::NOT_FOUND))?
                    .into_deserialized::<FileNode>()
                    .caused_by(trc::location!())?;
                let mut node = if is_move {
                    let node = source.inner.clone();
                    sources.push((document_id, source));
                    node
                } else {
                    source.inner
                };

                let container =
                    copied_metadata.get(from.account_id, Collection::FileNode, document_id);
                node.set_presence(container.map_or(FilePresence::NONE, |container| {
                    FilePresence::from_view(&container.view())
                }));
                node.stamp_insert(ServerTimes {
                    accessed: node.accessed == 0,
                    ..ServerTimes::ALL
                });
                node.become_copy(parent);
                let is_root = name.is_some();
                if let Some(name) = name.take() {
                    node.name = name;
                }

                if let Some(container) = container {
                    writes
                        .copy(server, container, slot, None, &mut batch)
                        .await
                        .caused_by(trc::location!())?;
                }
                if is_root {
                    tree.release_vacated(parent, &node.name, &mut batch);
                }
                let node_etag = node
                    .insert_stamped(
                        tree.changed_by(),
                        to.account_id,
                        slot,
                        parent.slot(),
                        &mut batch,
                    )
                    .caused_by(trc::location!())?
                    .commit_point()
                    .etag();
                if is_root {
                    etag = node_etag;
                }
            }
        }
        if to.overwritten.is_some() {
            tree.execute_destroys(Vec::new(), &mut batch)
                .await?
                .assert_in_place()?;
            tree.log_relisted(&mut batch);
            if let Some(slot) = slots.iter().next() {
                to.log_lost_members(&from, depth, slot.into(), &mut batch);
            }
        }

        let copy_commits = batch.commit_point_count();
        if is_move {
            batch.log_vanishing_path(
                from.account_id,
                VanishedCollection::FileNode,
                from.vanished_path(),
            );
            let from_changed_by = request.changed_by(from.account_id).await?;
            let mut removals = ContainerWrites::new(from.account_id, Collection::FileNode);
            for (document_id, source) in sources.into_iter().rev() {
                if let Some(container) =
                    metadata.get(from.account_id, Collection::FileNode, document_id)
                {
                    removals
                        .clear(
                            server,
                            document_id,
                            StoredContainer::from(container),
                            &mut batch,
                        )
                        .await
                        .caused_by(trc::location!())?;
                }
                batch
                    .with_account_id(from.account_id)
                    .with_collection(Collection::FileNode)
                    .with_document(document_id);
                if source.inner.is_directory() {
                    batch.log_container_delete(SyncCollection::FileNode);
                }
                if document_id == from.node.document_id() {
                    batch.log_vanished_item(VanishedCollection::FileNode, from.vanished_path());
                }
                batch
                    .custom(
                        ObjectIndexBuilder::<_, ()>::new()
                            .with_changed_by(from_changed_by)
                            .with_current(source),
                    )
                    .caused_by(trc::location!())?
                    .commit_point();
            }
            from.log_folders_above(&mut batch);
        }
        let response = MovedSource {
            server,
            access_token: request.access_token,
            account_id: from.account_id,
            collection: SyncCollection::FileNode,
            copy_commits,
        }
        .commit(batch, |resources| {
            let Some(root) = resources.any_resource_path_by_id(from.node.document_id()) else {
                return Vec::new();
            };
            let moved_ids = copy
                .nodes()
                .iter()
                .map(|node| node.document_id())
                .collect::<RoaringBitmap>();
            let mut hrefs = resources
                .subtree_of(root.document_id(), root.path())
                .filter(|node| !node.is_container() && moved_ids.contains(node.document_id()))
                .map(|node| resources.format_resource(node))
                .collect::<Vec<_>>();
            if hrefs.is_empty() {
                hrefs.push(resources.format_resource(root));
            }
            hrefs
        })
        .await?;

        Ok(response.unwrap_or_else(|| to.response(etag)))
    }
}
