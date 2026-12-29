/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::{ArchivedFileNode, FileNode, index::RemovedNode};
#[cfg(feature = "enterprise")]
use crate::archive::{ArchiveExpiry, GroupwareArchive};
use crate::{Disposal, removal::ContainerRemoval};
use common::{
    Server,
    auth::ChangedBy,
    storage::{
        batch::MAX_BATCH_DOCUMENTS,
        index::{ObjectIndexBuilder, UniqueClaim},
    },
};
use store::{
    ValueKey,
    write::{Archive, ArchiveBytes, BatchBuilder, PendingId, Slot, now},
};
use trc::AddContext;
use types::collection::{Collection, SyncCollection, VanishedCollection};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ServerTimes {
    pub created: bool,
    pub modified: bool,
    pub accessed: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ModifiedTime {
    Keep,
    Now,
}

impl ServerTimes {
    pub const ALL: Self = ServerTimes {
        created: true,
        modified: true,
        accessed: true,
    };
}

impl FileNode {
    pub async fn read(
        server: &Server,
        account_id: u32,
        document_id: u32,
    ) -> trc::Result<Option<Archive<ArchiveBytes>>> {
        server
            .store()
            .get_value::<Archive<ArchiveBytes>>(ValueKey::archive(
                account_id,
                Collection::FileNode,
                document_id,
            ))
            .await
            .caused_by(trc::location!())
    }

    pub async fn read_many(
        server: &Server,
        account_id: u32,
        mut document_ids: Vec<u32>,
    ) -> trc::Result<Vec<(u32, Archive<ArchiveBytes>)>> {
        document_ids.sort_unstable();
        document_ids.dedup();
        let mut files = Vec::with_capacity(document_ids.len());
        for chunk in document_ids.chunks(MAX_BATCH_DOCUMENTS) {
            let mut archives = server
                .archive_chunk(account_id, Collection::FileNode, chunk, None)
                .await
                .caused_by(trc::location!())?;
            files.extend(chunk.iter().filter_map(|&document_id| {
                Some((document_id, archives.take_archive(document_id)?))
            }));
        }
        Ok(files)
    }

    pub fn stamp_insert(&mut self, times: ServerTimes) {
        let now = now() as i64;
        if times.created {
            self.created = now;
        }
        if times.modified {
            self.modified = now;
        }
        if times.accessed {
            self.accessed = now;
        }
        self.changed = now;
    }

    pub fn stamp_update(&mut self, modified: ModifiedTime) {
        let now = now() as i64;
        if modified == ModifiedTime::Now {
            self.modified = now;
        }
        self.changed = now;
    }

    pub fn insert(
        self,
        changed_by: ChangedBy,
        account_id: u32,
        document_id: impl Into<PendingId>,
        times: ServerTimes,
        batch: &mut BatchBuilder,
    ) -> trc::Result<&mut BatchBuilder> {
        let mut node = self;
        node.stamp_insert(times);

        batch
            .with_account_id(account_id)
            .with_collection(Collection::FileNode)
            .with_pending_document(document_id.into())
            .custom(
                ObjectIndexBuilder::<(), _>::new()
                    .with_changes(node)
                    .with_changed_by(changed_by),
            )
            .map(|b| b.commit_point())
    }

    pub fn insert_stamped(
        self,
        changed_by: ChangedBy,
        account_id: u32,
        document_id: Slot,
        parent_id: Option<Slot>,
        batch: &mut BatchBuilder,
    ) -> trc::Result<&mut BatchBuilder> {
        batch
            .with_account_id(account_id)
            .with_collection(Collection::FileNode)
            .create_document(document_id)
            .custom(
                ObjectIndexBuilder::<(), _>::new()
                    .with_changes(self)
                    .with_changed_by(changed_by)
                    .with_pending_id_opt(parent_id),
            )
    }

    pub fn update<'x>(
        self,
        changed_by: ChangedBy,
        node: Archive<&ArchivedFileNode>,
        account_id: u32,
        document_id: u32,
        modified: ModifiedTime,
        batch: &'x mut BatchBuilder,
    ) -> trc::Result<&'x mut BatchBuilder> {
        let mut new_node = self;
        new_node.stamp_update(modified);
        batch
            .with_account_id(account_id)
            .with_collection(Collection::FileNode)
            .with_document(document_id)
            .custom(
                ObjectIndexBuilder::new()
                    .with_current(node)
                    .with_changes(new_node)
                    .with_changed_by(changed_by),
            )
            .map(|b| b.commit_point())
    }

    pub fn update_stamped<'x>(
        self,
        changed_by: ChangedBy,
        node: Archive<&ArchivedFileNode>,
        account_id: u32,
        document_id: u32,
        parent_id: Option<Slot>,
        batch: &'x mut BatchBuilder,
    ) -> trc::Result<&'x mut BatchBuilder> {
        let builder = ObjectIndexBuilder::new()
            .with_current(node)
            .with_changes(self)
            .with_changed_by(changed_by);
        batch
            .with_account_id(account_id)
            .with_collection(Collection::FileNode)
            .with_document(document_id)
            .custom(builder.with_pending_id_opt(parent_id))
            .map(|b| b.commit_point())
    }
}

impl ContainerRemoval<'_> {
    #[cfg_attr(not(feature = "enterprise"), allow(unused_variables))]
    pub async fn remove_file(
        &self,
        document_id: u32,
        node: Archive<&ArchivedFileNode>,
        path: String,
        disposal: Disposal,
        batch: &mut BatchBuilder,
    ) -> trc::Result<()> {
        self.release_metadata(
            Collection::FileNode,
            document_id,
            node.inner.metadata_kinds(),
            batch,
        )
        .await?;

        // SPDX-SnippetBegin
        // SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
        // SPDX-License-Identifier: LicenseRef-SEL
        #[cfg(feature = "enterprise")]
        if let Some(retention) = disposal.retention(self.server, Collection::FileNode) {
            self.server.archive_file(
                batch,
                self.account_id,
                now() + retention.as_secs(),
                node.inner,
            );
        }
        // SPDX-SnippetEnd

        batch
            .with_account_id(self.account_id)
            .with_collection(Collection::FileNode)
            .with_document(document_id)
            .custom(
                ObjectIndexBuilder::<_, ()>::new()
                    .with_current(node)
                    .with_changed_by(self.changed_by),
            )?
            .log_vanished_item(VanishedCollection::FileNode, path)
            .commit_point();
        Ok(())
    }

    pub async fn remove_files(
        &self,
        files: Vec<(u32, Archive<ArchiveBytes>)>,
        mut path: Option<String>,
        released: Option<&UniqueClaim>,
        batch: &mut BatchBuilder,
    ) -> trc::Result<()> {
        let account_id = self.account_id;
        batch
            .with_account_id(account_id)
            .with_collection(Collection::FileNode);
        // SPDX-SnippetBegin
        // SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
        // SPDX-License-Identifier: LicenseRef-SEL
        #[cfg(feature = "enterprise")]
        let mut archive = Disposal::Archive
            .retention(self.server, Collection::FileNode)
            .map(|retention| ArchiveExpiry::new(now() + retention.as_secs()));
        // SPDX-SnippetEnd
        if files.len() > 1
            && let Some(path) = &path
        {
            batch.log_vanishing_path(account_id, VanishedCollection::FileNode, path.clone());
        }
        let last_id = files.last().map(|(document_id, _)| *document_id);
        for (document_id, node_) in files {
            let node = node_
                .to_unarchived::<FileNode>()
                .caused_by(trc::location!())?;
            self.release_metadata(
                Collection::FileNode,
                document_id,
                node.inner.metadata_kinds(),
                batch,
            )
            .await?;

            // SPDX-SnippetBegin
            // SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
            // SPDX-License-Identifier: LicenseRef-SEL
            #[cfg(feature = "enterprise")]
            if let Some(archive) = &mut archive
                && let Some(file) = node.inner.file()
            {
                let until = archive.until(&file.blob_hash);
                self.server
                    .archive_file(batch, account_id, until, node.inner);
            }
            // SPDX-SnippetEnd

            batch.with_document(document_id);
            if node.inner.is_directory() {
                batch.log_container_delete(SyncCollection::FileNode);
            }
            if last_id == Some(document_id)
                && let Some(path) = path.take()
            {
                batch.log_vanished_item(VanishedCollection::FileNode, path);
            }
            batch
                .custom(
                    ObjectIndexBuilder::<_, ()>::new()
                        .with_changed_by(self.changed_by)
                        .with_current(RemovedNode { node, released }),
                )
                .caused_by(trc::location!())?;
            if self.in_bulk {
                batch.bulk_commit_point();
            } else {
                batch.commit_point();
            }
        }
        batch
            .with_account_id(account_id)
            .with_collection(Collection::FileNode);

        if !batch.is_empty()
            && let Some(path) = path
        {
            batch.log_vanished_item(VanishedCollection::FileNode, path);
        }

        Ok(())
    }
}
