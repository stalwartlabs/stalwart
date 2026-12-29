/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::{CachedRecord, ChunkAccumulator, loader::CacheLoader, paths::ResourcePaths};
use crate::{
    DavResourceName,
    file::{ArchivedFileNode, FileNode, FileNodeRole},
};
use common::{
    FileFlags, GroupwareResource, GroupwareResourceMetadata, GroupwareResources, NO_ID,
    ResourceStore, UpdateLock, storage::dav::ResourceChunkBuilder,
};
use std::sync::Arc;
use trc::AddContext;
use types::{
    acl::AclGrant,
    collection::{Collection, SyncCollection},
    field::Field,
    media_type::media_type_essence,
};
use utils::map::bitmap::Bitmap;

impl CacheLoader<'_> {
    pub(super) async fn build_file_resources(
        &self,
        update_lock: Arc<UpdateLock>,
    ) -> trc::Result<GroupwareResources> {
        let CacheLoader {
            server, account_id, ..
        } = *self;
        let last_change_id = server
            .core
            .storage
            .data
            .get_last_change_id(account_id, SyncCollection::FileNode.into())
            .await
            .caused_by(trc::location!())?
            .unwrap_or_default();
        let account_info = server.account(account_id).await?;

        let mut nodes = ChunkAccumulator::default();
        server
            .archives(
                account_id,
                Collection::FileNode,
                Field::ARCHIVE,
                &(),
                |document_id, archive| {
                    archive.unarchive::<FileNode>()?.push_record(
                        document_id,
                        archive.version.hash().unwrap_or_default(),
                        nodes.current(),
                    );
                    Ok(true)
                },
            )
            .await
            .caused_by(trc::location!())?;

        update_lock.set_revision(last_change_id);
        let resources = ResourceStore::from_sorted(nodes.finish(), Vec::new(), true);
        let paths = resources.file_paths();
        let mut files = GroupwareResources {
            base_path: DavResourceName::File.account_base_path(account_info.name()),
            size: 0,
            paths: Arc::new(paths),
            resources,
            item_change_id: last_change_id,
            container_change_id: last_change_id,
            highest_change_id: last_change_id,
            update_lock,
            verification: Default::default(),
        };
        files.recompute_size();

        Ok(files)
    }
}

impl CachedRecord for ArchivedFileNode {
    fn push_record(&self, document_id: u32, _etag: u32, builder: &mut ResourceChunkBuilder) {
        let parent_id = self.parent_id.to_native();
        let file = self.file();
        let stored_media_type = file.and_then(|file| file.media_type.as_deref());
        let media_type = stored_media_type.and_then(media_type_essence);
        let (name, media_type_id, extra_len) =
            builder.push_file_name(self.name.as_str(), media_type.as_deref());
        let is_media_type_exact = stored_media_type
            .is_none_or(|stored| !media_type_id.is_none() && media_type.as_deref() == Some(stored));
        let acls = builder.push_acls(
            &self
                .acls
                .iter()
                .map(|acl| AclGrant {
                    account_id: acl.account_id.to_native(),
                    grants: Bitmap::from(&acl.grants),
                })
                .collect::<Vec<_>>(),
        );
        let modified = self.modified.to_native();
        let flags = FileFlags::new(
            self.kind_id(),
            file.is_some_and(|f| f.executable),
            self.role().map_or(0, FileNodeRole::id),
            media_type_id,
            extra_len,
        )
        .with_presence(self.presence());
        builder.records.push(GroupwareResource {
            document_id,
            data: GroupwareResourceMetadata::File {
                name,
                size: file.map_or(NO_ID, |f| f.size.to_native()),
                parent_id: if parent_id > 0 { parent_id - 1 } else { NO_ID },
                acls,
                etag: self.etag.to_native(),
                modified,
                created_delta: self
                    .created
                    .to_native()
                    .saturating_sub(modified)
                    .clamp(i32::MIN as i64, i32::MAX as i64) as i32,
                flags: if is_media_type_exact {
                    flags.with_exact_media_type()
                } else {
                    flags
                },
            },
        });
    }
}

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../../stalwart-tests/unit/groupware/src/cache/file/tests.rs"]
mod tests;
