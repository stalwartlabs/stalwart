/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::{
    ArchivedFileNode, ArchivedFileNodeContent, FileNode, FileNodeContent, content::FileContentKind,
};
use common::{
    GroupwareResourceRef,
    storage::index::{
        CurrentObject, IndexValue, IndexableAndSerializableObject, IndexableObject,
        SerializableObject, UniqueClaim, parent_container, serialize_object,
    },
};
use store::write::{Archive, ArchiveCompression, BatchBuilder, Compression, SearchIndex, Slot};
use types::{
    acl::AclGrant, collection::SyncCollection, field::FileNodeField, metadata::MetadataKinds,
};

pub fn name_claim(name: &str, stored_parent_id: u32) -> UniqueClaim {
    UniqueClaim::new(
        FileNodeField::NameClaim.into(),
        name.as_bytes(),
        [parent_container(stored_parent_id)],
    )
}

impl IndexableObject for FileNode {
    fn index_values(&self) -> impl Iterator<Item = IndexValue<'_>> {
        let mut values = Vec::with_capacity(6);

        values.extend([
            IndexValue::Acl {
                value: (&self.acls).into(),
                name: &self.name,
            },
            IndexValue::LogItem {
                prefix: None,
                sync_collection: SyncCollection::FileNode,
            },
            IndexValue::Quota {
                used: self.size() as u32,
            },
            IndexValue::Claim(name_claim(&self.name, self.parent_id)),
        ]);

        if let Some(file) = self.file() {
            values.extend([
                IndexValue::SearchIndex {
                    index: SearchIndex::File,
                    hash: FileContentKind::index_hash(
                        FileContentKind::detect(&self.name, file.media_type.as_deref()),
                        file.blob_hash.as_slice(),
                    ),
                },
                IndexValue::Blob {
                    value: file.blob_hash.clone(),
                    size: u64::from(file.size),
                },
            ]);
        }

        values.into_iter()
    }

    fn metadata_kinds(&self) -> MetadataKinds {
        FileNode::metadata_kinds(self)
    }
}

impl IndexableObject for &ArchivedFileNode {
    fn index_values(&self) -> impl Iterator<Item = IndexValue<'_>> {
        let mut values = Vec::with_capacity(6);

        values.extend([
            IndexValue::Acl {
                value: self
                    .acls
                    .iter()
                    .map(AclGrant::from)
                    .collect::<Vec<_>>()
                    .into(),
                name: self.name.as_str(),
            },
            IndexValue::LogItem {
                prefix: None,
                sync_collection: SyncCollection::FileNode,
            },
            IndexValue::Quota {
                used: self.size() as u32,
            },
            IndexValue::Claim(name_claim(&self.name, self.parent_id.to_native())),
        ]);

        if let Some(file) = self.file() {
            values.extend([
                IndexValue::SearchIndex {
                    index: SearchIndex::File,
                    hash: FileContentKind::index_hash(
                        FileContentKind::detect(&self.name, file.media_type.as_deref()),
                        file.blob_hash.0.as_slice(),
                    ),
                },
                IndexValue::Blob {
                    value: (&file.blob_hash).into(),
                    size: u64::from(file.size.to_native()),
                },
            ]);
        }

        values.into_iter()
    }

    fn metadata_kinds(&self) -> MetadataKinds {
        ArchivedFileNode::metadata_kinds(self)
    }
}

pub(super) struct RemovedNode<'x> {
    pub node: Archive<&'x ArchivedFileNode>,
    pub released: Option<&'x UniqueClaim>,
}

impl CurrentObject for RemovedNode<'_> {
    fn assert(&self, batch: &mut BatchBuilder) {
        self.node.assert(batch);
    }

    fn index_values(&self) -> impl Iterator<Item = IndexValue<'_>> {
        self.node.index_values().filter(
            |value| !matches!(value, IndexValue::Claim(claim) if self.released == Some(claim)),
        )
    }

    fn clear(&self, batch: &mut BatchBuilder) {
        self.node.clear(batch);
    }
}

impl IndexableAndSerializableObject for FileNode {
    fn is_versioned() -> bool {
        true
    }

    fn set_pending_id(&mut self, document_id: u32) -> trc::Result<()> {
        self.parent_id = document_id + 1;
        self.etag = self.compute_etag();
        Ok(())
    }

    fn size_hint(&self) -> usize {
        self.size() - self.file().map_or(0, |file| file.size as usize)
    }
}

impl FileNode {
    pub fn size(&self) -> usize {
        self.name.len()
            + match &self.content {
                FileNodeContent::Directory => 0,
                FileNodeContent::File(file) => {
                    file.size as usize + file.media_type.as_ref().map_or(0, |t| t.len())
                }
                FileNodeContent::Symlink(target) => target.len(),
            }
            + std::mem::size_of::<FileNode>()
    }

    pub fn cached_size(resource: &GroupwareResourceRef<'_>) -> usize {
        std::mem::size_of::<FileNode>()
            + resource.container_name().map_or(0, str::len)
            + resource.size().unwrap_or_default() as usize
    }
}

impl ArchivedFileNode {
    pub fn size(&self) -> usize {
        self.name.len()
            + match &self.content {
                ArchivedFileNodeContent::Directory => 0,
                ArchivedFileNodeContent::File(file) => {
                    file.size.to_native() as usize + file.media_type.as_ref().map_or(0, |t| t.len())
                }
                ArchivedFileNodeContent::Symlink(target) => target.len(),
            }
            + std::mem::size_of::<FileNode>()
    }
}

impl ArchiveCompression for FileNode {
    const COMPRESSION: Compression = Compression::None;
}

impl SerializableObject for FileNode {
    fn serialize_into(self, batch: &mut BatchBuilder, pending_id: Option<Slot>) -> trc::Result<()> {
        let mut node = self;
        node.etag = node.compute_etag();
        let etag = node.etag;
        serialize_object(node, batch, pending_id)?;
        if pending_id.is_none() {
            batch.set_archive_hash(Some(etag));
        }
        Ok(())
    }
}

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../../stalwart-tests/unit/groupware/src/file/index/tests.rs"]
mod tests;
