/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::{FileReject, FileTree, quota::ObjectCounts};
use crate::file::FileNode;
use common::{
    DavResourcePath, Server,
    storage::{batch::MAX_BATCH_DOCUMENTS, chunk::ArchiveChunk, parent_ref::ParentRef},
};
use store::{
    ahash::AHashMap,
    write::{Slot, SlotRange},
};
use trc::AddContext;
use types::collection::Collection;

pub struct CopiedTree<'x> {
    account_id: u32,
    nodes: Vec<DavResourcePath<'x>>,
}

pub struct CopyTarget {
    pub slot: Slot,
    pub parent: ParentRef,
}

impl<'x> CopiedTree<'x> {
    pub fn new(account_id: u32, mut nodes: Vec<DavResourcePath<'x>>) -> Self {
        nodes.sort_unstable_by_key(DavResourcePath::hierarchy_seq);
        CopiedTree { account_id, nodes }
    }

    #[inline(always)]
    pub fn nodes(&self) -> &[DavResourcePath<'x>] {
        &self.nodes
    }

    pub fn chunks(&self) -> impl Iterator<Item = &[DavResourcePath<'x>]> {
        self.nodes.chunks(MAX_BATCH_DOCUMENTS)
    }

    pub fn size(&self) -> u64 {
        self.nodes
            .iter()
            .map(|node| FileNode::cached_size(&node.resource) as u64)
            .sum()
    }

    pub fn place(
        &self,
        tree: &mut FileTree<'_>,
        slots: &SlotRange,
        parent: ParentRef,
    ) -> Result<Vec<CopyTarget>, FileReject> {
        tree.validate_quota_of(self.counts())?;
        Ok(tree.place_copies(&self.nodes, slots, parent))
    }

    fn counts(&self) -> ObjectCounts {
        let folders = self.nodes.iter().filter(|node| node.is_container()).count();
        ObjectCounts {
            files: self.nodes.len() - folders,
            folders,
        }
    }

    pub async fn read(
        &self,
        server: &Server,
        chunk: &[DavResourcePath<'_>],
    ) -> trc::Result<ArchiveChunk> {
        let mut document_ids = chunk
            .iter()
            .map(DavResourcePath::document_id)
            .collect::<Vec<_>>();
        document_ids.sort_unstable();
        document_ids.dedup();
        server
            .archive_chunk(self.account_id, Collection::FileNode, &document_ids, None)
            .await
            .caused_by(trc::location!())
    }
}

impl FileTree<'_> {
    fn place_copies(
        &mut self,
        nodes: &[DavResourcePath<'_>],
        slots: &SlotRange,
        parent: ParentRef,
    ) -> Vec<CopyTarget> {
        let mut folders = AHashMap::new();
        let mut targets = Vec::with_capacity(nodes.len());
        for (node, slot) in nodes.iter().zip(slots.iter()) {
            let is_folder = node.is_container();
            let parent = node
                .parent_id()
                .and_then(|parent_id| folders.get(&parent_id).copied())
                .map_or(parent, ParentRef::Pending);
            self.register_created(slot, parent, is_folder);
            if is_folder {
                folders.insert(node.document_id(), slot);
            }
            targets.push(CopyTarget { slot, parent });
        }
        targets
    }
}

impl FileNode {
    pub fn become_copy(&mut self, parent: ParentRef) {
        self.acls.clear();
        self.unsubscribed.clear();
        self.set_role(None);
        self.parent_id = parent.as_stored();
    }
}
