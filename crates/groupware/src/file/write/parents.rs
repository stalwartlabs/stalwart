/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::{FileReject, FileTree, NodeRef};
use common::{
    DavResourcePath,
    storage::{
        dav::{FILE_KIND_SYMLINK, MAX_FILE_NODE_DEPTH},
        parent_ref::ParentRef,
    },
};
use std::iter;
use store::{
    ahash::AHashSet,
    write::{BatchBuilder, Slot},
};
use types::collection::VanishedCollection;

pub(super) const MAX_ANCESTOR_WALK: usize = MAX_FILE_NODE_DEPTH * 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Placement {
    Ready,
    Deferred,
}

impl FileTree<'_> {
    pub fn validate_placement(
        &mut self,
        document_id: Option<u32>,
        parent: ParentRef,
        moved: bool,
        unprocessed: Option<&AHashSet<NodeRef>>,
    ) -> Result<Placement, FileReject> {
        match parent {
            ParentRef::Root => {
                if !self.is_owner() && moved {
                    return Err(FileReject::RootNotAllowed);
                }
            }
            ParentRef::Pending(slot) => {
                if !self.accepted_folders.contains(&slot) {
                    return match unprocessed {
                        Some(unprocessed) if unprocessed.contains(&NodeRef::Pending(slot)) => {
                            Ok(Placement::Deferred)
                        }
                        _ => Err(FileReject::ParentNotFound),
                    };
                }
            }
            ParentRef::Node(parent_id) => {
                if self.destroyed.contains(&parent_id) {
                    return Err(FileReject::ParentDestroyed);
                }
                self.validate_parent(parent)?;
            }
        }
        if !moved || parent.is_root() {
            return Ok(Placement::Ready);
        }
        if let Some(document_id) = document_id
            && self.is_ancestor_or_self(document_id, parent)
        {
            return Err(FileReject::ParentCycle);
        }
        let height = document_id.map_or(1, |id| self.subtree_height(id));
        if self.depth_of(parent) + height > MAX_FILE_NODE_DEPTH {
            return Err(FileReject::TooDeep);
        }
        Ok(Placement::Ready)
    }

    pub fn validate_parent(&self, parent: ParentRef) -> Result<(), FileReject> {
        match parent {
            ParentRef::Node(parent_id)
                if !self.is_visible(parent_id)
                    || self.resources.container_resource_by_id(parent_id).is_none() =>
            {
                Err(FileReject::ParentNotFound)
            }
            _ => Ok(()),
        }
    }

    pub fn validate_move(&self, document_id: u32, to: ParentRef) -> Result<(), FileReject> {
        if self.is_owner() {
            return Ok(());
        }
        self.validate_parent(to)?;
        if !self.can_add_to(to) {
            Err(FileReject::MoveNotAllowed)
        } else if self.moves_unreadable(document_id) {
            Err(FileReject::NotPermitted)
        } else {
            Ok(())
        }
    }

    pub fn stage_create(&mut self, slot: Slot, parent: ParentRef) {
        self.parents.insert(NodeRef::Pending(slot), parent);
    }

    pub fn discard_create(&mut self, slot: Slot) {
        self.parents.remove(&NodeRef::Pending(slot));
    }

    pub fn stage_move(&mut self, document_id: u32, parent: ParentRef) {
        self.parents.insert(NodeRef::Node(document_id), parent);
    }

    pub fn unstage_move(&mut self, document_id: u32) {
        if !self.touched.contains(&document_id) {
            self.parents.remove(&NodeRef::Node(document_id));
        }
    }

    pub fn register_created(&mut self, slot: Slot, parent: ParentRef, is_folder: bool) {
        self.created += 1;
        if is_folder {
            self.accepted_folders.insert(slot);
        }
        if let ParentRef::Node(parent_id) = parent {
            self.retained.insert(parent_id);
        }
    }

    pub fn register_updated(&mut self, document_id: u32, moved_to: Option<ParentRef>) {
        self.touched.insert(document_id);
        if let Some(parent) = moved_to {
            self.parents.insert(NodeRef::Node(document_id), parent);
            if let ParentRef::Node(parent_id) = parent {
                self.retained.insert(parent_id);
            }
        }
    }

    pub fn register_metadata(&mut self, document_id: u32) {
        self.retained.insert(document_id);
    }

    pub fn log_vanished(&self, document_id: u32, batch: &mut BatchBuilder) {
        if let Some(href) = self.vanished_href(document_id) {
            batch
                .with_account_id(self.account_id)
                .log_vanished_item(VanishedCollection::FileNode, href);
        }
    }

    pub(super) fn vanished_href(&self, document_id: u32) -> Option<String> {
        self.resources
            .any_resource_path_by_id(document_id)
            .and_then(|path| self.href_of(path))
    }

    pub(super) fn href_of(&self, path: DavResourcePath<'_>) -> Option<String> {
        (path.resource.file_kind() != Some(FILE_KIND_SYMLINK))
            .then(|| self.resources.format_resource(path))
    }

    pub(super) fn stored_parent(&self, document_id: u32) -> Option<u32> {
        self.resources
            .resources
            .find_any(document_id)
            .and_then(|resource| resource.parent_id())
    }

    pub(super) fn parent_of(&self, node: NodeRef) -> Option<NodeRef> {
        match self.parents.get(&node) {
            Some(parent) => NodeRef::from_parent(*parent),
            None => match node {
                NodeRef::Node(document_id) => self.stored_parent(document_id).map(NodeRef::Node),
                NodeRef::Pending(_) => None,
            },
        }
    }

    pub(super) fn ancestors(&self, start: Option<NodeRef>) -> impl Iterator<Item = NodeRef> + '_ {
        iter::successors(start, |node| self.parent_of(*node)).take(MAX_ANCESTOR_WALK)
    }

    pub(super) fn depth_of(&self, parent: ParentRef) -> usize {
        self.ancestors(NodeRef::from_parent(parent)).count()
    }

    pub(super) fn is_ancestor_or_self(&self, ancestor: u32, parent: ParentRef) -> bool {
        self.ancestors(NodeRef::from_parent(parent))
            .any(|node| node == NodeRef::Node(ancestor))
    }

    fn moves_unreadable(&self, document_id: u32) -> bool {
        let Some(access) = &self.access else {
            return false;
        };
        let root = NodeRef::Node(document_id);
        let is_hidden_inside = |id: u32| {
            !access.readable.contains(id)
                && !self.destroyed.contains(&id)
                && self
                    .ancestors(Some(NodeRef::Node(id)))
                    .any(|node| node == root)
        };
        let stored = match self.resources.any_resource_path_by_id(document_id) {
            Some(path) => self
                .resources
                .subtree(path.path())
                .any(|resource| is_hidden_inside(resource.document_id())),
            None => is_hidden_inside(document_id),
        };
        stored
            || self.shadowed.iter().any(|&id| is_hidden_inside(id))
            || self.parents.keys().any(|node| match node {
                NodeRef::Node(id) => is_hidden_inside(*id),
                NodeRef::Pending(_) => false,
            })
    }

    pub(super) fn subtree_nodes(&self, document_id: u32) -> Vec<(u32, Option<u32>)> {
        self.nodes_below(
            document_id,
            self.resources.any_resource_path_by_id(document_id),
        )
    }

    pub(super) fn nodes_below(
        &self,
        document_id: u32,
        path: Option<DavResourcePath<'_>>,
    ) -> Vec<(u32, Option<u32>)> {
        if !self.shadowed.is_empty() {
            return self.nodes_inside(document_id);
        }
        match path {
            Some(path) => {
                let mut nodes = self
                    .resources
                    .subtree(path.path())
                    .map(|resource| {
                        (
                            resource.hierarchy_seq(),
                            resource.document_id(),
                            resource.parent_id(),
                        )
                    })
                    .collect::<Vec<_>>();
                nodes.sort_unstable_by(|a, b| b.cmp(a));
                nodes.dedup_by_key(|(_, id, _)| *id);
                nodes
                    .into_iter()
                    .map(|(_, id, parent_id)| (id, parent_id))
                    .collect()
            }
            None => vec![(document_id, self.stored_parent(document_id))],
        }
    }

    fn nodes_inside(&self, document_id: u32) -> Vec<(u32, Option<u32>)> {
        let path = self.resources.file_path(document_id).unwrap_or_default();
        let mut nodes = iter::once(document_id)
            .chain(
                self.resources
                    .subtree_of(document_id, &path)
                    .map(|resource| resource.document_id()),
            )
            .chain(
                self.shadowed
                    .iter()
                    .copied()
                    .filter(|&id| self.resources.is_file_inside(id, document_id)),
            )
            .map(|id| (self.resources.stored_ancestors(id).count(), id))
            .collect::<Vec<_>>();
        nodes.sort_unstable_by(|a, b| b.cmp(a));
        nodes.dedup();
        nodes
            .into_iter()
            .map(|(_, id)| (id, self.stored_parent(id)))
            .collect()
    }

    pub(super) fn children_of(&self, document_id: u32) -> impl Iterator<Item = u32> {
        self.resources.children_ids(document_id).chain(
            self.shadowed
                .iter()
                .copied()
                .filter(move |&id| self.stored_parent(id) == Some(document_id)),
        )
    }

    fn subtree_height(&mut self, document_id: u32) -> usize {
        if self
            .resources
            .container_resource_by_id(document_id)
            .is_none()
        {
            return 1;
        }
        let target = NodeRef::Node(document_id);
        let nodes = self
            .parents
            .keys()
            .copied()
            .filter(|node| *node != target)
            .collect::<Vec<_>>();
        let mut height = self.cached_height(document_id);
        for node in nodes {
            let distance = self
                .ancestors(self.parent_of(node))
                .position(|ancestor| ancestor == target);
            if let Some(distance) = distance {
                let node_height = match node {
                    NodeRef::Node(id) => self.cached_height(id),
                    NodeRef::Pending(_) => 1,
                };
                height = height.max(distance + 1 + node_height);
            }
        }
        height
    }

    fn cached_height(&mut self, document_id: u32) -> usize {
        if let Some(height) = self.cached_heights.get(&document_id) {
            return *height;
        }
        let depth = |path: &str| path.bytes().filter(|byte| *byte == b'/').count();
        let height = match self.resources.any_resource_path_by_id(document_id) {
            _ if !self.shadowed.is_empty() => {
                let level = |id: u32| self.resources.stored_ancestors(id).count();
                self.nodes_inside(document_id)
                    .first()
                    .map_or(1, |(deepest, _)| level(*deepest) - level(document_id) + 1)
            }
            Some(root) if root.is_container() => {
                let base = depth(root.path());
                self.resources
                    .subtree_of(document_id, root.path())
                    .map(|resource| depth(resource.path()) - base + 1)
                    .max()
                    .unwrap_or(1)
            }
            _ => 1,
        };
        self.cached_heights.insert(document_id, height);
        height
    }
}
