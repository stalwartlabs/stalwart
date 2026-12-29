/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::{FileTree, NodeRef};
use common::GroupwareResourceRef;
use std::mem;
use store::{ahash::AHashSet, write::BatchBuilder};
use types::{acl::AclGrant, collection::SyncCollection};

impl FileTree<'_> {
    pub fn register_shares(&mut self, node: NodeRef, grants: &[AclGrant]) {
        let resource = match node {
            NodeRef::Node(document_id) => self.resources.resources.find_any(document_id),
            NodeRef::Pending(_) => None,
        };
        let current = resource
            .as_ref()
            .map(|resource| resource.acls())
            .unwrap_or_default();
        if !grants.names_all_of(current) || !current.names_all_of(grants) {
            self.reshared.push(node);
        }
    }

    pub fn relist_subtree(&mut self, document_id: u32) {
        self.relisted.push(document_id);
    }

    pub fn log_relisted(&mut self, batch: &mut BatchBuilder) {
        let mut below = AHashSet::new();
        for document_id in mem::take(&mut self.relisted) {
            below.extend(
                self.subtree_nodes(document_id)
                    .into_iter()
                    .map(|(id, _)| id)
                    .filter(|id| *id != document_id),
            );
        }
        let mut above = AHashSet::new();
        for node in mem::take(&mut self.reshared) {
            above.extend(self.folders_above(node));
        }
        if self.destroyed_counts.folders > 0 || self.has_moved_folder() {
            self.collect_displaced(&below, &mut above);
        }
        let is_unlogged = |id: &u32| !self.destroyed.contains(id) && !self.touched.contains(id);
        below.retain(is_unlogged);
        above.retain(|id| is_unlogged(id) && !below.contains(id));
        if below.is_empty() && above.is_empty() {
            return;
        }
        self.batch_of(batch);
        for document_id in below {
            batch
                .with_document(document_id)
                .log_item_update(SyncCollection::FileNode, None);
        }
        for document_id in above {
            batch
                .with_document(document_id)
                .log_container_update(SyncCollection::FileNode);
        }
    }

    fn collect_displaced(&self, below_relisted: &AHashSet<u32>, nodes: &mut AHashSet<u32>) {
        for shared in self
            .resources
            .resources_with_acls()
            .filter(GroupwareResourceRef::is_container)
        {
            let document_id = shared.document_id();
            if self.destroyed.contains(&document_id) {
                nodes.extend(self.resources.stored_ancestors(document_id));
            } else if below_relisted.contains(&document_id)
                || self.parents.contains_key(&NodeRef::Node(document_id))
            {
                let before = self
                    .resources
                    .stored_ancestors(document_id)
                    .collect::<Vec<_>>();
                let after = self
                    .folders_above(NodeRef::Node(document_id))
                    .collect::<Vec<_>>();
                nodes.extend(before.iter().filter(|id| !after.contains(id)));
                nodes.extend(after.iter().filter(|id| !before.contains(id)));
            }
        }
    }

    fn folders_above(&self, node: NodeRef) -> impl Iterator<Item = u32> {
        self.ancestors(self.parent_of(node))
            .filter_map(|ancestor| match ancestor {
                NodeRef::Node(document_id) => Some(document_id),
                NodeRef::Pending(_) => None,
            })
    }

    fn has_moved_folder(&self) -> bool {
        self.parents.keys().any(|node| match node {
            NodeRef::Node(document_id) => self
                .resources
                .container_resource_by_id(*document_id)
                .is_some(),
            NodeRef::Pending(_) => false,
        })
    }
}

trait Grantees {
    fn names_all_of(&self, other: &Self) -> bool;
}

impl Grantees for [AclGrant] {
    fn names_all_of(&self, other: &Self) -> bool {
        other
            .iter()
            .filter(|grant| !grant.grants.is_empty())
            .all(|grant| {
                self.iter().any(|current| {
                    current.account_id == grant.account_id && !current.grants.is_empty()
                })
            })
    }
}
