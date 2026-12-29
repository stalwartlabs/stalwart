/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::{FileReject, FileTree, NodeMoves, NodeRef, parents::MAX_ANCESTOR_WALK};
use crate::{
    file::{ArchivedFileNode, FileNode},
    removal::ContainerRemoval,
};
use common::{
    DavResourcePath,
    storage::{batch::MAX_BATCH_DOCUMENTS, parent_ref::ParentRef},
};
use std::{cmp::Reverse, mem};
use store::{
    ahash::{AHashMap, AHashSet},
    write::{Archive, ArchiveBytes, BatchBuilder},
};
use trc::AddContext;
use types::{collection::Collection, id::Id};

pub struct DestroyGroup {
    id: Id,
    ids: Vec<u32>,
    path: Option<String>,
    is_named_by_place: bool,
}

#[must_use = "nothing may be written if a node is no longer where the request named it"]
pub struct ExecutedDestroys {
    pub destroyed: Vec<Id>,
    is_outdated: bool,
}

#[derive(Default)]
struct PlannedSubtree<'x> {
    ids: Vec<u32>,
    path: Option<DavResourcePath<'x>>,
}

#[derive(Default)]
struct PlannedDestroys<'x> {
    subtrees: AHashMap<u32, PlannedSubtree<'x>>,
    rejected: AHashMap<u32, FileReject>,
}

impl ExecutedDestroys {
    pub fn assert_in_place(&self) -> trc::Result<()> {
        if self.is_outdated {
            Err(Self::outdated())
        } else {
            Ok(())
        }
    }

    fn outdated() -> trc::Error {
        trc::StoreEvent::AssertValueFailed
            .into_err()
            .details("The file node was moved or renamed by another session")
            .caused_by(trc::location!())
    }
}

impl<'x> FileTree<'x> {
    pub fn plan_destroys(
        &mut self,
        ids: &[Id],
        moves: &mut NodeMoves,
    ) -> (Vec<DestroyGroup>, Vec<(Id, FileReject)>) {
        let mut failed = Vec::new();
        let mut requested = AHashMap::with_capacity(ids.len());
        for &id in ids {
            let document_id = id.document_id();
            if self.resources.resources.find_any(document_id).is_some()
                && self.is_visible(document_id)
            {
                requested.insert(document_id, id);
            } else {
                failed.push((id, FileReject::NotFound));
            }
        }

        if moves.is_last_plan() {
            moves.keep_left_folders(&requested, |id| self.stored_parent(id));
        }
        let PlannedDestroys {
            mut subtrees,
            mut rejected,
        } = if self.options.remove_children {
            self.plan_subtrees(&requested, moves)
        } else {
            self.plan_nodes(&requested, moves)
        };

        let mut roots = requested
            .into_iter()
            .filter_map(|(document_id, id)| match rejected.remove(&document_id) {
                Some(reject) => {
                    failed.push((id, reject));
                    None
                }
                None => Some((document_id, id)),
            })
            .collect::<Vec<_>>();
        roots.sort_by_cached_key(|(document_id, _)| self.depth_of(ParentRef::Node(*document_id)));
        let mut groups = Vec::with_capacity(roots.len());
        for (document_id, id) in roots {
            self.requested.insert(document_id);
            if self.destroyed.contains(&document_id) {
                continue;
            }
            let PlannedSubtree { ids, path } = subtrees.remove(&document_id).unwrap_or_default();
            self.mark_destroyed(&ids);
            self.vacate(document_id);
            groups.push(DestroyGroup {
                id,
                path: path.and_then(|path| self.href_of(path)),
                ids,
                is_named_by_place: false,
            });
        }

        (groups, failed)
    }

    fn plan_subtrees(
        &self,
        requested: &AHashMap<u32, Id>,
        moves: &mut NodeMoves,
    ) -> PlannedDestroys<'x> {
        let mut planned = PlannedDestroys::default();
        let mut order = requested
            .keys()
            .map(|&document_id| (self.depth_of(ParentRef::Node(document_id)), document_id))
            .collect::<Vec<_>>();
        order.sort_unstable();
        let mut covered = AHashSet::new();
        for (_, document_id) in order {
            if covered.contains(&document_id) {
                continue;
            }
            let path = self.resources.any_resource_path_by_id(document_id);
            let nodes = self.nodes_below(document_id, path);
            if let Err(reject) = self.validate_destroy(&nodes) {
                planned.rejected.insert(document_id, reject);
                continue;
            } else if moves.is_kept(document_id) {
                planned
                    .rejected
                    .insert(document_id, FileReject::HasChildren);
                continue;
            }
            let mut moved_out = AHashSet::new();
            for &(id, _) in nodes.iter().rev() {
                if id != document_id
                    && !moved_out.contains(&id)
                    && moves.leaves(id, document_id, |id| self.stored_parent(id))
                {
                    moved_out.extend(self.subtree_nodes(id).into_iter().map(|(id, _)| id));
                }
            }
            let ids = nodes
                .into_iter()
                .map(|(id, _)| id)
                .filter(|id| !moved_out.contains(id))
                .collect::<Vec<_>>();
            covered.extend(ids.iter().copied());
            planned
                .subtrees
                .insert(document_id, PlannedSubtree { ids, path });
        }
        planned
    }

    fn plan_nodes(
        &self,
        requested: &AHashMap<u32, Id>,
        moves: &mut NodeMoves,
    ) -> PlannedDestroys<'x> {
        let mut planned = PlannedDestroys::default();
        for &document_id in requested.keys() {
            match self.validate_destroy(&[(document_id, self.stored_parent(document_id))]) {
                Ok(()) if moves.is_kept(document_id) => {
                    planned
                        .rejected
                        .insert(document_id, FileReject::HasChildren);
                }
                Ok(()) => {
                    planned.subtrees.insert(
                        document_id,
                        PlannedSubtree {
                            ids: vec![document_id],
                            path: self.resources.any_resource_path_by_id(document_id),
                        },
                    );
                }
                Err(reject) => {
                    planned.rejected.insert(document_id, reject);
                }
            }
        }

        let children = requested
            .keys()
            .filter_map(|&document_id| {
                let children = self.children_of(document_id).collect::<Vec<_>>();
                (!children.is_empty()).then_some((document_id, children))
            })
            .collect::<Vec<_>>();
        loop {
            let mut changed = false;
            for (document_id, children) in &children {
                if !planned.rejected.contains_key(document_id)
                    && children.iter().any(|child| {
                        (!requested.contains_key(child)
                            && !moves.leaves(*child, *document_id, |id| self.stored_parent(id)))
                            || planned.rejected.contains_key(child)
                    })
                {
                    planned
                        .rejected
                        .insert(*document_id, FileReject::HasChildren);
                    changed = true;
                }
            }
            if !changed {
                return planned;
            }
        }
    }

    pub fn plan_destroy_at(&mut self, document_id: u32) -> Result<Vec<DestroyGroup>, FileReject> {
        let (mut groups, failed) =
            self.plan_destroys(&[document_id.into()], &mut NodeMoves::default());
        match failed.into_iter().next() {
            Some((_, reject)) => Err(reject),
            None => {
                for group in &mut groups {
                    group.is_named_by_place = true;
                }
                Ok(groups)
            }
        }
    }

    pub async fn execute_destroys(
        &mut self,
        groups: Vec<DestroyGroup>,
        batch: &mut BatchBuilder,
    ) -> trc::Result<ExecutedDestroys> {
        let mut destroyed = Vec::with_capacity(groups.len());
        let mut is_outdated = false;
        let replaced = mem::take(&mut self.replaced);
        let resources = self.resources;
        let cleanup = self
            .server
            .preload_container_cleanup(
                self.changed_by,
                self.account_id,
                Collection::FileNode,
                &groups
                    .iter()
                    .chain(&replaced)
                    .flat_map(|group| group.ids.iter().copied())
                    .filter(|&document_id| {
                        resources
                            .resources
                            .find_any(document_id)
                            .is_some_and(|resource| !resource.metadata_kinds().is_empty())
                    })
                    .collect(),
            )
            .await
            .caused_by(trc::location!())?;
        let removal = ContainerRemoval::new(self.server, self.changed_by, self.account_id)
            .with_cleanup(&cleanup)
            .in_bulk(self.options.bulk_commits);
        let mut groups = groups.into_iter().rev().chain(replaced).peekable();
        let mut together = Vec::new();
        while let Some(first) = groups.next() {
            let mut nodes = first.ids.len();
            together.push(first);
            while let Some(group) =
                groups.next_if(|group| nodes + group.ids.len() <= MAX_BATCH_DOCUMENTS)
            {
                nodes += group.ids.len();
                together.push(group);
            }
            let mut document_ids = Vec::with_capacity(nodes);
            document_ids.extend(together.iter().flat_map(|group| group.ids.iter().copied()));
            let mut archives = FileNode::read_many(self.server, self.account_id, document_ids)
                .await
                .caused_by(trc::location!())?;
            let mut shared =
                (together.len() > 1).then(|| archives.drain(..).collect::<AHashMap<_, _>>());
            for group in together.drain(..) {
                let root_id = group.id.document_id();
                let mut files = match &mut shared {
                    Some(shared) => group
                        .ids
                        .iter()
                        .filter_map(|id| shared.remove_entry(id))
                        .collect(),
                    None => mem::take(&mut archives),
                };
                is_outdated |= group.is_named_by_place && !self.is_in_place(root_id, &files)?;
                let moved_out = self.moved_out(root_id, &files)?;
                if !moved_out.is_empty() {
                    files.retain(|(id, _)| !moved_out.contains(id));
                    self.destroyed.retain(|id| !moved_out.contains(id));
                }
                files.sort_by_cached_key(|(id, _)| {
                    (Reverse(self.depth_of(ParentRef::Node(*id))), *id)
                });
                destroyed.extend(
                    group
                        .ids
                        .into_iter()
                        .filter(|id| *id != root_id && !moved_out.contains(id))
                        .map(Id::from),
                );
                destroyed.push(group.id);
                removal
                    .remove_files(
                        files,
                        group.path,
                        self.released_claim(root_id).as_ref(),
                        batch,
                    )
                    .await
                    .caused_by(trc::location!())?;
            }
        }
        Ok(ExecutedDestroys {
            destroyed,
            is_outdated,
        })
    }

    fn is_in_place(
        &self,
        document_id: u32,
        files: &[(u32, Archive<ArchiveBytes>)],
    ) -> trc::Result<bool> {
        let Some((_, archive)) = files.iter().find(|(id, _)| *id == document_id) else {
            return Ok(true);
        };
        let node = archive
            .unarchive::<FileNode>()
            .caused_by(trc::location!())?;
        Ok(self.is_placed_as(document_id, node))
    }

    pub fn assert_in_place(&self, document_id: u32, node: &ArchivedFileNode) -> trc::Result<()> {
        if self.is_placed_as(document_id, node) {
            Ok(())
        } else {
            Err(ExecutedDestroys::outdated())
        }
    }

    fn is_placed_as(&self, document_id: u32, node: &ArchivedFileNode) -> bool {
        self.resources
            .resources
            .find_any(document_id)
            .is_some_and(|resource| {
                resource.parent_id() == node.parent_id.to_native().checked_sub(1)
                    && resource.container_name() == Some(node.name.as_str())
            })
    }

    fn moved_out(
        &self,
        root_id: u32,
        files: &[(u32, Archive<ArchiveBytes>)],
    ) -> trc::Result<AHashSet<u32>> {
        let mut moved = AHashMap::new();
        for (document_id, archive) in files {
            let parent_id = archive
                .unarchive::<FileNode>()
                .caused_by(trc::location!())?
                .parent_id
                .to_native()
                .checked_sub(1);
            if parent_id != self.stored_parent(*document_id) && *document_id != root_id {
                moved.insert(*document_id, parent_id);
            }
        }
        Ok(if moved.is_empty() {
            AHashSet::new()
        } else {
            files
                .iter()
                .map(|(document_id, _)| *document_id)
                .filter(|document_id| self.is_moved_out(*document_id, &moved))
                .collect()
        })
    }

    fn is_moved_out(&self, document_id: u32, moved: &AHashMap<u32, Option<u32>>) -> bool {
        let mut current = document_id;
        for _ in 0..MAX_ANCESTOR_WALK {
            if self.requested.contains(&current) {
                return false;
            }
            let moved_to = moved.get(&current).copied();
            let parent_id = moved_to.unwrap_or_else(|| {
                self.parent_of(NodeRef::Node(current))
                    .and_then(|parent| match parent {
                        NodeRef::Node(parent_id) => Some(parent_id),
                        NodeRef::Pending(_) => None,
                    })
            });
            match parent_id {
                Some(parent_id) if self.destroyed.contains(&parent_id) => current = parent_id,
                _ => return moved_to.is_some(),
            }
        }
        false
    }

    fn validate_destroy(&self, nodes: &[(u32, Option<u32>)]) -> Result<(), FileReject> {
        if self.may_destroy(nodes) {
            self.validate_unprotected(nodes)
        } else {
            Err(FileReject::NotPermitted)
        }
    }

    pub fn overwrite(&mut self, holder_id: u32, claimant: NodeRef) -> Result<(), FileReject> {
        self.replace(holder_id, claimant, None)
    }

    pub(super) fn replace(
        &mut self,
        holder_id: u32,
        claimant: NodeRef,
        path: Option<String>,
    ) -> Result<(), FileReject> {
        let Some(holder) = self.resources.resources.find_any(holder_id) else {
            return Err(FileReject::Exists(NodeRef::Node(holder_id)));
        };
        let mut nodes = self.subtree_nodes(holder_id);
        if nodes
            .iter()
            .any(|(id, _)| self.relocating.contains(id) && NodeRef::Node(*id) != claimant)
        {
            return Err(FileReject::Exists(NodeRef::Node(holder_id)));
        } else if self
            .ancestors(Some(claimant))
            .any(|node| node == NodeRef::Node(holder_id))
        {
            return Err(FileReject::ReplacesSource);
        }
        nodes.retain(|(id, _)| !self.destroyed.contains(id));
        self.validate_unprotected(&nodes)?;
        if !self.may_delete(holder_id) {
            return Err(FileReject::NotPermitted);
        }
        if nodes
            .iter()
            .any(|(id, _)| self.touched.contains(id) || self.retained.contains(id))
        {
            return Err(FileReject::ReplacesModified(holder_id));
        }
        if nodes.len() > 1 {
            if !self.options.remove_children {
                return Err(FileReject::HasChildren);
            } else if !self.may_destroy(&nodes) {
                return Err(FileReject::NotPermitted);
            }
        }
        let ids = nodes.into_iter().map(|(id, _)| id).collect::<Vec<_>>();
        if let Some(name) = holder.container_name() {
            self.forget_name(
                NodeRef::Node(holder_id),
                holder.parent_id().map_or(ParentRef::ROOT, ParentRef::Node),
                name,
            );
        }
        self.mark_destroyed(&ids);
        self.vacate(holder_id);
        self.replaced.push(DestroyGroup {
            id: Id::from(holder_id),
            path,
            ids,
            is_named_by_place: true,
        });
        Ok(())
    }

    fn mark_destroyed(&mut self, ids: &[u32]) {
        for &id in ids {
            if !self.destroyed.insert(id) {
                continue;
            }
            if self.resources.container_resource_by_id(id).is_some() {
                self.destroyed_counts.folders += 1;
            } else {
                self.destroyed_counts.files += 1;
            }
            if let Some(resource) = self.resources.resources.find_any(id) {
                self.release_disk_quota(FileNode::cached_size(&resource) as u64);
            }
        }
    }
}
