/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::{FileTree, NodeRef, parents::MAX_ANCESTOR_WALK};
use common::storage::parent_ref::ParentRef;
use std::{cmp::Reverse, collections::hash_map::Entry, iter};
use store::ahash::{AHashMap, AHashSet};
use types::id::Id;

const MAX_PLANS: usize = 8;

#[derive(Debug, Default)]
pub struct NodeMoves {
    targets: AHashMap<u32, Option<ParentRef>>,
    leaving: AHashMap<(u32, u32), bool>,
    walked: Vec<u32>,
    kept: AHashSet<u32>,
    failed_plans: usize,
}

impl NodeMoves {
    pub fn new(targets: AHashMap<u32, Option<ParentRef>>) -> Self {
        NodeMoves {
            targets,
            ..Default::default()
        }
    }

    pub fn keep(&mut self, blocked: AHashSet<u32>) -> bool {
        self.kept.extend(blocked);
        self.failed_plans += 1;
        self.failed_plans < MAX_PLANS
    }

    pub(super) fn is_kept(&self, folder_id: u32) -> bool {
        self.kept.contains(&folder_id)
    }

    pub(super) fn is_last_plan(&self) -> bool {
        self.failed_plans + 1 == MAX_PLANS
    }

    pub(super) fn keep_left_folders(
        &mut self,
        requested: &AHashMap<u32, Id>,
        stored_parent: impl Fn(u32) -> Option<u32>,
    ) {
        let ancestors = |document_id| {
            iter::successors(stored_parent(document_id), |&id| stored_parent(id))
                .take(MAX_ANCESTOR_WALK)
        };
        let mut order = self
            .targets
            .keys()
            .map(|&document_id| (Reverse(ancestors(document_id).count()), document_id))
            .collect::<Vec<_>>();
        order.sort_unstable();
        for (_, document_id) in order {
            if requested.contains_key(&document_id) && !self.is_kept(document_id) {
                continue;
            }
            for folder_id in ancestors(document_id) {
                if requested.contains_key(&folder_id)
                    && !self.is_kept(folder_id)
                    && self.leaves(document_id, folder_id, &stored_parent)
                {
                    self.kept.insert(folder_id);
                }
            }
        }
    }

    pub(super) fn leaves(
        &mut self,
        document_id: u32,
        folder_id: u32,
        stored_parent: impl Fn(u32) -> Option<u32>,
    ) -> bool {
        if !self.targets.contains_key(&document_id) {
            return false;
        }
        self.walked.clear();
        let mut current = document_id;
        let is_leaving = loop {
            match self.leaving.entry((current, folder_id)) {
                Entry::Occupied(known) => break *known.get(),
                Entry::Vacant(unknown) => {
                    unknown.insert(true);
                }
            }
            self.walked.push(current);
            let Some(Some(ParentRef::Node(target))) = self.targets.get(&current) else {
                break true;
            };
            let mut next_move = None;
            let is_inside = iter::successors(Some(*target), |&id| stored_parent(id))
                .take(MAX_ANCESTOR_WALK)
                .any(|id| {
                    if id != folder_id && next_move.is_none() && self.targets.contains_key(&id) {
                        next_move = Some(id);
                    }
                    id == folder_id
                });
            match next_move {
                _ if !is_inside => break true,
                Some(moved_id) => current = moved_id,
                None => break false,
            }
        };
        if !is_leaving {
            self.leaving
                .extend(self.walked.iter().map(|&id| ((id, folder_id), false)));
        }
        is_leaving
    }
}

impl FileTree<'_> {
    pub fn blocked_destroys(&self, moves: &NodeMoves) -> AHashSet<u32> {
        if self.requested.is_empty() {
            return AHashSet::new();
        }
        moves
            .targets
            .keys()
            .filter(|document_id| !self.destroyed.contains(document_id))
            .flat_map(|&document_id| self.ancestors(self.parent_of(NodeRef::Node(document_id))))
            .filter_map(|ancestor| match ancestor {
                NodeRef::Node(folder_id) if self.requested.contains(&folder_id) => Some(folder_id),
                _ => None,
            })
            .collect()
    }
}

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../../../stalwart-tests/unit/groupware/src/file/write/moves/tests.rs"]
mod tests;
