/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::{FileName, FileReject, FileTree, NameConflict, NodeRef};
use crate::file::index::name_claim;
use common::storage::{dav::MAX_DAV_FILE_NAME_LEN, index::UniqueClaim, parent_ref::ParentRef};
use std::{borrow::Cow, collections::hash_map::Entry, fmt::Write};
use store::{
    ahash::{AHashMap, AHashSet},
    write::BatchBuilder,
};

const RENAME_ATTEMPTS: u32 = 10_000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Claim {
    Accepted { renamed: Option<String> },
    Deferred,
}

#[derive(Debug, Clone, Copy)]
pub struct NodeRename<'y> {
    pub document_id: u32,
    pub from: (ParentRef, &'y str),
    pub to: (ParentRef, &'y str),
}

#[derive(Debug, Clone, Copy)]
struct Occupied {
    holder: NodeRef,
    is_holder_visible: bool,
    has_hidden: bool,
    is_ambiguous: bool,
    is_unprocessed: bool,
}

impl<'x> FileTree<'x> {
    pub fn with_relocating(mut self, relocating: AHashSet<u32>) -> Self {
        self.relocating = relocating;
        self
    }

    pub fn holders_of<'y>(
        &'y mut self,
        parent: ParentRef,
        name: &str,
    ) -> impl Iterator<Item = NodeRef> + use<'x, 'y> {
        self.load_siblings(parent);
        self.known_holders(parent, self.fold(name).as_ref())
    }

    fn known_holders<'y>(
        &'y self,
        parent: ParentRef,
        key: &str,
    ) -> impl Iterator<Item = NodeRef> + use<'x, 'y> {
        let holder = self.siblings.get(&parent).and_then(|names| names.get(key));
        let homonyms = self.homonyms.get(&parent).and_then(|names| names.get(key));
        holder
            .into_iter()
            .chain(homonyms.into_iter().flatten())
            .copied()
    }

    fn occupied(
        &mut self,
        claimant: NodeRef,
        parent: ParentRef,
        name: &str,
        unprocessed: Option<&AHashSet<NodeRef>>,
    ) -> Option<Occupied> {
        self.load_siblings(parent);
        let mut occupied: Option<Occupied> = None;
        for holder in self
            .known_holders(parent, self.fold(name).as_ref())
            .filter(|holder| *holder != claimant)
        {
            let is_visible = match holder {
                NodeRef::Node(document_id) => self.is_visible(document_id),
                NodeRef::Pending(_) => true,
            };
            let is_unprocessed =
                unprocessed.is_some_and(|unprocessed| unprocessed.contains(&holder));
            match &mut occupied {
                None => {
                    occupied = Some(Occupied {
                        holder,
                        is_holder_visible: is_visible,
                        has_hidden: !is_visible,
                        is_ambiguous: false,
                        is_unprocessed,
                    });
                }
                Some(occupied) => {
                    if is_visible && !occupied.is_holder_visible {
                        occupied.holder = holder;
                        occupied.is_holder_visible = true;
                    }
                    occupied.has_hidden |= !is_visible;
                    occupied.is_ambiguous = true;
                    occupied.is_unprocessed |= is_unprocessed;
                }
            }
        }
        occupied
    }

    pub fn claim_name(
        &mut self,
        claimant: NodeRef,
        previous: Option<(ParentRef, &str)>,
        parent: ParentRef,
        name: &str,
        unprocessed: Option<&AHashSet<NodeRef>>,
    ) -> Result<Claim, FileReject> {
        let mut renamed = None;
        if let Some(occupied) = self.occupied(claimant, parent, name, unprocessed) {
            if occupied.is_unprocessed {
                return Ok(Claim::Deferred);
            }
            renamed = self.resolve_conflict(claimant, occupied, parent, name)?;
        }

        if let Some((previous_parent, previous_name)) = previous {
            self.load_siblings(previous_parent);
            self.forget_name(claimant, previous_parent, previous_name);
        }
        let key = self.fold(renamed.as_deref().unwrap_or(name)).into_owned();
        self.siblings
            .entry(parent)
            .or_default()
            .insert(Cow::Owned(key), claimant);
        Ok(Claim::Accepted { renamed })
    }

    fn resolve_conflict(
        &mut self,
        claimant: NodeRef,
        occupied: Occupied,
        parent: ParentRef,
        name: &str,
    ) -> Result<Option<String>, FileReject> {
        let taken = if occupied.is_holder_visible {
            FileReject::Exists(occupied.holder)
        } else {
            FileReject::NotPermitted
        };
        match (self.options.on_conflict, occupied.holder) {
            (NameConflict::Rename, _) => self.unique_name(parent, name).map(Some).ok_or(taken),
            (NameConflict::Replace, _) if occupied.has_hidden => Err(FileReject::NotPermitted),
            (NameConflict::Replace, NodeRef::Node(holder_id))
                if !occupied.is_ambiguous && !self.relocating.contains(&holder_id) =>
            {
                self.replace(holder_id, claimant, self.vanished_href(holder_id))
                    .map(|()| None)
            }
            (NameConflict::Reject | NameConflict::Replace, _) => Err(taken),
        }
    }

    pub fn claim_cycle<'y>(
        &mut self,
        renames: impl Iterator<Item = NodeRename<'y>> + Clone,
    ) -> bool {
        for rename in renames.clone() {
            self.load_siblings(rename.from.0);
            self.load_siblings(rename.to.0);
        }
        let moving = renames
            .clone()
            .map(|rename| rename.document_id)
            .collect::<AHashSet<_>>();
        let mut targets = AHashSet::with_capacity(moving.len());
        for rename in renames.clone() {
            let (parent, name) = rename.to;
            let key = self.fold(name);
            let is_free = self
                .known_holders(parent, key.as_ref())
                .all(|holder| matches!(holder, NodeRef::Node(id) if moving.contains(&id)));
            if !is_free || !targets.insert((parent, key)) {
                return false;
            }
        }
        for rename in renames.clone() {
            let (parent, name) = rename.from;
            self.forget_name(NodeRef::Node(rename.document_id), parent, name);
        }
        for rename in renames {
            let (parent, name) = rename.to;
            let key = self.fold(name).into_owned();
            self.siblings
                .entry(parent)
                .or_default()
                .insert(Cow::Owned(key), NodeRef::Node(rename.document_id));
        }
        true
    }

    pub fn release_name(
        &self,
        document_id: u32,
        parent: ParentRef,
        name: &str,
        batch: &mut BatchBuilder,
    ) {
        name_claim(name, parent.as_stored()).release_by(self.batch_of(batch), document_id);
    }

    pub fn release_vacated(&mut self, parent: ParentRef, name: &str, batch: &mut BatchBuilder) {
        if let Some(holder_id) = self.take_vacated(parent, name) {
            self.release_name(holder_id, parent, name, batch);
        }
    }

    pub fn take_vacated(&mut self, parent: ParentRef, name: &str) -> Option<u32> {
        let holders = self.vacated.get_mut(&parent)?;
        let position = holders.iter().position(|(vacated, _)| *vacated == name)?;
        let (_, holder_id) = holders.swap_remove(position);
        self.released.insert(holder_id);
        Some(holder_id)
    }

    pub(super) fn vacate(&mut self, document_id: u32) {
        if let Some(resource) = self.resources.resources.find_any(document_id)
            && let Some(name) = resource.container_name()
        {
            self.vacated
                .entry(
                    resource
                        .parent_id()
                        .map_or(ParentRef::Root, ParentRef::Node),
                )
                .or_default()
                .push((name, document_id));
        }
    }

    pub(super) fn released_claim(&self, document_id: u32) -> Option<UniqueClaim> {
        if !self.released.contains(&document_id) {
            return None;
        }
        let resource = self.resources.resources.find_any(document_id)?;
        Some(name_claim(
            resource.container_name()?,
            resource
                .parent_id()
                .map_or(ParentRef::Root, ParentRef::Node)
                .as_stored(),
        ))
    }

    pub(super) fn forget_name(&mut self, holder: NodeRef, parent: ParentRef, name: &str) {
        let key = FileName::new(name).fold(self.options.case_insensitive);
        let homonyms = self
            .homonyms
            .get_mut(&parent)
            .and_then(|names| names.get_mut(key.as_ref()));
        let Some(names) = self.siblings.get_mut(&parent) else {
            return;
        };
        match names.get_mut(key.as_ref()) {
            Some(current) if *current == holder => match homonyms.and_then(Vec::pop) {
                Some(next) => *current = next,
                None => {
                    names.remove(key.as_ref());
                }
            },
            Some(_) => {
                if let Some(homonyms) = homonyms {
                    homonyms.retain(|homonym| *homonym != holder);
                }
            }
            None => {}
        }
    }

    fn unique_name(&mut self, parent: ParentRef, base: &str) -> Option<String> {
        let (stem, ext) = match base.rsplit_once('.') {
            Some((stem, ext)) if !stem.is_empty() && !ext.is_empty() => (stem, ext),
            _ => (base, ""),
        };
        let names = self.siblings.get(&parent);
        let mut candidate = String::with_capacity(base.len() + 8);
        let hint = (parent, base.to_string());
        let first = self.rename_suffixes.get(&hint).copied().unwrap_or(2);
        for n in first..RENAME_ATTEMPTS {
            let suffix_len =
                if ext.is_empty() { 0 } else { ext.len() + 1 } + n.ilog10() as usize + 4;
            let max_stem = MAX_DAV_FILE_NAME_LEN.checked_sub(suffix_len)?;
            let stem = stem
                .char_indices()
                .map(|(start, ch)| start + ch.len_utf8())
                .take_while(|end| *end <= max_stem)
                .last()
                .and_then(|end| stem.get(..end))
                .unwrap_or_default();
            candidate.clear();
            let _ = if ext.is_empty() {
                write!(candidate, "{stem} ({n})")
            } else {
                write!(candidate, "{stem} ({n}).{ext}")
            };
            if names.is_none_or(|names| !names.contains_key(self.fold(&candidate).as_ref()))
                && FileName::new(&candidate).validate().is_ok()
            {
                self.rename_suffixes.insert(hint, n + 1);
                return Some(candidate);
            }
        }
        None
    }

    fn load_siblings(&mut self, parent: ParentRef) {
        if self.siblings.contains_key(&parent) {
            return;
        }
        let resources = self.resources;
        let case_insensitive = self.options.case_insensitive;
        let mut names = AHashMap::new();
        let mut homonyms: AHashMap<_, Vec<_>> = AHashMap::new();
        let mut push = |document_id: u32, name: Option<&'x str>| {
            if let Some(name) = name
                && !self.destroyed.contains(&document_id)
            {
                let node = NodeRef::Node(document_id);
                match names.entry(FileName::new(name).fold(case_insensitive)) {
                    Entry::Vacant(entry) => {
                        entry.insert(node);
                    }
                    Entry::Occupied(entry) => {
                        homonyms.entry(entry.key().clone()).or_default().push(node);
                    }
                }
            }
        };
        match parent {
            ParentRef::Root => {
                for resource in resources.resources.iter() {
                    if resource.parent_id().is_none() {
                        push(resource.document_id(), resource.container_name());
                    }
                }
            }
            ParentRef::Node(parent_id) => {
                for child in resources.children(parent_id) {
                    push(child.document_id(), child.resource.container_name());
                }
                for &document_id in &self.shadowed {
                    if self.stored_parent(document_id) == Some(parent_id)
                        && let Some(resource) = resources.resources.find_any(document_id)
                    {
                        push(document_id, resource.container_name());
                    }
                }
            }
            ParentRef::Pending(_) => {}
        }
        self.siblings.insert(parent, names);
        if !homonyms.is_empty() {
            self.homonyms.insert(parent, homonyms);
        }
    }

    #[inline(always)]
    fn fold<'y>(&self, name: &'y str) -> Cow<'y, str> {
        FileName::new(name).fold(self.options.case_insensitive)
    }
}
