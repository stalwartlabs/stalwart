/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::context::EasContext;
use super::{
    folder_id::{STORED_PENDING_ADD, STORED_PENDING_DELETE, SYNC_GROUPS, folder_type},
    folder_sync::{WireEntry, root_parent, same_folder},
};
use crate::store::eas::SharedFolder;
use crate::{
    folders::{
        FolderEntry, FolderNode,
        shared::{FolderOwner, ScopedNode, SharedView, group_root, shared_root},
    },
    store::eas::{
        EasGenerationBase, EasHierarchyState, EasSharedAccount, EasSharedState, StoredFolder,
    },
};
use ahash::AHashSet;
use exchange_proto::{common::token::TokenBuf, eas::types::FolderType};

const ROOT_HELD: u8 = 0x01;
const PENDING: u8 = STORED_PENDING_ADD | STORED_PENDING_DELETE;

#[derive(Default)]
pub(super) struct SharedDiff {
    pub adds: Vec<WireEntry>,
    pub updates: Vec<WireEntry>,
    pub delete_ids: Vec<TokenBuf>,
    root: Option<RootChange>,
    added: Vec<(u32, StoredFolder)>,
    deleted: Vec<(u32, StoredFolder)>,
}

#[derive(Clone, Copy)]
enum RootChange {
    Add,
    Delete,
}

impl SharedDiff {
    pub(super) fn is_empty(&self) -> bool {
        self.adds.is_empty() && self.updates.is_empty() && self.delete_ids.is_empty()
    }
}

impl EasSharedState {
    pub(super) fn adopt(&mut self, hierarchy: &EasHierarchyState) {
        if self.nonce != hierarchy.nonce || self.generation != hierarchy.generation {
            *self = EasSharedState {
                nonce: hierarchy.nonce,
                generation: hierarchy.generation,
                ..Default::default()
            };
        }
    }

    pub(super) fn holds_nothing(&self) -> bool {
        self.root == 0 && self.accounts.is_empty() && self.ping.is_empty() && self.sync.is_empty()
    }

    pub(super) fn reset(&mut self, nonce: u32) {
        *self = EasSharedState {
            nonce,
            ping: std::mem::take(&mut self.ping),
            ..Default::default()
        };
    }

    pub(super) fn carry(&mut self, key_generation: u32, next_generation: u32) {
        for account in &mut self.accounts {
            let base = account
                .bases
                .iter()
                .find(|base| base.generation == key_generation)
                .copied()
                .unwrap_or_default();
            account.bases = [
                EasGenerationBase {
                    generation: next_generation,
                    groups: base.groups,
                },
                base,
            ];
        }
        self.generation = next_generation;
    }

    pub(super) fn settle(&mut self, confirmed: bool) -> bool {
        let mut settled = false;
        if self.root & PENDING != 0 {
            settled = true;
            self.root = match (confirmed, self.root & STORED_PENDING_DELETE != 0) {
                (true, true) | (false, false) => 0,
                (true, false) | (false, true) => ROOT_HELD,
            };
        }
        for account in &mut self.accounts {
            settled |= super::folder_sync::settle(&mut account.folders, confirmed);
        }
        self.accounts.retain(|account| !account.folders.is_empty());
        settled
    }

    pub(super) fn diff(&self, view: &SharedView, key_generation: u32) -> SharedDiff {
        let mut diff = SharedDiff::default();
        let root_held = self.root & ROOT_HELD != 0;
        let root_id = ScopedNode {
            owner: FolderOwner::Own,
            node: shared_root(),
        }
        .eas_collection_id();
        match (view.is_empty(), root_held) {
            (false, false) => {
                diff.root = Some(RootChange::Add);
                diff.adds.push(WireEntry {
                    server_id: root_id,
                    parent_id: root_parent(),
                    name: view.root_name.clone(),
                    folder_type: FolderType::USER_MAIL,
                });
            }
            (true, true) => {
                diff.root = Some(RootChange::Delete);
            }
            (false, true) if *self.root_name != *view.root_name => {
                diff.updates.push(WireEntry {
                    server_id: root_id,
                    parent_id: root_parent(),
                    name: view.root_name.clone(),
                    folder_type: FolderType::USER_MAIL,
                });
            }
            _ => {}
        }
        for shared in &view.mailboxes {
            let account_id = shared.mailbox.account_id;
            let held = self.held(account_id);
            let base = self.base(account_id, key_generation);
            let group = ScopedNode {
                owner: FolderOwner::Shared(account_id),
                node: group_root(),
            };
            let group_entry = || WireEntry {
                server_id: group.eas_collection_id(),
                parent_id: root_id,
                name: shared.mailbox.name.clone(),
                folder_type: FolderType::USER_MAIL,
            };
            if !held.contains(&group.node) {
                diff.added.push((account_id, group.node.to_stored()));
                diff.adds.push(group_entry());
            } else if self.name(account_id) != Some(&*shared.mailbox.name) {
                diff.updates.push(group_entry());
            }
            let mut listed = AHashSet::with_capacity(held.len());
            listed.insert(group.node);
            for entry in shared.listed() {
                listed.insert(entry.node);
                if !held.contains(&entry.node) {
                    diff.added.push((account_id, entry.node.to_stored()));
                    diff.adds.push(wire_entry(account_id, entry));
                } else if base
                    .get(entry.node.eas_sync_group())
                    .is_some_and(|base| entry.change_id > *base)
                {
                    diff.updates.push(wire_entry(account_id, entry));
                }
            }
            for node in held.into_iter().filter(|node| !listed.contains(node)) {
                diff.deleted.push((account_id, node.to_stored()));
                diff.delete_ids.push(
                    ScopedNode {
                        owner: FolderOwner::Shared(account_id),
                        node,
                    }
                    .eas_collection_id(),
                );
            }
        }
        let root_deleted = matches!(diff.root, Some(RootChange::Delete));
        for account in self
            .accounts
            .iter()
            .filter(|account| view.get(account.account_id).is_none())
        {
            diff.deleted.extend(
                held_nodes(&account.folders).map(|node| (account.account_id, node.to_stored())),
            );
            if !root_deleted {
                diff.delete_ids.push(
                    ScopedNode {
                        owner: FolderOwner::Shared(account.account_id),
                        node: group_root(),
                    }
                    .eas_collection_id(),
                );
            }
        }
        if root_deleted {
            diff.delete_ids.push(root_id);
        }
        diff
    }

    pub(super) fn advance(
        &mut self,
        view: &SharedView,
        diff: &SharedDiff,
        key_generation: u32,
        next_generation: u32,
    ) {
        match diff.root {
            Some(RootChange::Add) => self.root = ROOT_HELD | STORED_PENDING_ADD,
            Some(RootChange::Delete) => self.root |= STORED_PENDING_DELETE,
            None => {}
        }
        for &(account_id, mut stored) in &diff.added {
            stored.kind |= STORED_PENDING_ADD;
            if let Some(account) = self.account_mut(account_id) {
                account.folders.push(stored);
            }
        }
        for &(account_id, deleted) in &diff.deleted {
            self.release(account_id, deleted);
        }
        if !view.is_empty() && *self.root_name != *view.root_name {
            self.root_name = view.root_name.to_string();
        }
        for shared in &view.mailboxes {
            let account_id = shared.mailbox.account_id;
            let mut groups = self.base(account_id, key_generation);
            for entry in shared.listed() {
                if let Some(group) = groups.get_mut(entry.node.eas_sync_group()) {
                    *group = (*group).max(entry.change_id);
                }
            }
            let Some(account) = self.account_mut(account_id) else {
                continue;
            };
            if *account.name != *shared.mailbox.name {
                account.name = shared.mailbox.name.to_string();
            }
            let previous = account
                .bases
                .iter()
                .find(|base| base.generation == key_generation)
                .copied()
                .unwrap_or_default();
            account.bases = [
                EasGenerationBase {
                    generation: next_generation,
                    groups,
                },
                previous,
            ];
        }
    }

    pub(super) fn hold(&mut self, account_id: u32, stored: StoredFolder) {
        if let Some(account) = self.account_mut(account_id)
            && !account
                .folders
                .iter()
                .any(|held| same_folder(*held, stored))
        {
            account.folders.push(StoredFolder {
                kind: stored.kind | STORED_PENDING_ADD,
                id: stored.id,
            });
        }
    }

    pub(super) fn release(&mut self, account_id: u32, stored: StoredFolder) {
        if let Some(held) = self
            .accounts
            .iter_mut()
            .find(|account| account.account_id == account_id)
            .and_then(|account| {
                account
                    .folders
                    .iter_mut()
                    .find(|held| same_folder(**held, stored))
            })
        {
            held.kind |= STORED_PENDING_DELETE;
        }
    }

    pub(super) fn next_groups_mut(&mut self, account_id: u32) -> Option<&mut [u64; SYNC_GROUPS]> {
        let generation = self.generation;
        let [next, _] = &mut self.account_mut(account_id)?.bases;
        if next.generation != generation {
            *next = EasGenerationBase {
                generation,
                groups: [0; SYNC_GROUPS],
            };
        }
        Some(&mut next.groups)
    }

    pub(super) fn is_current(&self, view: &SharedView) -> bool {
        if (self.root & ROOT_HELD != 0 && self.root & STORED_PENDING_DELETE == 0) == view.is_empty()
        {
            return false;
        }
        let mut held_accounts = 0;
        let mut held = AHashSet::new();
        for account in &self.accounts {
            held.clear();
            held.extend(
                account
                    .folders
                    .iter()
                    .filter(|stored| stored.kind & STORED_PENDING_DELETE == 0)
                    .map(|stored| held_key(*stored)),
            );
            if held.is_empty() {
                continue;
            }
            held_accounts += 1;
            let Some(shared) = view.get(account.account_id) else {
                return false;
            };
            let mut listed = 1;
            for entry in shared.listed() {
                if !held.contains(&held_key(entry.node.to_stored())) {
                    return false;
                }
                listed += 1;
            }
            if listed != held.len() {
                return false;
            }
        }
        held_accounts == view.mailboxes.len()
    }

    fn held(&self, account_id: u32) -> AHashSet<FolderNode> {
        self.accounts
            .iter()
            .find(|account| account.account_id == account_id)
            .map(|account| held_nodes(&account.folders).collect())
            .unwrap_or_default()
    }

    fn name(&self, account_id: u32) -> Option<&str> {
        self.accounts
            .iter()
            .find(|account| account.account_id == account_id)
            .map(|account| account.name.as_str())
    }

    fn base(&self, account_id: u32, generation: u32) -> [u64; SYNC_GROUPS] {
        self.accounts
            .iter()
            .find(|account| account.account_id == account_id)
            .and_then(|account| {
                account
                    .bases
                    .iter()
                    .find(|base| base.generation == generation && generation != 0)
            })
            .map_or([0; SYNC_GROUPS], |base| base.groups)
    }

    fn account_mut(&mut self, account_id: u32) -> Option<&mut EasSharedAccount> {
        if !self
            .accounts
            .iter()
            .any(|account| account.account_id == account_id)
        {
            self.accounts.push(EasSharedAccount {
                account_id,
                ..Default::default()
            });
        }
        self.accounts
            .iter_mut()
            .find(|account| account.account_id == account_id)
    }
}

fn held_key(stored: StoredFolder) -> (u8, u32) {
    (stored.kind & !PENDING, stored.id)
}

fn held_nodes(folders: &[StoredFolder]) -> impl Iterator<Item = FolderNode> + '_ {
    folders
        .iter()
        .filter_map(|stored| FolderNode::from_eas_stored(*stored))
}

fn wire_entry(account_id: u32, entry: &FolderEntry) -> WireEntry {
    let owner = FolderOwner::Shared(account_id);
    WireEntry {
        server_id: ScopedNode {
            owner,
            node: entry.node,
        }
        .eas_collection_id(),
        parent_id: ScopedNode {
            owner,
            node: match entry.parent {
                Some(parent @ FolderNode::Stored(_)) => parent,
                Some(FolderNode::Special(_)) | None => group_root(),
            },
        }
        .eas_collection_id(),
        name: entry.name.clone(),
        folder_type: shared_folder_type(entry),
    }
}

fn shared_folder_type(entry: &FolderEntry) -> FolderType {
    match folder_type(entry) {
        FolderType::INBOX
        | FolderType::DRAFTS
        | FolderType::DELETED_ITEMS
        | FolderType::SENT_ITEMS
        | FolderType::OUTBOX => FolderType::USER_MAIL,
        FolderType::TASKS => FolderType::USER_TASKS,
        FolderType::CALENDAR => FolderType::USER_CALENDAR,
        FolderType::CONTACTS => FolderType::USER_CONTACTS,
        FolderType::NOTES => FolderType::USER_NOTES,
        FolderType::JOURNAL => FolderType::USER_JOURNAL,
        other => other,
    }
}

#[derive(Default)]
pub(super) struct StickyFolders {
    pub own: Vec<StoredFolder>,
    pub shared: Vec<SharedFolder>,
}

impl StickyFolders {
    pub fn collect<'x>(
        ctx: &EasContext<'_>,
        collection_ids: impl Iterator<Item = &'x str>,
    ) -> Self {
        let mut sticky = StickyFolders::default();
        for scoped in collection_ids.filter_map(|id| ctx.resolve_collection(id)) {
            match scoped.owner {
                FolderOwner::Own => sticky.own.push(scoped.node.to_stored()),
                FolderOwner::Shared(account_id) => sticky.shared.push(SharedFolder {
                    account_id,
                    folder: scoped.node.to_stored(),
                }),
            }
        }
        if !sticky.shared.is_empty() {
            sticky.own.push(shared_marker());
        }
        sticky
    }

    pub fn collection_ids<'a>(
        own: &'a [StoredFolder],
        shared: &'a [SharedFolder],
    ) -> impl Iterator<Item = TokenBuf> + 'a {
        own.iter()
            .filter(|stored| **stored != shared_marker())
            .filter_map(|stored| FolderNode::from_eas_stored(*stored))
            .map(|node| node.eas_collection_id())
            .chain(shared.iter().filter_map(|shared| {
                Some(
                    ScopedNode {
                        owner: FolderOwner::Shared(shared.account_id),
                        node: FolderNode::from_eas_stored(shared.folder)?,
                    }
                    .eas_collection_id(),
                )
            }))
    }
}

pub(super) fn shared_marker() -> StoredFolder {
    shared_root().to_stored()
}

pub(super) fn has_shared<'x>(
    ctx: &EasContext<'_>,
    own: &[StoredFolder],
    mut ids: impl Iterator<Item = &'x str>,
) -> bool {
    own.contains(&shared_marker())
        || ids.any(|id| {
            ctx.resolve_collection(id)
                .is_some_and(|scoped| scoped.owner != FolderOwner::Own)
        })
}

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../../stalwart-tests/unit/exchange/src/eas/shared_hierarchy/tests.rs"]
mod tests;
