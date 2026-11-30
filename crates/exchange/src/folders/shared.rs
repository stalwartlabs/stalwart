/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::{ExchangeFolders, FolderEntry, FolderNode, FolderTree, SpecialFolder};
use crate::identity;
use common::{Server, auth::AccessToken};
use std::sync::Arc;
use types::type_state::DataType;
use utils::map::bitmap::Bitmap;

pub(crate) const MAX_SHARED_MAILBOXES: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FolderOwner {
    Own,
    Shared(u32),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ScopedNode {
    pub owner: FolderOwner,
    pub node: FolderNode,
}

#[derive(Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct SharedMailbox {
    pub name: Arc<str>,
    pub smtp: Box<str>,
    pub account_id: u32,
}

pub struct SharedTree {
    pub mailbox: SharedMailbox,
    pub tree: Arc<FolderTree>,
}

pub struct SharedView {
    pub root_name: Arc<str>,
    pub mailboxes: Vec<SharedTree>,
}

impl FolderOwner {
    pub fn account_id(self, own: u32) -> u32 {
        match self {
            FolderOwner::Own => own,
            FolderOwner::Shared(account_id) => account_id,
        }
    }
}

impl ScopedNode {
    pub fn is_synthetic(self) -> bool {
        match self.owner {
            FolderOwner::Own => self.node == shared_root(),
            FolderOwner::Shared(_) => self.node == group_root(),
        }
    }

    pub fn is_shared_root(self) -> bool {
        self.owner == FolderOwner::Own && self.node == shared_root()
    }
}

impl SharedTree {
    pub fn listed(&self) -> impl Iterator<Item = &FolderEntry> + Clone {
        self.tree
            .descendants(group_root())
            .filter(|entry| is_listed(entry))
    }

    pub fn lists(&self, node: FolderNode) -> bool {
        self.tree.get(node).is_some_and(is_listed)
    }
}

pub(crate) fn is_listed(entry: &FolderEntry) -> bool {
    entry.ipm && matches!(entry.node, FolderNode::Stored(_))
}

impl SharedView {
    pub fn get(&self, account_id: u32) -> Option<&SharedTree> {
        self.mailboxes
            .iter()
            .find(|shared| shared.mailbox.account_id == account_id)
    }

    pub fn is_empty(&self) -> bool {
        self.mailboxes.is_empty()
    }
}

pub fn shared_root() -> FolderNode {
    FolderNode::Special(SpecialFolder::SharedFolders)
}

pub fn group_root() -> FolderNode {
    FolderNode::Special(SpecialFolder::IpmSubtree)
}

pub(crate) async fn shared_mailboxes(
    server: &Server,
    access_token: &AccessToken,
) -> trc::Result<Vec<SharedMailbox>> {
    let member_ids = access_token.member_ids();
    let mut shared = Vec::with_capacity(member_ids.size_hint().0.saturating_sub(1));
    for account_id in member_ids.filter(|&account_id| !access_token.is_account_id(account_id)) {
        let Some(account) = server.try_account(account_id).await? else {
            continue;
        };
        let Some(smtp) = identity::primary_address(server, &account).await? else {
            continue;
        };
        shared.push(SharedMailbox {
            name: Arc::from(account.description.as_deref().unwrap_or(&account.name)),
            smtp: smtp.into_boxed_str(),
            account_id,
        });
    }
    shared.sort_unstable();
    shared.truncate(MAX_SHARED_MAILBOXES);
    Ok(shared)
}

pub(crate) async fn shared_view(
    server: &Server,
    access_token: &AccessToken,
    data_types: Bitmap<DataType>,
) -> trc::Result<SharedView> {
    let mailboxes = shared_mailboxes(server, access_token).await?;
    let mut trees = Vec::with_capacity(mailboxes.len());
    for mailbox in mailboxes {
        let tree = server
            .shared_folder_tree(mailbox.account_id, data_types)
            .await?;
        trees.push(SharedTree { mailbox, tree });
    }
    Ok(SharedView {
        root_name: Arc::from(server.core.email.shared_folder.as_str()),
        mailboxes: trees,
    })
}
