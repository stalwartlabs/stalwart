/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::{
    FolderCounts, FolderEntryIds, FolderFieldSet, FolderRenderer, FolderSelector, folder_id,
    folder_not_found, permissions::FolderPermissions, resolve_folder,
};
use crate::{
    ews::{context::EwsContext, target::admitted},
    folders::{
        ContainerClass, FolderEntry, FolderNode, FolderTree, SpecialFolder,
        shared::{SharedTree, group_root, is_listed, shared_root, shared_view},
    },
};
use common::Server;
use exchange_proto::{
    ews::{
        Status,
        schema::{DistinguishedFolderName, FolderQueryTraversal},
        types::ids::FolderId,
    },
    ids::ews::EwsObjectId,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Slot {
    Own,
    Group(usize),
}

#[derive(Clone, Copy)]
pub(crate) struct Listed<'t> {
    pub slot: Slot,
    pub entry: &'t FolderEntry,
}

pub(crate) enum Face<'t> {
    Plain,
    Own {
        groups: usize,
    },
    Group {
        name: &'t str,
        root: &'t FolderId<'static>,
    },
}

struct SharedGroup {
    ctx: EwsContext,
    shared: SharedTree,
}

pub(crate) struct SharedListing {
    root: FolderEntry,
    root_id: FolderId<'static>,
    groups: Vec<SharedGroup>,
}

pub(crate) struct ListingRenderers<'t> {
    own: FolderRenderer<'t>,
    groups: Vec<FolderRenderer<'t>>,
}

impl<'t> Listed<'t> {
    pub fn own(entry: &'t FolderEntry) -> Self {
        Listed {
            slot: Slot::Own,
            entry,
        }
    }
}

impl SharedListing {
    pub async fn load(server: &Server, ctx: &EwsContext) -> trc::Result<Option<Self>> {
        if !ctx.targets_caller() {
            return Ok(None);
        }
        let view = shared_view(server, &ctx.caller, ctx.account.data_types).await?;
        let mut groups = Vec::with_capacity(view.mailboxes.len());
        for shared in view.mailboxes {
            if shared.tree.get(group_root()).is_none() {
                continue;
            }
            if let Some(ctx) = admitted(server, ctx, shared.mailbox.account_id).await? {
                groups.push(SharedGroup { ctx, shared });
            }
        }
        if groups.is_empty() {
            return Ok(None);
        }
        Ok(Some(SharedListing {
            root: FolderEntry::detached(
                SpecialFolder::SharedFolders,
                group_root(),
                view.root_name,
                ContainerClass::Note,
            ),
            root_id: folder_id(ctx.account.account_id, shared_root(), 0),
            groups,
        }))
    }

    pub fn root(&self) -> Listed<'_> {
        Listed::own(&self.root)
    }

    pub fn below<'t>(
        &'t self,
        parent: &FolderEntry,
        traversal: FolderQueryTraversal,
    ) -> impl Iterator<Item = Listed<'t>> + Clone + 't {
        let deep = traversal == FolderQueryTraversal::Deep;
        let (root, groups) = match parent.special {
            Some(SpecialFolder::SharedFolders) => {
                (false, traversal != FolderQueryTraversal::SoftDeleted)
            }
            Some(SpecialFolder::IpmSubtree) => {
                (traversal != FolderQueryTraversal::SoftDeleted, deep)
            }
            Some(SpecialFolder::Root) => (deep, deep),
            _ => (false, false),
        };
        root.then(|| self.root()).into_iter().chain(
            self.groups
                .iter()
                .enumerate()
                .take(if groups { usize::MAX } else { 0 })
                .flat_map(move |(index, group)| {
                    let slot = Slot::Group(index);
                    group
                        .shared
                        .tree
                        .get(group_root())
                        .into_iter()
                        .chain(
                            group
                                .shared
                                .listed()
                                .take(if deep { usize::MAX } else { 0 }),
                        )
                        .map(move |entry| Listed { slot, entry })
                }),
        )
    }

    pub fn group_folder(
        &self,
        selector: FolderSelector<'_, '_>,
    ) -> Option<Result<Listed<'_>, Status<'static>>> {
        let FolderSelector::Id(id) = selector else {
            return None;
        };
        let Some(EwsObjectId::Folder { account, kind, id }) = EwsObjectId::decode(id.id.as_str())
        else {
            return None;
        };
        let (index, group) = self
            .groups
            .iter()
            .enumerate()
            .find(|(_, group)| group.ctx.account.account_id == account)?;
        Some(
            FolderNode::from_object_id(kind, id)
                .and_then(|node| group.shared.tree.get(node))
                .filter(|entry| entry.node == group_root() || is_listed(entry))
                .map(|entry| Listed {
                    slot: Slot::Group(index),
                    entry,
                })
                .ok_or_else(folder_not_found),
        )
    }

    pub fn groups(&self) -> impl Iterator<Item = (Slot, &EwsContext, &SharedTree)> {
        self.groups
            .iter()
            .enumerate()
            .map(|(index, group)| (Slot::Group(index), &group.ctx, &group.shared))
    }

    fn group_ctx<'s>(&'s self, slot: Slot, own: &'s EwsContext) -> &'s EwsContext {
        match slot {
            Slot::Own => own,
            Slot::Group(index) => self.groups.get(index).map_or(own, |group| &group.ctx),
        }
    }
}

impl<'t> ListingRenderers<'t> {
    pub async fn new(
        server: &Server,
        ctx: &'t EwsContext,
        tree: &'t FolderTree,
        listing: Option<&'t SharedListing>,
        fields: FolderFieldSet,
    ) -> trc::Result<Self> {
        let own = FolderRenderer {
            tree,
            access: &ctx.access,
            caller: &ctx.caller,
            account_id: ctx.account.account_id,
            fields,
            counts: FolderCounts::default(),
            entry_ids: FolderEntryIds::load(server, ctx, fields).await?,
            permissions: None,
            face: listing.map_or(Face::Plain, |listing| Face::Own {
                groups: listing.groups.len(),
            }),
        };
        let groups = match listing {
            Some(listing) => {
                let mut groups = Vec::with_capacity(listing.groups.len());
                for group in &listing.groups {
                    groups.push(FolderRenderer {
                        tree: &group.shared.tree,
                        access: &group.ctx.access,
                        caller: &group.ctx.caller,
                        account_id: group.ctx.account.account_id,
                        fields,
                        counts: FolderCounts::default(),
                        entry_ids: FolderEntryIds::load(server, &group.ctx, fields).await?,
                        permissions: None,
                        face: Face::Group {
                            name: &group.shared.mailbox.name,
                            root: &listing.root_id,
                        },
                    });
                }
                groups
            }
            None => Vec::new(),
        };
        Ok(ListingRenderers { own, groups })
    }

    pub async fn load_counts(
        &mut self,
        server: &Server,
        ctx: &EwsContext,
        listing: Option<&SharedListing>,
        fields: FolderFieldSet,
        entries: &[Listed<'t>],
    ) -> trc::Result<()> {
        let own = entries
            .iter()
            .filter(|listed| listed.slot == Slot::Own)
            .map(|listed| listed.entry);
        self.own.counts = FolderCounts::load(server, ctx, fields, own.clone()).await?;
        self.own.permissions = FolderPermissions::load(server, ctx, fields, own).await?;
        let Some(listing) = listing else {
            return Ok(());
        };
        for (index, renderer) in self.groups.iter_mut().enumerate() {
            let slot = Slot::Group(index);
            if !entries.iter().any(|listed| listed.slot == slot) {
                renderer.counts = FolderCounts::default();
                renderer.permissions = None;
                continue;
            }
            let group_ctx = listing.group_ctx(slot, ctx);
            let listed = entries
                .iter()
                .filter(|listed| listed.slot == slot)
                .map(|listed| listed.entry);
            renderer.counts = FolderCounts::load(server, group_ctx, fields, listed.clone()).await?;
            renderer.permissions =
                FolderPermissions::load(server, group_ctx, fields, listed).await?;
        }
        Ok(())
    }

    pub fn of(&self, slot: Slot) -> &FolderRenderer<'t> {
        match slot {
            Slot::Own => &self.own,
            Slot::Group(index) => self.groups.get(index).unwrap_or(&self.own),
        }
    }
}

pub(crate) async fn resolve_listed<'t>(
    server: &Server,
    ctx: &EwsContext,
    tree: &'t FolderTree,
    listing: Option<&'t SharedListing>,
    selector: FolderSelector<'_, '_>,
) -> trc::Result<Result<Listed<'t>, Status<'static>>> {
    if let Some(listing) = listing
        && own_node(ctx, selector) == Some(shared_root())
    {
        return Ok(Ok(listing.root()));
    }
    Ok(resolve_folder(server, ctx, tree, selector)
        .await?
        .map(Listed::own))
}

pub(crate) fn names_shared_root(ctx: &EwsContext, selector: FolderSelector<'_, '_>) -> bool {
    ctx.targets_caller() && own_node(ctx, selector) == Some(shared_root())
}

pub(crate) fn names_other_account(ctx: &EwsContext, selector: FolderSelector<'_, '_>) -> bool {
    ctx.targets_caller()
        && matches!(selector, FolderSelector::Id(id) if EwsObjectId::decode(id.id.as_str())
            .is_some_and(|id| id.account() != ctx.account.account_id))
}

pub(crate) fn reaches_shared(ctx: &EwsContext, selector: FolderSelector<'_, '_>) -> bool {
    ctx.targets_caller()
        && match selector {
            FolderSelector::Distinguished(id) => matches!(
                id.name,
                DistinguishedFolderName::Root | DistinguishedFolderName::Msgfolderroot
            ),
            selector => matches!(
                own_node(ctx, selector),
                Some(FolderNode::Special(
                    SpecialFolder::Root | SpecialFolder::IpmSubtree | SpecialFolder::SharedFolders
                ))
            ),
        }
}

fn own_node(ctx: &EwsContext, selector: FolderSelector<'_, '_>) -> Option<FolderNode> {
    let FolderSelector::Id(id) = selector else {
        return None;
    };
    match EwsObjectId::decode(id.id.as_str())? {
        EwsObjectId::Folder { account, kind, id } if account == ctx.account.account_id => {
            FolderNode::from_object_id(kind, id)
        }
        _ => None,
    }
}
