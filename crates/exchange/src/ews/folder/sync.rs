/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::{
    FolderFieldSet, FolderSelector, resolve_folder,
    shared::{Listed, ListingRenderers, SharedListing, Slot},
};
use crate::{
    ews::{
        context::EwsContext,
        reply::{RESPONSE_CAPACITY, ews_response},
    },
    folders::{
        FolderEntry, FolderNode, FolderTree, HierarchyVersion, SpecialFolder,
        shared::{MAX_SHARED_MAILBOXES, SharedTree, group_root, is_listed, shared_root},
    },
    store::{FolderKind, FolderRef},
};
use ahash::AHashSet;
use common::Server;
use exchange_proto::{
    ews::{
        MessageResult, Operation, Status,
        requests::sync::SyncFolderHierarchy,
        responses::sync::{FolderSyncChange, SyncFolderHierarchyMessage},
        schema::ResponseCode,
        types::ids::{EwsIdStr, FolderId},
    },
    ids::{
        ews::{
            EwsObjectId, EwsSyncState, HierarchyPage, SHARED_ACCOUNTS_MAX, SharedBase, SharedBases,
        },
        token::ObjectKind,
    },
};
use http_proto::HttpResponse;
use std::borrow::Cow;
use store::{
    query::log::{Change, Query},
    xxhash_rust::xxh3::xxh3_64_with_seed,
};
use trc::AddContext;
use types::{collection::SyncCollection, type_state::DataType};

const PAGE_SIZE: usize = 512;
const GROUPS: usize = 4;
const VIRTUAL_GROUP: usize = 3;
const LOGGED_GROUPS: [(SyncCollection, ObjectKind, DataType); 3] = [
    (
        SyncCollection::Email,
        ObjectKind::MailFolder,
        DataType::Email,
    ),
    (
        SyncCollection::Calendar,
        ObjectKind::Calendar,
        DataType::CalendarEvent,
    ),
    (
        SyncCollection::AddressBook,
        ObjectKind::AddressBook,
        DataType::ContactCard,
    ),
];
const ROOT_SPECIAL_BASE: u32 = 0xFFFF_FF00;
const ROOT_KIND_SHIFT: u32 = 29;
const ROOT_ID_MASK: u32 = (1 << ROOT_KIND_SHIFT) - 1;
const SHARED_DIGEST_SEED: u64 = 0x5348_4152_4544_0001;
const INVALID_STATE: &str = "Synchronization state data is corrupt or otherwise invalid.";

const _: () = assert!(MAX_SHARED_MAILBOXES <= SHARED_ACCOUNTS_MAX);

pub(crate) async fn sync_folder_hierarchy(
    server: &Server,
    ctx: &EwsContext,
    request: &SyncFolderHierarchy<'_>,
) -> trc::Result<HttpResponse> {
    let tree = ctx.folder_tree(server).await?;
    let result = match request.folder.as_ref() {
        Some(folder) => resolve_folder(server, ctx, &tree, FolderSelector::from(folder)).await?,
        None => tree
            .special(SpecialFolder::IpmSubtree)
            .ok_or_else(super::folder_not_found),
    };
    let reaches = result.as_ref().is_ok_and(|root| reaches_shared(ctx, root));
    let listing = if reaches {
        SharedListing::load(server, ctx).await?
    } else {
        None
    };
    let result = match result {
        Ok(root) => {
            sync(
                server,
                ctx,
                SyncScope {
                    tree: &tree,
                    root,
                    listing: listing.as_ref(),
                    reaches,
                },
                request,
            )
            .await?
        }
        Err(status) => Err(status),
    };

    let mut out = Vec::with_capacity(RESPONSE_CAPACITY);
    let mut messages = ctx
        .envelope(&mut out)
        .shape_a(Operation::SyncFolderHierarchy);
    match result {
        Ok(delta) => {
            let fields = FolderFieldSet::from_shape(&request.shape);
            let mut renderers =
                ListingRenderers::new(server, ctx, &tree, listing.as_ref(), fields).await?;
            let rendered = delta
                .changes
                .iter()
                .filter_map(|change| match change {
                    Delta::Create(listed) | Delta::Update(listed) => Some(*listed),
                    Delta::Delete { .. } => None,
                })
                .collect::<Vec<_>>();
            renderers
                .load_counts(server, ctx, listing.as_ref(), fields, &rendered)
                .await?;
            messages.message(&MessageResult {
                status: Status::SUCCESS,
                body: Some(SyncFolderHierarchyMessage {
                    state: Cow::Borrowed(delta.state.as_str()),
                    includes_last_folder_in_range: delta.last,
                    changes: delta
                        .changes
                        .iter()
                        .map(|change| match change {
                            Delta::Create(listed) => FolderSyncChange::Create(
                                renderers.of(listed.slot).render(listed.entry),
                            ),
                            Delta::Update(listed) => FolderSyncChange::Update(
                                renderers.of(listed.slot).render(listed.entry),
                            ),
                            Delta::Delete { account, kind, id } => {
                                FolderSyncChange::Delete(FolderId {
                                    id: EwsIdStr::Minted(
                                        EwsObjectId::Folder {
                                            account: *account,
                                            kind: *kind,
                                            id: *id,
                                        }
                                        .encode(),
                                    ),
                                    change_key: None,
                                })
                            }
                        })
                        .collect(),
                }),
            });
        }
        Err(status) => {
            messages.message(&MessageResult::<SyncFolderHierarchyMessage> { status, body: None })
        }
    }
    messages.finish();
    Ok(ews_response(out))
}

#[derive(Default)]
struct GroupLog {
    inserted: AHashSet<u32>,
    updated: AHashSet<u32>,
    deleted: AHashSet<u32>,
}

enum Delta<'t> {
    Create(Listed<'t>),
    Update(Listed<'t>),
    Delete {
        account: u32,
        kind: ObjectKind,
        id: u32,
    },
}

struct HierarchyDelta<'t> {
    changes: Vec<Delta<'t>>,
    state: String,
    last: bool,
}

struct SyncScope<'t> {
    tree: &'t FolderTree,
    root: &'t FolderEntry,
    listing: Option<&'t SharedListing>,
    reaches: bool,
}

struct TreeBase {
    groups: [u64; GROUPS],
    synthetic: u32,
    current_synthetic: u32,
}

async fn sync<'t>(
    server: &Server,
    ctx: &EwsContext,
    scope: SyncScope<'t>,
    request: &SyncFolderHierarchy<'_>,
) -> trc::Result<Result<HierarchyDelta<'t>, Status<'static>>> {
    let SyncScope {
        tree,
        root,
        listing,
        reaches,
    } = scope;
    let current = groups_of(&tree.version());
    let current_synthetic = tree
        .descendants(root.node)
        .filter_map(|entry| match entry.node {
            FolderNode::Special(special) => Some(special.bit()),
            FolderNode::Stored(_) => None,
        })
        .fold(0, |mask, bit| mask | bit);
    let current_shared = listing.map(shared_bases).unwrap_or_default();
    let digest = shared_digest(&current_shared);
    let root_key = root_key(root.special, root.node);
    let visible = if ctx.targets_caller() {
        None
    } else if ctx.access.is_delegate() {
        Some(tree.stored_hash(ctx.account.account_id))
    } else {
        Some(FolderTree::account_hash(ctx.account.account_id))
    };
    let (base, base_synthetic, offset, base_shared) =
        match request.state.as_deref().filter(|state| !state.is_empty()) {
            None => (None, 0, 0, SharedBases::new()),
            Some(state) => match EwsSyncState::decode(state) {
                Some(EwsSyncState::Hierarchy {
                    root: state_root,
                    groups,
                    synthetic,
                    page,
                    visible: state_visible,
                    shared,
                }) if state_root == Some(root_key)
                    && state_visible == visible
                    && (reaches || shared.is_empty()) =>
                {
                    (
                        Some(groups),
                        synthetic,
                        page.filter(|page| {
                            page.snapshot == current
                                && page.synthetic == current_synthetic
                                && page.shared == digest
                        })
                        .map_or(0, |page| page.offset as usize),
                        shared,
                    )
                }
                _ => return Ok(Err(invalid_state())),
            },
        };

    let base = base.filter(|groups| *groups != [0; GROUPS]);
    let base_shared = if base.is_some() {
        base_shared
    } else {
        SharedBases::new()
    };
    let mut changes = Vec::new();
    match base {
        None => {
            changes.extend(
                tree.descendants(root.node)
                    .map(Listed::own)
                    .map(Delta::Create),
            );
            if let Some(listing) = listing {
                create_shared(listing, &mut changes);
            }
        }
        Some(groups) => {
            let base = TreeBase {
                groups,
                synthetic: base_synthetic,
                current_synthetic,
            };
            if let Err(status) =
                tree_changes(server, ctx, tree, root.node, Slot::Own, base, &mut changes).await?
            {
                return Ok(Err(status));
            }
            if let Err(status) =
                shared_changes(server, ctx, listing, &base_shared, &mut changes).await?
            {
                return Ok(Err(status));
            }
        }
    }

    let end = offset.saturating_add(PAGE_SIZE).min(changes.len());
    let last = end == changes.len();
    let offset = offset.min(end);
    changes.truncate(end);
    changes.drain(..offset);
    let state = if last {
        EwsSyncState::Hierarchy {
            root: Some(root_key),
            groups: current,
            synthetic: current_synthetic,
            page: None,
            visible,
            shared: current_shared,
        }
    } else {
        EwsSyncState::Hierarchy {
            root: Some(root_key),
            groups: base.unwrap_or_default(),
            synthetic: base_synthetic,
            page: Some(HierarchyPage {
                snapshot: current,
                synthetic: current_synthetic,
                offset: u32::try_from(end).unwrap_or(u32::MAX),
                shared: digest,
            }),
            visible,
            shared: base_shared,
        }
    };
    let Some(state) = state.encode() else {
        return Ok(Err(invalid_state()));
    };
    Ok(Ok(HierarchyDelta {
        changes,
        state,
        last,
    }))
}

async fn tree_changes<'t>(
    server: &Server,
    ctx: &EwsContext,
    tree: &'t FolderTree,
    root: FolderNode,
    slot: Slot,
    base: TreeBase,
    changes: &mut Vec<Delta<'t>>,
) -> trc::Result<Result<(), Status<'static>>> {
    let account = ctx.account.account_id;
    let delegate = ctx.access.is_delegate();
    let current = groups_of(&tree.version());
    let TreeBase {
        groups: base,
        synthetic: base_synthetic,
        current_synthetic,
    } = base;
    let virtual_base = base[VIRTUAL_GROUP];
    if virtual_base < tree.version().virtual_horizon {
        return Ok(Err(invalid_state()));
    }
    changes.extend(
        tree.virtual_deletions()
            .iter()
            .filter(|(_, change)| *change > virtual_base)
            .filter_map(|&(id, _)| {
                FolderNode::Stored(FolderRef {
                    kind: FolderKind::Virtual,
                    id,
                })
                .object_id()
            })
            .map(|(kind, id)| Delta::Delete { account, kind, id }),
    );
    changes.extend(
        SpecialFolder::ALL
            .iter()
            .filter(|special| base_synthetic & !current_synthetic & special.bit() != 0)
            .filter_map(|special| FolderNode::Special(*special).object_id())
            .map(|(kind, id)| Delta::Delete { account, kind, id }),
    );
    let flipped = base_synthetic ^ current_synthetic;
    let reparented = SpecialFolder::ALL
        .iter()
        .filter(|special| flipped & special.bit() != 0)
        .filter_map(|special| tree.special(*special))
        .flat_map(|entry| tree.descendants(entry.node))
        .filter_map(|entry| match entry.node {
            FolderNode::Special(special) => Some(special.bit()),
            FolderNode::Stored(_) => None,
        })
        .fold(0, |mask, bit| mask | bit);
    let mut logged: [GroupLog; 3] = Default::default();
    for (((collection, kind, data_type), logged), (&from, &to)) in LOGGED_GROUPS
        .iter()
        .zip(logged.iter_mut())
        .zip(base.iter().zip(current.iter()))
    {
        if to <= from || !ctx.account.data_types.contains(*data_type) {
            continue;
        }
        let log = server
            .store()
            .changes(account, (*collection).into(), Query::Since(from))
            .await
            .caused_by(trc::location!())?;
        if log.needs_full_rebuild(from) {
            return Ok(Err(invalid_state()));
        }
        if delegate {
            logged
                .updated
                .extend(log.changes.iter().filter_map(|change| match *change {
                    Change::UpdateContainer(id) => u32::try_from(id).ok(),
                    Change::UpdateContainerPartial(id, partial) if partial.has_properties() => {
                        u32::try_from(id).ok()
                    }
                    _ => None,
                }));
            continue;
        }
        for change in &log.changes {
            let (set, id) = match *change {
                Change::InsertContainer(id) => (&mut logged.inserted, id),
                Change::UpdateContainer(id) => (&mut logged.updated, id),
                Change::UpdateContainerPartial(id, partial) if partial.has_properties() => {
                    (&mut logged.updated, id)
                }
                Change::DeleteContainer(id) => (&mut logged.deleted, id),
                _ => continue,
            };
            if let Ok(id) = u32::try_from(id) {
                set.insert(id);
            }
        }
        changes.extend(
            logged
                .deleted
                .iter()
                .filter(|id| {
                    logged.inserted.contains(id)
                        == FolderNode::from_object_id(*kind, **id)
                            .is_some_and(|node| tree.get(node).is_some())
                })
                .map(|id| Delta::Delete {
                    account,
                    kind: *kind,
                    id: *id,
                }),
        );
    }
    for entry in tree
        .descendants(root)
        .filter(|entry| slot == Slot::Own || is_listed(entry))
    {
        let listed = Listed { slot, entry };
        let (group, id) = match entry.node {
            FolderNode::Stored(FolderRef { kind, id }) => match kind {
                FolderKind::Mailbox => (0, id),
                FolderKind::Calendar => (1, id),
                FolderKind::AddressBook => (2, id),
                FolderKind::FileNode | FolderKind::Virtual => {
                    if entry.change_id > virtual_base {
                        changes.push(Delta::Update(listed));
                    }
                    continue;
                }
            },
            FolderNode::Special(special) => {
                if (!base_synthetic | reparented) & special.bit() != 0 {
                    changes.push(Delta::Create(listed));
                }
                continue;
            }
        };
        let Some(logged) = logged.get(group) else {
            continue;
        };
        if logged.inserted.contains(&id) {
            changes.push(Delta::Create(listed));
        } else if logged.updated.contains(&id) {
            changes.push(Delta::Update(listed));
        }
    }
    Ok(Ok(()))
}

async fn shared_changes<'t>(
    server: &Server,
    ctx: &EwsContext,
    listing: Option<&'t SharedListing>,
    base: &SharedBases,
    changes: &mut Vec<Delta<'t>>,
) -> trc::Result<Result<(), Status<'static>>> {
    let Some(listing) = listing else {
        if !base.is_empty() {
            changes.extend(delete_of(ctx.account.account_id, shared_root()));
        }
        return Ok(Ok(()));
    };
    if base.is_empty() {
        create_shared(listing, changes);
        return Ok(Ok(()));
    }
    changes.extend(
        base.iter()
            .filter(|base| {
                !listing
                    .groups()
                    .any(|(_, _, shared)| shared.mailbox.account_id == base.account)
            })
            .filter_map(|base| delete_of(base.account, group_root())),
    );
    for (slot, group_ctx, shared) in listing.groups() {
        let account = shared.mailbox.account_id;
        match base
            .iter()
            .find(|base| base.account == account && base.groups != [0; GROUPS])
        {
            Some(base) => {
                let base = TreeBase {
                    groups: base.groups,
                    synthetic: 0,
                    current_synthetic: 0,
                };
                if let Err(status) = tree_changes(
                    server,
                    group_ctx,
                    &shared.tree,
                    group_root(),
                    slot,
                    base,
                    changes,
                )
                .await?
                {
                    return Ok(Err(status));
                }
            }
            None => create_group(slot, shared, changes),
        }
    }
    Ok(Ok(()))
}

fn create_shared<'t>(listing: &'t SharedListing, changes: &mut Vec<Delta<'t>>) {
    changes.push(Delta::Create(listing.root()));
    for (slot, _, shared) in listing.groups() {
        create_group(slot, shared, changes);
    }
}

fn create_group<'t>(slot: Slot, shared: &'t SharedTree, changes: &mut Vec<Delta<'t>>) {
    changes.extend(
        shared
            .tree
            .get(group_root())
            .into_iter()
            .chain(shared.listed())
            .map(|entry| Delta::Create(Listed { slot, entry })),
    );
}

fn delete_of(account: u32, node: FolderNode) -> Option<Delta<'static>> {
    node.object_id()
        .map(|(kind, id)| Delta::Delete { account, kind, id })
}

fn shared_bases(listing: &SharedListing) -> SharedBases {
    let mut bases = SharedBases::new();
    bases.extend(
        listing
            .groups()
            .map(|(_, _, shared)| SharedBase {
                account: shared.mailbox.account_id,
                groups: groups_of(&shared.tree.version()),
            })
            .take(SHARED_ACCOUNTS_MAX),
    );
    bases.sort_unstable_by_key(|base| base.account);
    bases
}

fn shared_digest(bases: &SharedBases) -> u64 {
    if bases.is_empty() {
        return 0;
    }
    bases.iter().fold(SHARED_DIGEST_SEED, |seed, base| {
        base.groups.iter().fold(
            xxh3_64_with_seed(&base.account.to_le_bytes(), seed),
            |seed, group| xxh3_64_with_seed(&group.to_le_bytes(), seed),
        )
    }) | 1
}

fn reaches_shared(ctx: &EwsContext, root: &FolderEntry) -> bool {
    ctx.targets_caller()
        && matches!(
            root.node,
            FolderNode::Special(SpecialFolder::Root | SpecialFolder::IpmSubtree)
        )
}

fn groups_of(version: &HierarchyVersion) -> [u64; GROUPS] {
    [
        version.mail,
        version.calendar,
        version.address_book,
        version.virtual_change,
    ]
}

fn root_key(special: Option<SpecialFolder>, node: FolderNode) -> u32 {
    match (special, node) {
        (
            Some(special),
            FolderNode::Stored(FolderRef {
                kind: FolderKind::Calendar | FolderKind::AddressBook,
                ..
            }),
        )
        | (Some(special), FolderNode::Special(_))
        | (None, FolderNode::Special(special)) => ROOT_SPECIAL_BASE | u32::from(special.code()),
        (_, FolderNode::Stored(FolderRef { kind, id })) => {
            ((kind as u32) << ROOT_KIND_SHIFT) | (id & ROOT_ID_MASK)
        }
    }
}

fn invalid_state() -> Status<'static> {
    Status::error(ResponseCode::ErrorInvalidSyncStateData, INVALID_STATE)
}

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../../../stalwart-tests/unit/exchange/src/ews/folder/sync/tests.rs"]
mod tests;
