/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

pub mod groupware_log;
pub mod scan;
pub mod stream;
pub mod subscription;

use super::{
    context::EwsContext,
    folder::{
        FolderSelector, folder_id, folder_not_found, resolve_folder, shared::names_shared_root,
        special_of,
    },
    item::{EmailIds, mail_allowed},
    reply::{RESPONSE_CAPACITY, ews_response},
    target::admitted,
};
use crate::{
    folders::{
        ContainerClass, FolderNode, FolderTree,
        shared::{group_root, is_listed, shared_mailboxes},
    },
    session::ExchangeSessionSlot,
    store::{FolderKind, FolderRef},
};
use common::{
    MessageStoreCache, Server, cache::exchange_sessions::ExchangeSessionLimit,
    network::memory::MemoryClass,
};
use email::cache::{MessageCacheFetch, email::MessageCacheAccess};
use exchange_proto::{
    common::time::UtcSeconds,
    ews::{
        MessageResult, Operation, Status,
        requests::notification::{GetEvents, Subscribe, Unsubscribe},
        responses::notification::{
            Event, EventObject, GetEventsMessage, MovedEvent, Notification, ObjectEvent,
            SubscribeMessage,
        },
        schema::ResponseCode,
        types::{
            ids::{
                BaseFolderId, DistinguishedFolderId, EwsIdStr, FolderId, ItemId, SubscriptionId,
                Watermark,
            },
            subscription::{EventTypes, SubscriptionFolders, SubscriptionRequest},
            value::DateTime,
        },
    },
    ids::{
        ews::{EwsObjectId, EwsSubscriptionId, EwsSubscriptionKind, EwsWatermark},
        token::ObjectKind,
    },
};
use groupware::cache::GroupwareCache;
use groupware_log::{GROUPWARE_KINDS, GroupwareScan, KINDS};
use http_proto::HttpResponse;
use hyper::header::SET_COOKIE;
use scan::{Cursor, Place, ScanEvent, ScanInput, ScanObject, Scope};
use smallvec::SmallVec;
use std::{borrow::Cow, slice, sync::Arc, time::Duration};
use store::{rand, write::now};
use subscription::{
    AccountEvent, Batch, Cursors, Delivery, EwsSubscription, EwsTombstone, NewSubscription, Next,
    STREAMING_IDLE_TTL, ServerBusy, TOMBSTONE_TTL, Watch, Watches,
};

const PUSH_UNSUPPORTED: &str =
    "Push notifications are not supported; use pull or streaming subscriptions.";
const NOT_FOUND: &str = "The specified subscription was not found.";
const ACCESS_DENIED: &str =
    "The subscription was created by another account or with another data scope.";
const DELEGATE_ACCESS: &str = "Subscriptions can only be created on the caller's own mailbox.";
const INVALID_WATERMARK: &str = "The watermark is invalid.";
const NOT_PULL: &str = "The subscription is not a pull subscription.";
const TOO_MANY: &str = "The account has too many subscriptions.";
const BUSY: &str = "The server cannot hold more subscription state right now.";
const AFFINITY_COOKIE: &str = "X-BackEndOverrideCookie";
const SECONDS_PER_MINUTE: u64 = 60;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Lookup {
    NotFound,
    Denied,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct InvalidWatermark;

enum Found {
    Live(Arc<EwsSubscription>),
    Tombstone(Arc<EwsSubscription>),
    Gone,
}

pub(crate) struct Snapshot {
    pub messages: Arc<MessageStoreCache>,
    pub ids: EmailIds,
    pub tree: Arc<FolderTree>,
    pub groupware: [Option<GroupwareScan>; GROUPWARE_KINDS],
}

pub(crate) struct AccountSnapshot {
    pub account_id: u32,
    pub mail: bool,
    pub snapshot: Snapshot,
}

pub(crate) struct Snapshots(SmallVec<[AccountSnapshot; 1]>);

pub(crate) type Accounts = SmallVec<[u32; 4]>;

impl Snapshot {
    pub async fn load(server: &Server, ctx: &EwsContext) -> trc::Result<Self> {
        let account_id = ctx.account.account_id;
        let mut groupware = [None, None];
        for (slot, (kind, collection, data_type)) in groupware.iter_mut().zip(KINDS) {
            if ctx.account.data_types.contains(data_type) {
                *slot = Some(GroupwareScan {
                    kind,
                    collection,
                    resources: server
                        .fetch_groupware_resources(account_id, account_id, collection)
                        .await?,
                    log: None,
                });
            }
        }
        Ok(Snapshot {
            tree: ctx.folder_tree(server).await?,
            messages: server.get_cached_messages(account_id).await?,
            ids: EmailIds::load(server, ctx).await?,
            groupware,
        })
    }

    pub async fn load_logs(
        &mut self,
        server: &Server,
        account_id: u32,
        subscriptions: &[Arc<EwsSubscription>],
    ) -> trc::Result<()> {
        for (index, slot) in self.groupware.iter_mut().enumerate() {
            if let Some(scan) = slot {
                let windows = subscriptions
                    .iter()
                    .filter_map(|subscription| subscription.groupware_window(account_id, index));
                scan.load_log(server, account_id, windows).await?;
            }
        }
        Ok(())
    }

    pub fn is_behind(&self) -> bool {
        self.groupware
            .iter()
            .flatten()
            .any(GroupwareScan::is_behind)
    }

    fn scoped_input<'x>(&'x self, scope: &'x Scope, mail: bool, now: u64) -> ScanInput<'x> {
        ScanInput {
            messages: &self.messages,
            exchange: self.ids.exchange(),
            tree: &self.tree,
            scope,
            mail,
            now,
            groupware: self
                .groupware
                .each_ref()
                .map(|slot| slot.as_ref().map(GroupwareScan::input)),
        }
    }

    fn object(&self, object: ScanObject, live: bool) -> EventObject<'static> {
        match object {
            ScanObject::Item { mailbox, identity } if live => {
                let document_id = self.ids.current(mailbox, identity).document_id;
                let change_id = self
                    .messages
                    .email_by_id(&document_id)
                    .map_or(0, |message| message.change_id());
                EventObject::Item(self.ids.identity_item_id(mailbox, identity, change_id))
            }
            ScanObject::Item { mailbox, identity } => {
                EventObject::Item(self.ids.deleted_id(mailbox, identity))
            }
            ScanObject::Groupware {
                kind,
                container,
                document,
            } => EventObject::Item(ItemId {
                id: EwsIdStr::Minted(
                    EwsObjectId::Item {
                        account: self.ids.account_id(),
                        kind: self.groupware_object_kind(kind, container),
                        container,
                        id: document,
                    }
                    .encode(),
                ),
                change_key: None,
            }),
            ScanObject::Folder(node) => EventObject::Folder(self.folder(node, live)),
        }
    }

    fn groupware_object_kind(&self, kind: FolderKind, container: u32) -> ObjectKind {
        let node = FolderNode::Stored(FolderRef {
            kind,
            id: container,
        });
        match (kind, self.tree.get(node).map(|entry| &entry.class)) {
            (FolderKind::AddressBook, _) => ObjectKind::Contact,
            (_, Some(ContainerClass::Task)) => ObjectKind::Task,
            _ => ObjectKind::Event,
        }
    }

    fn folder(&self, node: FolderNode, live: bool) -> FolderId<'static> {
        let change_id = self.tree.get(node).map_or(0, |entry| entry.change_id);
        let id = folder_id(self.ids.account_id(), node, change_id);
        if live && self.tree.get(node).is_some() {
            id
        } else {
            FolderId {
                change_key: None,
                ..id
            }
        }
    }
}

impl Snapshots {
    pub async fn load(server: &Server, ctx: &EwsContext, accounts: &[u32]) -> trc::Result<Self> {
        let mut loaded = SmallVec::with_capacity(accounts.len());
        for &account_id in accounts {
            if account_id == ctx.account.account_id {
                loaded.push(AccountSnapshot {
                    account_id,
                    mail: mail_allowed(ctx).is_ok(),
                    snapshot: Snapshot::load(server, ctx).await?,
                });
            } else if let Some(group) = admitted(server, ctx, account_id).await? {
                loaded.push(AccountSnapshot {
                    account_id,
                    mail: mail_allowed(&group).is_ok(),
                    snapshot: Snapshot::load(server, &group).await?,
                });
            }
        }
        Ok(Snapshots(loaded))
    }

    pub fn get(&self, account_id: u32) -> Option<&AccountSnapshot> {
        self.0.iter().find(|loaded| loaded.account_id == account_id)
    }

    pub async fn load_logs(
        &mut self,
        server: &Server,
        subscriptions: &[Arc<EwsSubscription>],
    ) -> trc::Result<()> {
        for loaded in &mut self.0 {
            loaded
                .snapshot
                .load_logs(server, loaded.account_id, subscriptions)
                .await?;
        }
        Ok(())
    }

    pub fn is_behind(&self) -> bool {
        self.0.iter().any(|loaded| loaded.snapshot.is_behind())
    }

    pub fn inputs<'x>(
        &'x self,
        subscription: &'x EwsSubscription,
        now: u64,
    ) -> SmallVec<[Option<ScanInput<'x>>; 1]> {
        subscription
            .watches
            .iter()
            .map(|watch| {
                self.get(watch.account_id)
                    .map(|loaded| loaded.snapshot.scoped_input(&watch.scope, watch.mail, now))
            })
            .collect()
    }

    pub fn notification(
        &self,
        subscription: &EwsSubscription,
        batch: &Batch,
    ) -> Notification<'static> {
        let watermark = |seq| {
            Some(Watermark(Cow::Owned(
                subscription.watermark(seq).encode().as_str().into(),
            )))
        };
        let timestamp = DateTime::utc(UtcSeconds(
            i64::try_from(batch.timestamp).unwrap_or(i64::MAX),
        ));
        let mut events = batch
            .events
            .iter()
            .enumerate()
            .filter_map(|(index, AccountEvent { account_id, event })| {
                let snapshot = &self.get(*account_id)?.snapshot;
                let object = |place: &Place, live: bool| ObjectEvent {
                    watermark: watermark(batch.watermark(index)),
                    timestamp,
                    object: snapshot.object(place.object, live),
                    parent_folder_id: snapshot.folder(place.parent, true),
                };
                Some(match event {
                    ScanEvent::Created(place) => Event::Created(object(place, true)),
                    ScanEvent::NewMail(place) => Event::NewMail(object(place, true)),
                    ScanEvent::Deleted(place) => Event::Deleted(object(place, false)),
                    ScanEvent::Modified { place, unread } => Event::Modified {
                        event: object(place, true),
                        unread_count: unread
                            .map(|unread| i32::try_from(unread).unwrap_or(i32::MAX)),
                    },
                    ScanEvent::Moved { to, from } => Event::Moved(MovedEvent {
                        event: object(to, true),
                        old_object: snapshot.object(from.object, false),
                        old_parent_folder_id: snapshot.folder(from.parent, true),
                    }),
                })
            })
            .collect::<Vec<_>>();
        if events.is_empty() {
            events.push(Event::Status {
                watermark: watermark(batch.watermark(batch.events.len().saturating_sub(1))),
            });
        }
        Notification {
            subscription_id: SubscriptionId(Cow::Owned(subscription.id.encode().as_str().into())),
            previous_watermark: watermark(batch.previous),
            more_events: Some(batch.more),
            events,
        }
    }
}

pub(crate) fn accounts_of(subscriptions: &[Arc<EwsSubscription>]) -> Accounts {
    let mut accounts = Accounts::new();
    for account_id in subscriptions
        .iter()
        .flat_map(|subscription| subscription.accounts())
    {
        if !accounts.contains(&account_id) {
            accounts.push(account_id);
        }
    }
    accounts
}

async fn group_accounts(server: &Server, ctx: &EwsContext) -> trc::Result<Accounts> {
    if !ctx.targets_caller() {
        return Ok(Accounts::new());
    }
    Ok(shared_mailboxes(server, &ctx.caller)
        .await?
        .into_iter()
        .map(|mailbox| mailbox.account_id)
        .collect())
}

pub(crate) fn lookup(
    server: &Server,
    ctx: &EwsContext,
    principal: u32,
    id: &SubscriptionId<'_>,
) -> Result<Arc<EwsSubscription>, Lookup> {
    let key = EwsSubscriptionId::decode(id.0.as_ref())
        .filter(|key| key.account == ctx.account.account_id)
        .ok_or(Lookup::NotFound)?;
    let subscription = match find(server, key.account, key.id, now()) {
        Found::Live(subscription) if subscription.id == key => subscription,
        Found::Live(_) | Found::Tombstone(_) | Found::Gone => return Err(Lookup::NotFound),
    };
    if subscription.owner == principal && subscription.data_types == ctx.account.data_types {
        Ok(subscription)
    } else {
        Err(Lookup::Denied)
    }
}

fn find(server: &Server, account_id: u32, id: u128, now: u64) -> Found {
    if let Some(subscription) = server.exchange_session::<EwsSubscription>(account_id, id)
        && !subscription.is_closed()
    {
        if subscription.touch(now) {
            return Found::Live(subscription);
        }
        server.remove_exchange_session::<EwsSubscription>(account_id, id);
        bury(server, subscription, now);
    }
    match server.exchange_session::<EwsTombstone>(account_id, id) {
        Some(tombstone) if now < tombstone.until => {
            Found::Tombstone(tombstone.subscription.clone())
        }
        Some(_) => {
            server.remove_exchange_session::<EwsTombstone>(account_id, id);
            Found::Gone
        }
        None => Found::Gone,
    }
}

fn bury(server: &Server, subscription: Arc<EwsSubscription>, now: u64) {
    subscription.bury(now);
    let until = subscription.tombstone_until();
    if until > now {
        let (account_id, id) = (subscription.id.account, subscription.id.id);
        let _ = server.insert_exchange_session_evicting(
            account_id,
            id,
            Arc::new(EwsTombstone {
                subscription,
                until,
            }),
            Duration::from_secs(until - now),
        );
    }
}

impl Lookup {
    fn status(self) -> Status<'static> {
        match self {
            Lookup::NotFound => Status::error(ResponseCode::ErrorSubscriptionNotFound, NOT_FOUND),
            Lookup::Denied => {
                Status::error(ResponseCode::ErrorSubscriptionAccessDenied, ACCESS_DENIED)
            }
        }
    }
}

pub(crate) async fn subscribe(
    server: &Server,
    ctx: &EwsContext,
    principal: u32,
    request: &Subscribe<'_>,
) -> trc::Result<HttpResponse> {
    let outcome = match &request.subscription {
        SubscriptionRequest::Push { .. } => Err(Status::error(
            ResponseCode::ErrorInvalidOperation,
            PUSH_UNSUPPORTED,
        )),
        SubscriptionRequest::Pull {
            folders,
            events,
            watermark,
            timeout,
        } => {
            create(
                server,
                ctx,
                principal,
                Requested {
                    folders,
                    events: *events,
                    kind: EwsSubscriptionKind::Pull,
                    watermark: watermark.as_ref(),
                    ttl: Duration::from_secs(u64::from(*timeout) * SECONDS_PER_MINUTE),
                },
            )
            .await?
        }
        SubscriptionRequest::Streaming { folders, events } => {
            create(
                server,
                ctx,
                principal,
                Requested {
                    folders,
                    events: *events,
                    kind: EwsSubscriptionKind::Streaming,
                    watermark: None,
                    ttl: STREAMING_IDLE_TTL,
                },
            )
            .await?
        }
    };
    let mut out = Vec::with_capacity(RESPONSE_CAPACITY);
    let mut messages = ctx.envelope(&mut out).shape_a(Operation::Subscribe);
    let created = match outcome {
        Ok(subscription) => {
            messages.message(&MessageResult {
                status: Status::SUCCESS,
                body: Some(SubscribeMessage {
                    subscription_id: SubscriptionId(Cow::Owned(
                        subscription.id.encode().as_str().into(),
                    )),
                    watermark: (!subscription.is_streaming()).then(|| {
                        Watermark(Cow::Owned(
                            subscription
                                .watermark(subscription.current_seq())
                                .encode()
                                .as_str()
                                .into(),
                        ))
                    }),
                }),
            });
            true
        }
        Err(status) => {
            messages.message(&MessageResult::<SubscribeMessage> { status, body: None });
            false
        }
    };
    messages.finish();
    let response = ews_response(out);
    Ok(if created {
        response.with_header(
            SET_COOKIE,
            format!(
                "{AFFINITY_COOKIE}={}; Path=/; Secure; HttpOnly",
                server.core.network.node_id
            ),
        )
    } else {
        response
    })
}

struct Requested<'r, 'a> {
    folders: &'r SubscriptionFolders<'a>,
    events: EventTypes,
    kind: EwsSubscriptionKind,
    watermark: Option<&'r Watermark<'a>>,
    ttl: Duration,
}

async fn create(
    server: &Server,
    ctx: &EwsContext,
    principal: u32,
    requested: Requested<'_, '_>,
) -> trc::Result<Result<Arc<EwsSubscription>, Status<'static>>> {
    let account_id = ctx.account.account_id;
    let groups = group_accounts(server, ctx).await?;
    let mut accounts = Accounts::new();
    accounts.push(account_id);
    let mut mailboxes: SmallVec<[(&str, u32); 2]> = SmallVec::new();
    match requested.folders {
        SubscriptionFolders::All => accounts.extend(groups.iter().copied()),
        SubscriptionFolders::Some(ids) => {
            for id in ids {
                let account = match id {
                    BaseFolderId::Folder(id) => match EwsObjectId::decode(id.id.as_str()) {
                        Some(EwsObjectId::Folder { account, .. }) if groups.contains(&account) => {
                            account
                        }
                        _ => continue,
                    },
                    BaseFolderId::Distinguished(id) => {
                        let Some(address) = mailbox_address(id) else {
                            continue;
                        };
                        if mailboxes
                            .iter()
                            .any(|(known, _)| known.eq_ignore_ascii_case(address))
                        {
                            continue;
                        }
                        let Some(owner) = server
                            .account_id_from_email(address, false)
                            .await?
                            .filter(|owner| *owner == account_id || groups.contains(owner))
                        else {
                            return Ok(Err(Status::error(
                                ResponseCode::ErrorSubscriptionDelegateAccessNotSupported,
                                DELEGATE_ACCESS,
                            )));
                        };
                        mailboxes.push((address, owner));
                        owner
                    }
                };
                if !accounts.contains(&account) {
                    accounts.push(account);
                }
            }
        }
    }
    let snapshots = Snapshots::load(server, ctx, &accounts).await?;
    let Some(own) = snapshots.get(account_id) else {
        return Ok(Err(folder_not_found()));
    };
    let watches: Watches = match requested.folders {
        SubscriptionFolders::All => snapshots
            .0
            .iter()
            .map(|loaded| Watch {
                account_id: loaded.account_id,
                scope: Scope::All,
                mail: loaded.mail,
            })
            .collect(),
        SubscriptionFolders::Some(ids) => {
            let mut nodes: SmallVec<[(u32, FolderNode); 4]> =
                SmallVec::with_capacity(ids.len().min(own.snapshot.tree.len()));
            for id in ids {
                let local;
                let selector = match id {
                    BaseFolderId::Distinguished(id) => {
                        let owner = mailbox_address(id)
                            .and_then(|address| {
                                mailboxes
                                    .iter()
                                    .find(|(known, _)| known.eq_ignore_ascii_case(address))
                            })
                            .map_or(account_id, |(_, owner)| *owner);
                        if owner != account_id {
                            let node = snapshots.get(owner).zip(special_of(id.name)).and_then(
                                |(loaded, special)| {
                                    let node = FolderNode::Special(special);
                                    if node == group_root() {
                                        Some(node)
                                    } else {
                                        loaded
                                            .snapshot
                                            .tree
                                            .special(special)
                                            .filter(|entry| is_listed(entry))
                                            .map(|entry| entry.node)
                                    }
                                },
                            );
                            match node {
                                Some(node) => nodes.push((owner, node)),
                                None => return Ok(Err(folder_not_found())),
                            }
                            continue;
                        }
                        local = DistinguishedFolderId {
                            name: id.name,
                            change_key: None,
                            mailbox: None,
                        };
                        FolderSelector::Distinguished(&local)
                    }
                    BaseFolderId::Folder(id) => FolderSelector::Id(id),
                };
                if let FolderSelector::Id(folder) = selector
                    && let Some(EwsObjectId::Folder { account, kind, id }) =
                        EwsObjectId::decode(folder.id.as_str())
                    && account != account_id
                {
                    let node = snapshots.get(account).and_then(|loaded| {
                        FolderNode::from_object_id(kind, id).filter(|node| {
                            *node == group_root()
                                || loaded.snapshot.tree.get(*node).is_some_and(is_listed)
                        })
                    });
                    match node {
                        Some(node) => nodes.push((account, node)),
                        None => return Ok(Err(folder_not_found())),
                    }
                    continue;
                }
                if names_shared_root(ctx, selector) {
                    continue;
                }
                match resolve_folder(server, ctx, &own.snapshot.tree, selector).await? {
                    Ok(entry) => nodes.push((account_id, entry.node)),
                    Err(status) => return Ok(Err(status)),
                }
            }
            snapshots
                .0
                .iter()
                .filter_map(|loaded| {
                    let held = nodes
                        .iter()
                        .filter(|(account, _)| *account == loaded.account_id)
                        .map(|(_, node)| *node)
                        .collect::<SmallVec<_>>();
                    (!held.is_empty()).then(|| Watch {
                        account_id: loaded.account_id,
                        scope: Scope::folders(held),
                        mail: loaded.mail,
                    })
                })
                .collect()
        }
    };
    let subscription = NewSubscription {
        owner: principal,
        id: EwsSubscriptionId {
            kind: requested.kind,
            account: account_id,
            id: rand::random::<u128>(),
        },
        events: requested.events,
        data_types: ctx.account.data_types,
        ttl: requested.ttl,
    };
    let now = now();
    let resumed = match requested.watermark {
        Some(watermark) => match resume(server, principal, watermark, &subscription, &watches, now)
        {
            Ok(resumed) => Some(resumed),
            Err(InvalidWatermark) => return Ok(Err(invalid_watermark())),
        },
        None => None,
    };
    let (cursors, source) = resumed.unzip();
    let cursors = cursors.unwrap_or_else(|| {
        watches
            .iter()
            .map(|watch| {
                snapshots
                    .get(watch.account_id)
                    .map_or_else(Cursor::default, |loaded| {
                        Cursor::baseline(&loaded.snapshot.scoped_input(
                            &watch.scope,
                            watch.mail,
                            now,
                        ))
                    })
            })
            .collect()
    });
    let (id, ttl) = (subscription.id, subscription.ttl);
    let Ok(subscription) = EwsSubscription::new(
        subscription,
        watches.into_iter().zip(cursors),
        server.memory_reservation(MemoryClass::Read),
        now,
    ) else {
        return Ok(Err(busy()));
    };
    let subscription = Arc::new(subscription);
    Ok(
        match server.insert_exchange_session(
            account_id,
            id.id,
            subscription.clone(),
            ttl.saturating_add(TOMBSTONE_TTL),
        ) {
            Ok(()) => {
                if let Some(source) = source {
                    server.remove_exchange_session::<EwsTombstone>(account_id, source);
                }
                Ok(subscription)
            }
            Err(ExchangeSessionLimit::Account) => Err(Status::error(
                ResponseCode::ErrorExceededSubscriptionCount,
                TOO_MANY,
            )),
            Err(ExchangeSessionLimit::Node) => Err(busy()),
        },
    )
}

fn resume(
    server: &Server,
    principal: u32,
    watermark: &Watermark<'_>,
    subscription: &NewSubscription,
    watches: &Watches,
    now: u64,
) -> Result<(Cursors, u128), InvalidWatermark> {
    let watermark = EwsWatermark::decode(watermark.0.as_ref())
        .filter(|watermark| watermark.account == subscription.id.account)
        .ok_or(InvalidWatermark)?;
    match find(server, watermark.account, watermark.subscription, now) {
        Found::Live(source) | Found::Tombstone(source)
            if source.owner == principal
                && source.watches == *watches
                && source.data_types == subscription.data_types =>
        {
            source
                .cursors_at(watermark.seq)
                .map(|cursors| (cursors, watermark.subscription))
                .ok_or(InvalidWatermark)
        }
        Found::Live(_) | Found::Tombstone(_) | Found::Gone => Err(InvalidWatermark),
    }
}

fn mailbox_address<'r>(id: &'r DistinguishedFolderId<'_>) -> Option<&'r str> {
    id.mailbox
        .as_ref()
        .and_then(|mailbox| mailbox.email_address.as_deref())
        .filter(|address| !address.is_empty())
}

pub(crate) fn busy() -> Status<'static> {
    Status::error(ResponseCode::ErrorServerBusy, BUSY)
}

pub(crate) async fn unsubscribe(
    server: &Server,
    ctx: &EwsContext,
    principal: u32,
    request: &Unsubscribe<'_>,
) -> trc::Result<HttpResponse> {
    let status = match lookup(server, ctx, principal, &request.subscription_id) {
        Ok(subscription) => {
            server.remove_exchange_session::<EwsSubscription>(
                subscription.id.account,
                subscription.id.id,
            );
            bury(server, subscription, now());
            Status::SUCCESS
        }
        Err(err) => err.status(),
    };
    Ok(single(ctx, Operation::Unsubscribe, &status))
}

pub(crate) async fn get_events(
    server: &Server,
    ctx: &EwsContext,
    principal: u32,
    request: &GetEvents<'_>,
) -> trc::Result<HttpResponse> {
    let outcome = match lookup(server, ctx, principal, &request.subscription_id) {
        Ok(subscription) if subscription.is_streaming() => Err(Status::error(
            ResponseCode::ErrorInvalidPullSubscriptionId,
            NOT_PULL,
        )),
        Ok(subscription) => match EwsWatermark::decode(request.watermark.0.as_ref())
            .filter(|watermark| subscription.accepts(watermark))
        {
            Some(watermark) => {
                let watched = slice::from_ref(&subscription);
                let mut snapshots = Snapshots::load(server, ctx, &accounts_of(watched)).await?;
                snapshots.load_logs(server, watched).await?;
                let now = now();
                match subscription.next_batch(
                    &snapshots.inputs(&subscription, now),
                    now,
                    Delivery::Pull {
                        expected: watermark.seq,
                    },
                ) {
                    Ok(Next::Batch(batch) | Next::Replay(batch)) => {
                        Ok(snapshots.notification(&subscription, &batch))
                    }
                    Ok(Next::InvalidWatermark) => Err(invalid_watermark()),
                    Ok(Next::Closed) => Err(Lookup::NotFound.status()),
                    Ok(Next::Empty) | Err(ServerBusy) => Err(busy()),
                }
            }
            None => Err(invalid_watermark()),
        },
        Err(err) => Err(err.status()),
    };
    let mut out = Vec::with_capacity(RESPONSE_CAPACITY);
    let mut messages = ctx.envelope(&mut out).shape_a(Operation::GetEvents);
    match outcome {
        Ok(notification) => messages.message(&MessageResult {
            status: Status::SUCCESS,
            body: Some(GetEventsMessage {
                notification: Some(notification),
            }),
        }),
        Err(status) => messages.message(&MessageResult::<GetEventsMessage> { status, body: None }),
    }
    messages.finish();
    Ok(ews_response(out))
}

fn invalid_watermark() -> Status<'static> {
    Status::error(ResponseCode::ErrorInvalidWatermark, INVALID_WATERMARK)
}

fn single(ctx: &EwsContext, op: Operation, status: &Status<'_>) -> HttpResponse {
    let mut out = Vec::with_capacity(RESPONSE_CAPACITY);
    let mut messages = ctx.envelope(&mut out).shape_a(op);
    messages.begin_message(status).finish();
    messages.finish();
    ews_response(out)
}
