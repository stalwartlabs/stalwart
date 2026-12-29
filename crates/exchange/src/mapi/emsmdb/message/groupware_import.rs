/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

use super::{
    groupware_save::{CalendarItem, GroupwareFolder, card_error, event_error},
    import::ImportSave,
    save::{MarkSource, SaveTarget, Saved},
};
use crate::{
    cache::ExchangeCacheFetch,
    eas::folder_sync::MAX_STATE_ATTEMPTS,
    folders::{FolderNode, access::ItemWrite},
    mapi::{
        emsmdb::{
            execute::{RopContext, RopError},
            ics::stream::Versions,
            staged::ImportResolution,
            state::MessageObject,
        },
        ids::{IdSpace, MapiId},
    },
    store::{
        FolderRef,
        account::ExchangeAccountStore,
        alias::{GroupwareAlias, GroupwareKind, set_groupware_alias},
        object::{
            ConflictState, ExchangeObject, ExchangeObjectStore, ExchangeObjectWrite, ObjectVersion,
            OwnerStamp,
        },
    },
};
use common::cache::exchange::GroupwarePlacement;
use exchange_proto::{
    common::Guid,
    convert::ical::meeting_uid,
    ics::Pcl,
    ids::{Gid, Globcnt},
    mapi::ErrorCode,
};
use groupware::{
    cache::GroupwareCache,
    calendar::{
        event::{validate::EventUids, writer::EventWriteError},
        privacy::EventViewer,
    },
    contact::writer::{CardUids, CardWriteError},
};
use std::mem;
use store::write::{BatchBuilder, PendingId};
use trc::{AddContext, EventType, LimitEvent};
use types::collection::SyncCollection;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(in crate::mapi::emsmdb) enum PinnedRow {
    New,
    Existing,
    Restored,
}

enum ImportWrite {
    Create(String),
    Replace(String, u32),
    Adopt(u32, MarkSource),
    Match(u32),
    Edit(u32),
}

impl RopContext<'_, '_> {
    pub(super) async fn save_groupware_import(
        &mut self,
        message: &MessageObject,
        folder: GroupwareFolder,
        mut target: SaveTarget<'_>,
        (collector, mut import): (u32, ImportSave),
    ) -> Result<Saved, RopError> {
        let kind = folder.kind();
        let node = FolderNode::Stored(FolderRef {
            kind: kind.folder_kind(),
            id: folder.container(),
        });
        if target.base.is_some() {
            target.unseen = target.unseen
                && self
                    .is_unseen(message.mailbox_id, folder, import.stored_change, collector)
                    .await?;
            let saved = self.save_groupware(message, folder, target, None).await?;
            if self
                .import_recorded(message.mailbox_id, node, &saved)
                .await?
            {
                let version = self
                    .pinned_version(message.mailbox_id, folder, &saved, import.version)
                    .await?;
                self.pin_groupware_version(
                    message.mailbox_id,
                    (kind, saved.id.id),
                    saved.change.or(import.stored_change),
                    (version, PinnedRow::Existing),
                )
                .await;
            }
            return Ok(match MapiId::from_counter(message.message) {
                Some(client) => Saved {
                    id: client,
                    ..saved
                },
                None => saved,
            });
        }
        let placement = import
            .item
            .map(|key| GroupwarePlacement::new(kind.folder(folder.container()), key));
        let space = IdSpace::of_groupware(kind);
        let mut write = self
            .import_write(message, folder, (placement, import.source), collector)
            .await?;
        if matches!(
            write,
            ImportWrite::Replace(..)
                | ImportWrite::Adopt(..)
                | ImportWrite::Match(_)
                | ImportWrite::Edit(_)
        ) && !ItemWrite::Edit.permitted(self.request.access_token, node)
        {
            return Err(RopError::Code(ErrorCode::ACCESS_DENIED));
        }
        let stored = |document_id| MapiId::new(space, document_id);
        let existing = match write {
            ImportWrite::Adopt(document_id, MarkSource::Stored) => Some((
                document_id,
                self.loaded_change(message, stored(document_id)).await?,
            )),
            ImportWrite::Replace(_, document_id) => Some((
                document_id,
                self.stored_change(message.mailbox_id, (kind, document_id))
                    .await?,
            )),
            _ => None,
        };
        if let Some((document_id, change_id)) = existing
            && self
                .is_unseen(message.mailbox_id, folder, change_id, collector)
                .await?
        {
            if let ImportWrite::Adopt(_, marks) = write {
                target.marks = marks;
            }
            write = ImportWrite::Match(document_id);
        }
        let (saved, alias, row) = match write {
            ImportWrite::Create(uid) => (
                self.save_groupware(message, folder, target, Some(uid))
                    .await?,
                true,
                PinnedRow::New,
            ),
            ImportWrite::Replace(uid, document_id) => {
                match self
                    .save_groupware(message, folder, target, Some(uid))
                    .await
                {
                    Err(RopError::Code(ErrorCode::DUPLICATE_NAME)) => {
                        let (saved, row) = self
                            .save_matched(
                                message,
                                (folder, node),
                                target,
                                (document_id, placement, collector),
                                &mut import,
                            )
                            .await?;
                        (saved, true, row)
                    }
                    saved => (saved?, true, PinnedRow::New),
                }
            }
            ImportWrite::Adopt(document_id, marks) => {
                let saved = self
                    .save_existing(
                        message,
                        folder,
                        SaveTarget { marks, ..target },
                        stored(document_id),
                    )
                    .await?;
                let row = if saved.restored && saved.unchanged {
                    let replica = self.store_guids(message.mailbox_id).await?.replica;
                    self.forget_seen_change(
                        collector,
                        saved.change,
                        (replica, folder.change_space()),
                    )?;
                    PinnedRow::Restored
                } else {
                    PinnedRow::Existing
                };
                (saved, true, row)
            }
            ImportWrite::Match(document_id) => {
                let (saved, row) = self
                    .save_matched(
                        message,
                        (folder, node),
                        target,
                        (document_id, placement, collector),
                        &mut import,
                    )
                    .await?;
                (saved, true, row)
            }
            ImportWrite::Edit(document_id) => (
                self.save_existing(message, folder, target, stored(document_id))
                    .await?,
                false,
                PinnedRow::Existing,
            ),
        };
        if !self
            .import_recorded(message.mailbox_id, node, &saved)
            .await?
        {
            return Ok(saved);
        }
        let document_id = saved.id.id;
        if let Some(placement) = placement {
            if alias {
                self.store_client_key(
                    message.mailbox_id,
                    folder,
                    (document_id, placement),
                    collector,
                )
                .await?;
            } else {
                self.record_stream_alias(collector, document_id, placement)?;
            }
        }
        let version = self
            .pinned_version(message.mailbox_id, folder, &saved, import.version)
            .await?;
        self.pin_groupware_version(
            message.mailbox_id,
            (kind, document_id),
            saved.change.or(import.stored_change),
            (version, row),
        )
        .await;
        Ok(match import.item.filter(|key| key.is_local()) {
            Some(key) => Saved {
                id: MapiId::new(IdSpace::Email, key.item),
                ..saved
            },
            None => saved,
        })
    }

    async fn is_unseen(
        &mut self,
        account_id: u32,
        folder: GroupwareFolder,
        change_id: Option<u64>,
        collector: u32,
    ) -> Result<bool, RopError> {
        let Some(cn) = change_id.and_then(|change_id| folder.change_space().cn(change_id.max(1)))
        else {
            return Ok(false);
        };
        let replica = self.store_guids(account_id).await?.replica;
        Ok(!self.collector_seen(collector, replica, cn)?)
    }

    async fn loaded_change(
        &mut self,
        message: &MessageObject,
        stored: MapiId,
    ) -> Result<Option<u64>, RopError> {
        let stored = MessageObject {
            message: stored.counter(),
            staged: None,
            ..message.clone()
        };
        self.message_root(&stored).await?;
        Ok(self.loaded_for(&stored).and_then(|loaded| loaded.change))
    }

    async fn store_client_key(
        &mut self,
        account_id: u32,
        folder: GroupwareFolder,
        (document_id, placement): (u32, GroupwarePlacement),
        collector: u32,
    ) -> Result<(), RopError> {
        set_groupware_alias(
            self.request.server,
            account_id,
            GroupwareAlias {
                kind: folder.kind(),
                container: folder.container(),
                document_id,
                key: placement.key(),
            },
        )
        .await
        .caused_by(trc::location!())?;
        self.record_stream_alias(collector, document_id, placement)
    }

    async fn import_recorded(
        &mut self,
        account_id: u32,
        node: FolderNode,
        saved: &Saved,
    ) -> Result<bool, RopError> {
        Ok(!saved.unchanged
            || self
                .view_rights(account_id)
                .await?
                .of(node)
                .edits_items(node))
    }

    async fn pinned_version(
        &mut self,
        account_id: u32,
        folder: GroupwareFolder,
        saved: &Saved,
        uploaded: ConflictState,
    ) -> Result<ConflictState, RopError> {
        let Some(cn) = saved
            .change
            .filter(|_| saved.restored)
            .and_then(|change_id| folder.change_space().cn(change_id))
        else {
            return Ok(uploaded);
        };
        let replica = self.store_guids(account_id).await?.replica;
        let pcl = Pcl::decode(&uploaded.pcl).unwrap_or_default();
        Ok(Versions::merged(cn.xid(replica), pcl).conflict())
    }

    pub(in crate::mapi::emsmdb) async fn pin_groupware_version(
        &mut self,
        account_id: u32,
        item: (GroupwareKind, u32),
        change_id: Option<u64>,
        pinned: (ConflictState, PinnedRow),
    ) {
        let Some(change_id) = change_id else {
            return;
        };
        if let Err(err) = self
            .write_groupware_version(account_id, item, change_id, pinned)
            .await
        {
            trc::error!(
                err.account_id(account_id)
                    .document_id(item.1)
                    .details("Failed to store the client version of a groupware import")
                    .caused_by(trc::location!())
            );
        }
    }

    async fn write_groupware_version(
        &mut self,
        account_id: u32,
        (kind, document_id): (GroupwareKind, u32),
        change_id: u64,
        (conflict, row): (ConflictState, PinnedRow),
    ) -> trc::Result<()> {
        let server = self.request.server;
        let owner = server
            .exchange_quota_owner(self.request.access_token, account_id)
            .await?;
        let max_size = server.core.exchange.max_object_size;
        let collection = kind.collection();
        let mut unread = row == PinnedRow::New;
        for _ in 0..MAX_STATE_ATTEMPTS {
            let previous = if mem::take(&mut unread) {
                None
            } else {
                server
                    .exchange_object(account_id, collection, document_id)
                    .await
                    .caused_by(trc::location!())?
            };
            if previous
                .as_ref()
                .and_then(|previous| previous.version.change_id())
                .is_some_and(|pinned| pinned > change_id)
            {
                return Ok(());
            }
            let next = match &previous {
                Some(previous) => previous.deserialize::<ExchangeObject>()?,
                None => ExchangeObject::default(),
            };
            let mut batch = BatchBuilder::new();
            let built = ExchangeObjectWrite {
                owner,
                collection,
                document_id: PendingId::Assigned(document_id),
                stamp: OwnerStamp::Logged,
                version: ObjectVersion::ClientAt {
                    conflict: conflict.clone(),
                    change_id,
                },
                previous: previous.as_ref(),
                next: Some(next),
                max_size,
            }
            .build(&mut batch);
            match built {
                Ok(()) => {}
                Err(err) if err.matches(EventType::Limit(LimitEvent::SizeRequest)) => {
                    return Ok(());
                }
                Err(err) => return Err(err),
            }
            if row == PinnedRow::Restored {
                batch
                    .with_account_id(account_id)
                    .with_collection(collection)
                    .with_document(document_id)
                    .log_item_update(SyncCollection::from(collection), None);
            }
            match server.commit_batch(batch).await {
                Ok(_) => {
                    if previous.is_none() {
                        server.mark_exchange_stale(account_id);
                        self.invalidate_mailbox();
                    }
                    return Ok(());
                }
                Err(err) if err.is_assertion_failure() => {}
                Err(err) => return Err(err),
            }
        }
        Ok(())
    }

    async fn save_existing(
        &mut self,
        message: &MessageObject,
        folder: GroupwareFolder,
        target: SaveTarget<'_>,
        stored: MapiId,
    ) -> Result<Saved, RopError> {
        let existing = MessageObject {
            message: stored.counter(),
            ..message.clone()
        };
        let target = SaveTarget {
            base: Some(stored),
            ..target
        };
        self.save_groupware(&existing, folder, target, None).await
    }

    async fn save_matched(
        &mut self,
        message: &MessageObject,
        (folder, node): (GroupwareFolder, FolderNode),
        target: SaveTarget<'_>,
        (document_id, placement, collector): (u32, Option<GroupwarePlacement>, u32),
        import: &mut ImportSave,
    ) -> Result<(Saved, PinnedRow), RopError> {
        let kind = folder.kind();
        let stored = MapiId::new(IdSpace::of_groupware(kind), document_id);
        let resolved = self
            .resolve_uid_match(
                &MessageObject {
                    message: stored.counter(),
                    staged: None,
                    ..message.clone()
                },
                (kind, document_id),
                folder.change_space(),
                (import.source, &import.version, import.flags),
            )
            .await;
        if let (Err(RopError::Code(ErrorCode::SYNC_CONFLICT)), Some(placement)) =
            (&resolved, placement)
            && self
                .stream_aliases(collector)?
                .placement(placement.folder().kind, document_id)
                != Some(placement)
            && self
                .view_rights(message.mailbox_id)
                .await?
                .of(node)
                .edits_items(node)
        {
            self.store_client_key(
                message.mailbox_id,
                folder,
                (document_id, placement),
                collector,
            )
            .await?;
            self.invalidate_mailbox();
        }
        let (version, resolution) = resolved?;
        import.version = version;
        let change_id = self.loaded_change(message, stored).await?;
        let target = SaveTarget {
            unseen: resolution == ImportResolution::Merged
                && self
                    .is_unseen(message.mailbox_id, folder, change_id, collector)
                    .await?,
            ..target
        };
        let saved = self.save_existing(message, folder, target, stored).await?;
        let row = if saved.restored && saved.unchanged {
            PinnedRow::Restored
        } else {
            PinnedRow::Existing
        };
        let saved = Saved {
            restored: saved.restored || resolution == ImportResolution::Merged,
            ..saved
        };
        Ok((saved, row))
    }

    async fn import_write(
        &mut self,
        message: &MessageObject,
        folder: GroupwareFolder,
        (placement, source): (Option<GroupwarePlacement>, Gid),
        collector: u32,
    ) -> Result<ImportWrite, RopError> {
        let account_id = message.mailbox_id;
        let uid = self.import_uid(message, folder, source).await?;
        let collection = match folder {
            GroupwareFolder::AddressBook(_) => SyncCollection::AddressBook,
            GroupwareFolder::Calendar(..) => SyncCollection::Calendar,
        };
        let resources = self
            .request
            .server
            .fetch_groupware_resources(account_id, account_id, collection)
            .await
            .caused_by(trc::location!())?;
        let holder = match folder {
            GroupwareFolder::AddressBook(address_book) => {
                match resources.assert_unique_card_uid(address_book, &uid, None) {
                    Ok(()) => None,
                    Err(CardWriteError::UidConflict { document_id, .. }) => Some(document_id),
                    Err(err) => return Err(card_error(err)),
                }
            }
            GroupwareFolder::Calendar(calendar, _) => {
                match resources.assert_unique_event_uid(
                    calendar,
                    &uid,
                    EventViewer::of(self.request.access_token, account_id),
                    None,
                ) {
                    Ok(()) => None,
                    Err(EventWriteError::UidConflict { document_id, .. }) => Some(document_id),
                    Err(err) => return Err(event_error(err)),
                }
            }
        };
        let Some(document_id) = holder else {
            return Ok(ImportWrite::Create(uid));
        };
        let current = folder.kind().folder(folder.container());
        let kind = current.kind;
        let streamed = self.stream_aliases(collector)?.placement(kind, document_id);
        let aliased = match streamed {
            Some(aliased) => Some(aliased),
            None => self
                .mailbox(account_id)
                .await?
                .exchange
                .groupware_aliases
                .placement(kind, document_id),
        };
        let local = placement.is_some_and(|placement| placement.key().is_local());
        let event = matches!(folder, GroupwareFolder::Calendar(_, CalendarItem::Event));
        match aliased {
            _ if !local
                && self
                    .view_rights(account_id)
                    .await?
                    .hides(&resources, document_id) =>
            {
                Ok(ImportWrite::Create(uid))
            }
            None if local => Ok(ImportWrite::Adopt(document_id, MarkSource::Stored)),
            None if event => Ok(ImportWrite::Replace(uid, document_id)),
            None => Ok(ImportWrite::Match(document_id)),
            Some(aliased) if Some(aliased) == placement => Ok(if local {
                ImportWrite::Edit(document_id)
            } else {
                ImportWrite::Match(document_id)
            }),
            Some(aliased)
                if aliased.folder() != current
                    && !resources.item_by_id(document_id).is_some_and(|item| {
                        item.child_names()
                            .iter()
                            .any(|name| name.parent_id == aliased.folder().id)
                    }) =>
            {
                Ok(if local {
                    ImportWrite::Adopt(document_id, MarkSource::Uploaded)
                } else {
                    ImportWrite::Match(document_id)
                })
            }
            Some(_) if !local => Ok(ImportWrite::Create(uid)),
            Some(_) => Err(RopError::Code(ErrorCode::SYNC_CONFLICT)),
        }
    }

    async fn import_uid(
        &mut self,
        message: &MessageObject,
        folder: GroupwareFolder,
        source: Gid,
    ) -> Result<String, RopError> {
        if let GroupwareFolder::Calendar(_, CalendarItem::Event) = folder
            && let Some(uid) = meeting_uid(&self.staged_message(message)?.content.props)
        {
            return Ok(uid.into_owned());
        }
        let guids = self.store_guids(message.mailbox_id).await?;
        let mailbox = if source.guid == guids.replica {
            guids.mailbox
        } else {
            source.guid.0
        };
        Ok(client_uid(mailbox, source.counter))
    }
}

fn client_uid(mailbox: Guid, counter: Globcnt) -> String {
    format!(
        "{:032x}-{:012x}",
        u128::from_be_bytes(mailbox.0),
        counter.get()
    )
}
