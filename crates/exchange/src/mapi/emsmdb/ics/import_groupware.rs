/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

use super::{
    import::{ImportHeader, MoveOrder, move_versions},
    stream::Versions,
};
use crate::{
    ews::groupware::change_id_of,
    folders::{FolderNode, rights::FolderRights},
    groupware_write::WriteFailure,
    mapi::{
        emsmdb::{
            execute::{MailboxView, RopContext, RopError, RopResult},
            logon::ZERO_REPL_GUID,
            message::{
                edit::GroupwareContainer,
                groupware_import::PinnedRow,
                groupware_move::{GroupwareMove, GroupwareRoute},
            },
            staged::{ImportResolution, MessageImport, StagedMessage},
            state::{FolderObject, MessageObject, UNSAVED},
            store::StoreGuids,
        },
        ids::{ChangeSpace, IdSpace, MapiId},
    },
    store::{
        FolderRef,
        alias::{GroupwareAlias, GroupwareKind, set_groupware_alias},
        object::ConflictState,
    },
};
use common::cache::exchange::{GroupwarePlacement, ItemKey};
use exchange_proto::{
    convert::model::MessageContent,
    ics::flags::ImportFlags,
    ids::{Eid, Gid, ReplId},
    mapi::{
        ErrorCode,
        rop::{
            DecodedRop, requests::SynchronizationImportMessageMove,
            responses::SynchronizationImportMessageMoveResponse,
        },
    },
};
use std::sync::Arc;
use trc::AddContext;
use types::{field::Field, type_state::DataType};

fn is_client_item(gid: &Gid) -> bool {
    MapiId::item_key(Eid::new(ReplId::LOCAL, gid.counter)).is_some()
}

#[derive(Clone, Copy)]
enum GroupwareImportTarget {
    Existing {
        document_id: u32,
        item: Option<ItemKey>,
    },
    New {
        item: Option<ItemKey>,
    },
}

impl RopContext<'_, '_> {
    pub(super) async fn import_groupware_change(
        &mut self,
        rop: &DecodedRop<'_>,
        index: u8,
        (collector, folder): (u32, FolderObject),
        header: ImportHeader<'_>,
        flags: ImportFlags,
    ) -> RopResult {
        let folder_id = MapiId::from_counter(folder.counter).ok_or(ErrorCode::NOT_SUPPORTED)?;
        let Some(
            node @ FolderNode::Stored(FolderRef {
                kind,
                id: container,
            }),
        ) = folder_id.to_node()
        else {
            return Err(RopError::Code(ErrorCode::NOT_SUPPORTED));
        };
        let groupware = GroupwareKind::from_folder(kind).ok_or(ErrorCode::NOT_SUPPORTED)?;
        let (data_type, change_space) = match groupware {
            GroupwareKind::Event => (DataType::CalendarEvent, ChangeSpace::Calendar),
            GroupwareKind::Contact => (DataType::ContactCard, ChangeSpace::AddressBook),
        };
        if !self.types.contains(data_type) {
            return Err(RopError::Code(ErrorCode::ACCESS_DENIED));
        }
        let space = IdSpace::of_groupware(groupware);
        let account_id = folder.mailbox_id;
        let view = self.mailbox(account_id).await?;
        let guids = StoreGuids::new(view.exchange.store_instance, account_id);
        let source = header.source;
        let target = match guids.local_gid(source) {
            Some(id) if id.space == space => {
                if !self.message_in_folder(account_id, folder_id, id).await? {
                    return Err(RopError::Code(ErrorCode::SYNC_OBJECT_DELETED));
                }
                GroupwareImportTarget::Existing {
                    document_id: id.id,
                    item: None,
                }
            }
            Some(id) if id.space != IdSpace::Email => {
                return Err(RopError::Code(ErrorCode::NOT_SUPPORTED));
            }
            _ => match self.import_key(&view, node, source).await? {
                Some(key) => {
                    let placement = GroupwarePlacement::new(groupware.folder(container), key);
                    let stored = self
                        .stream_aliases(collector)?
                        .document(placement)
                        .or_else(|| view.exchange.groupware_aliases.document(placement));
                    match stored {
                        Some(document_id)
                            if self
                                .message_in_folder(
                                    account_id,
                                    folder_id,
                                    MapiId::new(space, document_id),
                                )
                                .await? =>
                        {
                            GroupwareImportTarget::Existing {
                                document_id,
                                item: Some(key),
                            }
                        }
                        Some(_) => return Err(RopError::Code(ErrorCode::SYNC_OBJECT_DELETED)),
                        None if header.has_server_change(&guids) => {
                            return Err(RopError::Code(ErrorCode::SYNC_OBJECT_DELETED));
                        }
                        None if !key.is_local()
                            || self.free_client_key(collector, &view, key.item).await? =>
                        {
                            GroupwareImportTarget::New { item: Some(key) }
                        }
                        None => return Err(RopError::Code(ErrorCode::INVALID_PARAM)),
                    }
                }
                None => GroupwareImportTarget::New { item: None },
            },
        };
        let (version, resolution, stored_change) = match target {
            GroupwareImportTarget::Existing { document_id, .. } => {
                let (change_id, server) = self
                    .stored_versions(&view, (groupware, document_id), change_space, &guids)
                    .await?;
                let (version, resolution) = header.resolve(Some(&server.pcl()), flags)?;
                (version, resolution, Some(change_id))
            }
            GroupwareImportTarget::New { item: Some(_) } => {
                let (version, resolution) = header.resolve(None, flags)?;
                (version, resolution, None)
            }
            GroupwareImportTarget::New { item: None } => (
                header.resolve(None, flags)?.0,
                ImportResolution::ForeignKey,
                None,
            ),
        };
        let (base, item, message) = match target {
            GroupwareImportTarget::Existing { document_id, item } => {
                let stored = MapiId::new(space, document_id);
                let client = item
                    .filter(|key| key.is_local())
                    .map_or(stored, |key| MapiId::new(IdSpace::Email, key.item));
                (Some(stored), None, client.counter())
            }
            GroupwareImportTarget::New { item } => (None, item, UNSAVED),
        };
        let mut staged = StagedMessage::new(Arc::new(MessageContent::default()), base, false);
        staged.import = Some(Box::new(MessageImport {
            collector,
            version,
            source,
            item,
            resolution,
            stored_change,
            flags,
        }));
        self.stage_import(rop, index, folder, message, staged)
    }

    pub(super) async fn import_groupware_move(
        &mut self,
        rop: &DecodedRop<'_>,
        index: u8,
        (collector, folder): (u32, FolderObject),
        source_folder: u64,
        request: &SynchronizationImportMessageMove<'_>,
    ) -> RopResult {
        let Some(FolderNode::Stored(FolderRef { kind, .. })) =
            MapiId::from_counter(source_folder).and_then(MapiId::to_node)
        else {
            return Err(RopError::Code(ErrorCode::NOT_FOUND));
        };
        let groupware = GroupwareKind::from_folder(kind).ok_or(ErrorCode::NOT_FOUND)?;
        let (data_type, change_space) = match groupware {
            GroupwareKind::Event => (DataType::CalendarEvent, ChangeSpace::Calendar),
            GroupwareKind::Contact => (DataType::ContactCard, ChangeSpace::AddressBook),
        };
        if !self.types.contains(data_type) {
            return Err(RopError::Code(ErrorCode::ACCESS_DENIED));
        }
        let (pcl, change_number) = move_versions(request)?;
        let account_id = folder.mailbox_id;
        let route = if self.in_deleted_items(account_id, folder.counter).await? {
            None
        } else {
            Some(
                GroupwareContainer::of(source_folder)
                    .zip(GroupwareContainer::of(folder.counter))
                    .and_then(|(from, to)| GroupwareRoute::between(from, to))
                    .ok_or(ErrorCode::NOT_SUPPORTED)?,
            )
        };
        let view = self.mailbox(account_id).await?;
        let guids = StoreGuids::new(view.exchange.store_instance, account_id);
        let space = IdSpace::of_groupware(groupware);
        let source = Gid::from_wire(request.source_message_id)
            .and_then(|gid| view.replicas().eid(gid))
            .and_then(|eid| view.item_id(source_folder, eid))
            .and_then(|id| view.stored_item(source_folder, id))
            .filter(|id| id.space == space)
            .ok_or(ErrorCode::SYNC_OBJECT_DELETED)?;
        let given = Gid::from_wire(request.destination_message_id).filter(is_client_item);
        let Some(route) = route else {
            if self
                .destroy_groupware_item(account_id, source_folder, source.id)
                .await?
            {
                return Err(RopError::Code(ErrorCode::SYNC_OBJECT_DELETED));
            }
            self.record_import_change(collector, None, given, (guids.replica, ChangeSpace::Email))?;
            return self.respond(rop, index, &SynchronizationImportMessageMoveResponse);
        };
        let target = given.ok_or(ErrorCode::INVALID_PARAM)?;
        let container = route.target();
        let node = FolderNode::Stored(FolderRef {
            kind,
            id: container,
        });
        let key = self
            .import_key(&view, node, target)
            .await?
            .ok_or(ErrorCode::INVALID_PARAM)?;
        let placement = GroupwarePlacement::new(groupware.folder(container), key);
        let taken = self
            .stream_aliases(collector)?
            .document(placement)
            .is_some()
            || if key.is_local() {
                !self.free_client_key(collector, &view, key.item).await?
            } else {
                view.exchange
                    .groupware_aliases
                    .document(placement)
                    .is_some()
            };
        if taken {
            return Err(RopError::Code(ErrorCode::INVALID_PARAM));
        }
        let (_, server) = self
            .stored_versions(&view, (groupware, source.id), change_space, &guids)
            .await?;
        let server_pcl = server.pcl();
        let order = MoveOrder::of(&pcl, &server_pcl);
        let change_id = match self
            .move_groupware(account_id, route, &[source.id])
            .await?
            .first()
        {
            Some(GroupwareMove::Moved { change_id }) => *change_id,
            Some(GroupwareMove::Refused(failure)) => {
                return Err(RopError::Code(match failure {
                    WriteFailure::NotFound => ErrorCode::SYNC_OBJECT_DELETED,
                    WriteFailure::Forbidden => ErrorCode::ACCESS_DENIED,
                    WriteFailure::Conflict => ErrorCode::SYNC_CONFLICT,
                    WriteFailure::Invalid => ErrorCode::NOT_SUPPORTED,
                    WriteFailure::UidConflict => ErrorCode::DUPLICATE_NAME,
                    WriteFailure::Quota => ErrorCode::QUOTA_EXCEEDED,
                }));
            }
            None => return Err(RopError::Code(ErrorCode::SYNC_OBJECT_DELETED)),
        };
        set_groupware_alias(
            self.request.server,
            account_id,
            GroupwareAlias {
                kind: groupware,
                container,
                document_id: source.id,
                key,
            },
        )
        .await
        .caused_by(trc::location!())?;
        self.record_stream_alias(collector, source.id, placement)?;
        let version = order.resolved(
            pcl,
            (&change_number, request.change_number),
            (&server, &server_pcl),
        );
        if let Some(conflict) = version.stamped(
            change_id.and_then(|change_id| change_space.cn(change_id)),
            guids.replica,
        ) {
            self.pin_groupware_version(
                account_id,
                (groupware, source.id),
                change_id,
                (conflict, PinnedRow::Existing),
            )
            .await;
        }
        self.record_import_change(
            collector,
            change_id.filter(|_| !version.is_successor()),
            Some(target),
            (guids.replica, change_space),
        )?;
        self.respond(rop, index, &SynchronizationImportMessageMoveResponse)
    }

    async fn import_key(
        &mut self,
        view: &MailboxView,
        node: FolderNode,
        gid: Gid,
    ) -> Result<Option<ItemKey>, RopError> {
        if let Some(eid) = view.replicas().eid(gid) {
            return Ok(MapiId::item_key(eid));
        }
        if gid.guid == ZERO_REPL_GUID || !is_client_item(&gid) {
            return Ok(None);
        }
        let rights = self.view_rights(view.id).await?.of(node);
        if !rights.contains(FolderRights::CREATE) && !rights.edits_items(node) {
            return Ok(None);
        }
        Ok(self
            .register_replica(view.id, gid.guid.0.0)
            .await?
            .and_then(|replid| MapiId::item_key(Eid::new(ReplId(replid), gid.counter))))
    }

    pub(in crate::mapi::emsmdb) async fn resolve_uid_match(
        &mut self,
        stored: &MessageObject,
        (groupware, document_id): (GroupwareKind, u32),
        change_space: ChangeSpace,
        (source, uploaded, flags): (Gid, &ConflictState, ImportFlags),
    ) -> Result<(ConflictState, ImportResolution), RopError> {
        self.message_root(stored).await?;
        let change_id = self
            .loaded_for(stored)
            .and_then(|loaded| loaded.change)
            .ok_or(ErrorCode::SYNC_OBJECT_DELETED)?;
        let cn = change_space
            .cn(change_id.max(1))
            .ok_or(ErrorCode::SYNC_OBJECT_DELETED)?;
        let view = self.mailbox(stored.mailbox_id).await?;
        let guids = StoreGuids::new(view.exchange.store_instance, stored.mailbox_id);
        let client = self
            .groupware_client(&view, (groupware, document_id), change_id)
            .await?;
        let server = Versions::of(client.as_ref(), cn, guids.replica).pcl();
        ImportHeader::of_version(source, uploaded).resolve(Some(&server), flags)
    }

    pub(in crate::mapi::emsmdb) async fn stored_change(
        &self,
        account_id: u32,
        (groupware, document_id): (GroupwareKind, u32),
    ) -> Result<Option<u64>, RopError> {
        let mut change_id = None;
        self.request
            .server
            .archives(
                account_id,
                groupware.collection(),
                Field::ARCHIVE,
                &document_id,
                |_, archive| {
                    change_id = Some(change_id_of(archive.version));
                    Ok(false)
                },
            )
            .await
            .caused_by(trc::location!())?;
        Ok(change_id)
    }

    async fn stored_versions(
        &self,
        view: &MailboxView,
        (groupware, document_id): (GroupwareKind, u32),
        change_space: ChangeSpace,
        guids: &StoreGuids,
    ) -> Result<(u64, Versions), RopError> {
        let change_id = self
            .stored_change(view.id, (groupware, document_id))
            .await?
            .ok_or(ErrorCode::SYNC_OBJECT_DELETED)?;
        let cn = change_space
            .cn(change_id.max(1))
            .ok_or(ErrorCode::SYNC_OBJECT_DELETED)?;
        let client = self
            .groupware_client(view, (groupware, document_id), change_id)
            .await?;
        Ok((change_id, Versions::of(client.as_ref(), cn, guids.replica)))
    }
}
