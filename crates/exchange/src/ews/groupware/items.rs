/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

use super::{
    EventReader, GroupwareFields, GroupwareKind, ItemFile, StoredState, VersionedArchives,
    change_id_of,
};
use crate::{
    ews::{
        context::EwsContext,
        folder::{folder_id, item_effective_rights},
        item::ItemError,
    },
    folders::{FolderNode, access::ViewRights, event_rights::ShareeEventRights},
    groupware_write::event_flags_send_state,
    identity::{account_zone, org_dn},
    store::FolderRef,
};
use bytes::Bytes;
use calcard::common::timezone::Tz;
use common::{
    GroupwareResources, Server,
    auth::{AccessToken, AccountInfo},
};
use exchange_proto::{
    common::UtcSeconds,
    convert::{
        context::{BodyPreference, ConvertOptions, TnefPolicy},
        ical::{EventOccurrences, EventParts, SendState},
        model::{MessageContent, PropBag},
    },
    ews::types::{
        common::EffectiveRights,
        ids::{BaseItemId, EwsIdStr, FolderId, ItemId},
        item::Item,
        value::DateTime,
    },
    ids::{
        essdn::OrgDn,
        ews::{EwsChangeKey, EwsObjectId},
    },
};
use groupware::{
    cache::GroupwareCache,
    calendar::{
        CalendarEventContent, EVENT_HIDE_ATTENDEES,
        event::view::{LoadedAudience, ViewRules},
        identity::{CalendarAddresses, EventOwnership, ParticipantIdentityAddresses},
        privacy::{EventPrivacy, EventViewer},
    },
};
use std::{marker::PhantomData, sync::Arc};
use store::{
    ValueKey,
    roaring::RoaringBitmap,
    write::{Archive, ArchiveBytes},
};
use tokio::sync::OnceCell;
use trc::AddContext;

const MAX_DECODED: u32 = 1 << 20;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct GroupwareRef {
    pub container: u32,
    pub document_id: u32,
}

pub(crate) struct LoadedItem {
    pub item: GroupwareRef,
    pub change_id: u64,
    pub size: Option<u32>,
    pub content: Option<MessageContent>,
    pub ownership: Option<EventOwnership>,
    pub occurrences: Option<Box<EventOccurrences>>,
    pub mime: Option<Bytes>,
    pub files: Vec<ItemFile>,
}

pub(crate) struct GroupwareItems<F> {
    pub account_id: u32,
    pub resources: Arc<GroupwareResources>,
    pub request_zone: Tz,
    pub zone: Tz,
    view: ViewRights,
    caller: AccessToken,
    identities: OnceCell<Arc<CalendarAddresses>>,
    account_info: OnceCell<AccountInfo>,
    org: OrgDn,
    fields: PhantomData<F>,
}

impl<F: GroupwareFields> GroupwareItems<F> {
    pub async fn load(server: &Server, ctx: &EwsContext) -> trc::Result<Result<Self, ItemError>> {
        if !F::KIND
            .data_types()
            .into_iter()
            .all(|data_type| ctx.account.data_types.contains(data_type))
        {
            return Ok(Err(ItemError::AccessDenied));
        }
        let account_id = ctx.account.account_id;
        let org = org_dn().ok_or_else(|| {
            trc::StoreEvent::UnexpectedError
                .into_err()
                .details("Exchange organization DN is invalid.")
                .caused_by(trc::location!())
        })?;
        let resources = server
            .fetch_groupware_resources(account_id, account_id, F::KIND.sync_collection())
            .await?;
        let identities = if ctx.access.is_delegate()
            && !matches!(F::KIND, GroupwareKind::Contact)
            && resources.resources.iter().any(|item| {
                item.event_flags()
                    .is_some_and(|flags| flags & EVENT_HIDE_ATTENDEES != 0)
            }) {
            Some(Arc::new(
                server
                    .account_identity_addresses(ctx.caller.account_id())
                    .await
                    .caused_by(trc::location!())?,
            ))
        } else {
            None
        };
        let zone = match F::KIND {
            GroupwareKind::Task => account_zone(server, account_id).await?,
            GroupwareKind::Event | GroupwareKind::Contact => Tz::UTC,
        };
        Ok(Ok(GroupwareItems {
            account_id,
            resources,
            request_zone: ctx.time_zone,
            zone,
            identities: OnceCell::new_with(identities),
            view: ctx.access.clone(),
            caller: ctx.caller.clone(),
            account_info: OnceCell::new(),
            org,
            fields: PhantomData,
        }))
    }

    pub fn check(&self, account: u32, item: GroupwareRef) -> Result<GroupwareRef, ItemError> {
        if account != self.account_id
            || !self
                .resources
                .item_by_id(item.document_id)
                .is_some_and(|cached| {
                    cached
                        .child_names()
                        .iter()
                        .any(|name| name.parent_id == item.container)
                })
            || self.hides(item.document_id)
        {
            return Err(ItemError::NotFound);
        }
        let rights = self.view.of(FolderNode::Stored(FolderRef {
            kind: F::KIND.folder_kind(),
            id: item.container,
        }));
        if rights.reads_items() {
            Ok(item)
        } else if rights.is_visible() {
            Err(ItemError::Forbidden)
        } else {
            Err(ItemError::NotFound)
        }
    }

    pub fn members(&self, container: u32) -> impl Iterator<Item = GroupwareRef> + '_ {
        self.resources
            .children(container)
            .filter(|path| !path.is_container() && !self.hides(path.document_id()))
            .map(move |path| GroupwareRef {
                container,
                document_id: path.document_id(),
            })
    }

    pub fn view(&self) -> &ViewRights {
        &self.view
    }

    fn hides(&self, document_id: u32) -> bool {
        !matches!(F::KIND, GroupwareKind::Contact) && self.view.hides(&self.resources, document_id)
    }

    fn cached_send_state(&self, document_id: u32) -> SendState {
        self.resources
            .item_by_id(document_id)
            .and_then(|item| item.event_flags())
            .map_or(SendState::Unrecorded, event_flags_send_state)
    }

    pub async fn listed(
        &self,
        server: &Server,
        container: u32,
        known: &RoaringBitmap,
    ) -> trc::Result<RoaringBitmap> {
        let mut listed = self
            .members(container)
            .map(|item| item.document_id)
            .collect::<RoaringBitmap>();
        if !matches!(F::KIND, GroupwareKind::Event) {
            return Ok(listed);
        }
        let unknown = &listed - known;
        if unknown.is_empty() {
            return Ok(listed);
        }
        listed -= &unknown;
        server
            .archives(
                self.account_id,
                F::KIND.collection(),
                F::KIND.content(),
                &unknown,
                |document_id, archive| {
                    if archive
                        .unarchive::<CalendarEventContent>()?
                        .unfiltered()
                        .event
                        .components
                        .iter()
                        .any(|component| component.component_type.is_event())
                    {
                        listed.insert(document_id);
                    }
                    Ok(true)
                },
            )
            .await
            .caused_by(trc::location!())?;
        Ok(listed)
    }

    pub async fn account_info(&self, server: &Server) -> trc::Result<&AccountInfo> {
        self.account_info
            .get_or_try_init(|| server.account_info(self.account_id))
            .await
            .caused_by(trc::location!())
    }

    pub async fn prepare(
        &self,
        server: &Server,
        fields: F,
        items: impl IntoIterator<Item = GroupwareRef>,
    ) -> trc::Result<bool> {
        let needs_ownership = self.needs_ownership(fields, items);
        if fields.needs_owner() {
            self.account_info(server).await?;
        }
        if needs_ownership {
            self.identities
                .get_or_try_init(|| async {
                    server
                        .account_identity_addresses(self.caller.account_id())
                        .await
                        .map(Arc::new)
                })
                .await
                .caused_by(trc::location!())?;
        }
        Ok(needs_ownership)
    }

    fn needs_ownership(&self, fields: F, items: impl IntoIterator<Item = GroupwareRef>) -> bool {
        fields.shows_rights()
            && items.into_iter().any(|item| {
                self.event_rights(item)
                    .is_some_and(ShareeEventRights::needs_ownership)
            })
    }

    fn event_rights(&self, item: GroupwareRef) -> Option<ShareeEventRights> {
        (self.view.is_delegate() && !matches!(F::KIND, GroupwareKind::Contact)).then(|| {
            ShareeEventRights::of(
                &self.resources,
                &self.caller,
                item.container,
                item.document_id,
            )
        })
    }

    pub fn event_reader(&self, document_id: u32) -> EventReader<'_> {
        let identities = self.identities.get();
        EventReader {
            account_id: self.account_id,
            viewer: EventViewer::new(matches!(self.view, ViewRights::Owner | ViewRights::Member)),
            audience: LoadedAudience::new(
                &self.caller,
                &self.resources,
                identities,
                ViewRules::EXCHANGE,
            ),
            cached: self.resources.item_by_id(document_id),
            identities: identities.map(Arc::as_ref),
        }
    }

    pub fn owner(&self) -> &[String] {
        self.account_info
            .get()
            .map_or(&[], |info| info.addresses.as_slice())
    }

    pub async fn load_item(
        &self,
        server: &Server,
        item: GroupwareRef,
        fields: F,
    ) -> trc::Result<Result<LoadedItem, ItemError>> {
        self.prepare(server, fields, [item]).await?;
        if !fields.needs_content() {
            return Ok(self
                .load_many(server, &[item], fields)
                .await?
                .pop()
                .ok_or(ItemError::NotFound));
        }
        let (archive, content) = server
            .archive_and_field(
                self.account_id,
                F::KIND.collection(),
                item.document_id,
                F::KIND.content(),
            )
            .await
            .caused_by(trc::location!())?;
        let (Some(archive), Some(content)) = (archive, content) else {
            return Ok(Err(ItemError::NotFound));
        };
        let state = StoredState::of(F::KIND.collection(), &archive)?;
        Ok(
            match F::KIND.convert(
                &content,
                self.event_reader(item.document_id),
                fields.event_parts(),
                state.send,
                &self.options(),
                self.zone,
            ) {
                Some(converted) => Ok(LoadedItem {
                    item,
                    change_id: change_id_of(archive.version),
                    size: state.size,
                    content: Some(converted.content),
                    ownership: converted.ownership,
                    occurrences: converted.occurrences,
                    mime: converted.mime,
                    files: converted.files,
                }),
                None => Err(ItemError::Unparsable),
            },
        )
    }

    pub async fn load_many(
        &self,
        server: &Server,
        items: &[GroupwareRef],
        fields: F,
    ) -> trc::Result<Vec<LoadedItem>> {
        let needs_ownership = self.prepare(server, fields, items.iter().copied()).await?;
        let documents = items
            .iter()
            .map(|item| item.document_id)
            .collect::<RoaringBitmap>();
        let archives = VersionedArchives::read(
            server,
            self.account_id,
            F::KIND.collection(),
            F::KIND.content(),
            &documents,
            fields.needs_content() || fields.needs_kind() || needs_ownership,
        )
        .await?;
        let options = self.options();
        let mut loaded = Vec::with_capacity(items.len());
        for item in items {
            let Some(change_id) = archives.change_id(item.document_id) else {
                continue;
            };
            let state = archives.state(item.document_id);
            let (content, ownership, occurrences, mime, files) = if fields.needs_content() {
                let Some(converted) = archives.content(item.document_id).and_then(|content| {
                    F::KIND.convert(
                        content,
                        self.event_reader(item.document_id),
                        fields.event_parts(),
                        state.send,
                        &options,
                        self.zone,
                    )
                }) else {
                    continue;
                };
                (
                    Some(converted.content),
                    converted.ownership,
                    converted.occurrences,
                    converted.mime,
                    converted.files,
                )
            } else if fields.needs_kind() {
                (
                    archives
                        .content(item.document_id)
                        .and_then(|content| F::KIND.kind_only(content)),
                    None,
                    None,
                    None,
                    Vec::new(),
                )
            } else {
                let ownership = archives
                    .content(item.document_id)
                    .and_then(|content| self.archived_ownership(content));
                (None, ownership, None, None, Vec::new())
            };
            loaded.push(LoadedItem {
                item: *item,
                change_id,
                size: state.size,
                content,
                ownership,
                occurrences,
                mime,
                files,
            });
        }
        Ok(loaded)
    }

    fn archived_ownership(&self, content: &Archive<ArchiveBytes>) -> Option<EventOwnership> {
        let identities = self.identities.get()?;
        match content.unarchive::<CalendarEventContent>() {
            Ok(content) => Some(identities.archived_event_ownership(&content.unfiltered().event)),
            Err(err) => {
                trc::error!(err.caused_by(trc::location!()));
                None
            }
        }
    }

    pub async fn scan(
        &self,
        server: &Server,
        container: u32,
        mut visit: impl FnMut(GroupwareRef, &PropBag) + Send + Sync,
    ) -> trc::Result<()> {
        let documents = self
            .members(container)
            .map(|item| item.document_id)
            .collect::<RoaringBitmap>();
        let options = self.options();
        server
            .archives(
                self.account_id,
                F::KIND.collection(),
                F::KIND.content(),
                &documents,
                |document_id, archive| {
                    if let Some(converted) = F::KIND.convert(
                        &archive,
                        EventReader {
                            identities: None,
                            ..self.event_reader(document_id)
                        },
                        EventParts::NO_DATA,
                        self.cached_send_state(document_id),
                        &options,
                        self.zone,
                    ) {
                        visit(
                            GroupwareRef {
                                container,
                                document_id,
                            },
                            &converted.content.props,
                        );
                    }
                    Ok(true)
                },
            )
            .await
            .caused_by(trc::location!())
    }

    pub fn options(&self) -> ConvertOptions<'_> {
        convert_options(&self.org)
    }

    pub async fn load_archive(
        &self,
        server: &Server,
        item: GroupwareRef,
    ) -> trc::Result<Result<(u64, Archive<ArchiveBytes>), ItemError>> {
        let (archive, content) = server
            .archive_and_field(
                self.account_id,
                F::KIND.collection(),
                item.document_id,
                F::KIND.content(),
            )
            .await
            .caused_by(trc::location!())?;
        Ok(match (archive, content) {
            (Some(archive), Some(content)) => Ok((change_id_of(archive.version), content)),
            _ => Err(ItemError::NotFound),
        })
    }

    pub async fn change_id(&self, server: &Server, item: GroupwareRef) -> trc::Result<Option<u64>> {
        Ok(server
            .store()
            .get_value::<Archive<ArchiveBytes>>(ValueKey::archive(
                self.account_id,
                F::KIND.collection(),
                item.document_id,
            ))
            .await
            .caused_by(trc::location!())?
            .map(|archive| change_id_of(archive.version)))
    }

    pub fn unversioned_id(&self, item: GroupwareRef) -> ItemId<'static> {
        ItemId {
            id: self.encode(item),
            change_key: None,
        }
    }

    fn encode(&self, item: GroupwareRef) -> EwsIdStr<'static> {
        EwsIdStr::Minted(
            EwsObjectId::Item {
                account: self.account_id,
                kind: F::KIND.object_kind(),
                container: item.container,
                id: item.document_id,
            }
            .encode(),
        )
    }

    pub fn item_id(&self, item: GroupwareRef, change_id: u64) -> ItemId<'static> {
        ItemId {
            id: self.encode(item),
            change_key: Some(EwsIdStr::Minted(
                EwsChangeKey {
                    kind: F::KIND.object_kind(),
                    change_id,
                }
                .encode(),
            )),
        }
    }

    fn container(&self, loaded: &LoadedItem) -> FolderNode {
        FolderNode::Stored(FolderRef {
            kind: F::KIND.folder_kind(),
            id: loaded.item.container,
        })
    }

    pub fn parent_id(&self, loaded: &LoadedItem) -> FolderId<'static> {
        folder_id(self.account_id, self.container(loaded), loaded.change_id)
    }

    pub fn effective_rights(&self, loaded: &LoadedItem) -> EffectiveRights {
        self.rights_of(loaded, self.event_rights(loaded.item))
    }

    pub fn occurrence_rights(&self, loaded: &LoadedItem) -> EffectiveRights {
        self.rights_of(
            loaded,
            self.event_rights(loaded.item)
                .map(ShareeEventRights::for_part),
        )
    }

    fn rights_of(&self, loaded: &LoadedItem, event: Option<ShareeEventRights>) -> EffectiveRights {
        let rights = item_effective_rights(&self.view, &self.caller, self.container(loaded));
        let Some(event) = event else {
            return rights;
        };
        let ownership = loaded.ownership.unwrap_or(EventOwnership::NotOwner);
        EffectiveRights {
            modify: Some(event.edits(ownership)),
            delete: Some(event.deletes(ownership)),
            ..rights
        }
    }

    pub fn stored_size(&self, loaded: &LoadedItem) -> Option<i32> {
        loaded
            .size
            .filter(|_| {
                matches!(self.view, ViewRights::Owner | ViewRights::Member)
                    || self
                        .resources
                        .item_by_id(loaded.item.document_id)
                        .and_then(|item| item.event_flags())
                        .is_none_or(|flags| {
                            EventPrivacy::from_flags(flags).is_public()
                                && flags & EVENT_HIDE_ATTENDEES == 0
                        })
            })
            .map(|size| i32::try_from(size).unwrap_or(i32::MAX))
    }

    pub fn created_time(&self, loaded: &LoadedItem) -> Option<DateTime> {
        self.resources
            .item_by_id(loaded.item.document_id)
            .and_then(|resource| resource.created_at())
            .map(|created| DateTime::utc(UtcSeconds(created)))
    }

    pub fn modified_time(&self, loaded: &LoadedItem) -> Option<DateTime> {
        self.resources
            .item_by_id(loaded.item.document_id)
            .and_then(|resource| resource.modified_at())
            .map(|modified| DateTime::utc(UtcSeconds(modified)))
    }

    pub fn render<'c>(&self, loaded: &'c LoadedItem, fields: F) -> Item<'c> {
        fields.render(self, loaded)
    }
}

pub(crate) fn convert_options(org: &OrgDn) -> ConvertOptions<'_> {
    ConvertOptions {
        org_dn: org,
        store: None,
        body_preference: BodyPreference::Native,
        tnef: TnefPolicy::Decode,
        max_decoded: MAX_DECODED,
    }
}

pub(crate) fn decode_item(id: &BaseItemId<'_>) -> Option<(GroupwareKind, u32, GroupwareRef)> {
    match id {
        BaseItemId::Item(id) => decode_item_id(id),
        _ => None,
    }
}

pub(crate) fn decode_item_id(id: &ItemId<'_>) -> Option<(GroupwareKind, u32, GroupwareRef)> {
    match EwsObjectId::decode(id.id.as_str())? {
        EwsObjectId::Item {
            account,
            kind,
            container,
            id,
        } => Some((
            GroupwareKind::of_object(kind)?,
            account,
            GroupwareRef {
                container,
                document_id: id,
            },
        )),
        _ => None,
    }
}
