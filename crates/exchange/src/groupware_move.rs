/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

use crate::{
    access::{WriteOp, allows_write},
    eas::folder_sync::MAX_STATE_ATTEMPTS,
    groupware_write::{
        WriteFailure, assert_card_room, assert_event_room, card_failure, card_name, card_size,
        event_failure, event_name, ical_size, new_uid, set_event_uid, store_failure,
    },
};
use calcard::vcard::{VCard, VCardEntry, VCardProperty, VCardValue};
use common::{
    DavName, GroupwareResources, Server,
    auth::{AccessToken, AccountInfo},
};
use groupware::{
    cache::GroupwareCache,
    calendar::{
        CalendarEvent, CalendarEventContent, SupportedComponent,
        alarm::planner::EventAlarmPlanner,
        attendee_view::AttendeeView,
        event::{
            validate::EventUids,
            view::{EventAudience, SharedEvent, ViewRules},
            writer::{
                AttendeeLimit, CreateOptions, EventCreate, EventWriter, ItipMode,
                SupportedComponents,
            },
        },
        notification::change::{ChangeNotifier, NotifiedEvent},
        privacy::EventViewer,
    },
    contact::{
        ContactCard, ContactCardContent,
        writer::{CardCreate, CardUids, CardWriter},
    },
    write::{ItemWrite, WriteContext},
};
use smallvec::SmallVec;
use std::sync::Arc;
use store::{
    ValueKey,
    write::{Archive, ArchiveBytes, BatchBuilder},
};
use tokio::sync::OnceCell;
use trc::AddContext;
use types::{
    acl::Acl,
    collection::{Collection, SyncCollection, VanishedCollection},
    field::{CalendarEventField, ContactField},
    type_state::DataType,
};
use utils::map::bitmap::Bitmap;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GroupwareRoute {
    Cards { from: u32, to: u32 },
    Events { from: u32, to: u32 },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Transfer {
    Move,
    Copy,
}

#[derive(Debug, Clone, Copy)]
pub enum GroupwareMove {
    Moved { change_id: Option<u64> },
    Refused(WriteFailure),
}

#[derive(Debug, Clone, Copy)]
pub enum GroupwareCopy {
    Copied {
        document_id: u32,
        change_id: Option<u64>,
    },
    Refused(WriteFailure),
}

impl GroupwareRoute {
    pub fn target(self) -> u32 {
        self.containers().1
    }

    pub fn containers(self) -> (u32, u32) {
        match self {
            GroupwareRoute::Cards { from, to } | GroupwareRoute::Events { from, to } => (from, to),
        }
    }

    pub fn sync_collection(self) -> SyncCollection {
        match self {
            GroupwareRoute::Cards { .. } => SyncCollection::AddressBook,
            GroupwareRoute::Events { .. } => SyncCollection::Calendar,
        }
    }

    pub fn data_type(self) -> DataType {
        match self {
            GroupwareRoute::Cards { .. } => DataType::ContactCard,
            GroupwareRoute::Events { .. } => DataType::CalendarEvent,
        }
    }
}

impl Transfer {
    fn source_allowed(self, grants: Bitmap<Acl>) -> bool {
        grants.contains(Acl::ReadItems)
            && match self {
                Transfer::Move => grants.contains(Acl::RemoveItems),
                Transfer::Copy => true,
            }
    }

    fn write_op(self) -> WriteOp {
        match self {
            Transfer::Move => WriteOp::Update,
            Transfer::Copy => WriteOp::Create,
        }
    }
}

pub struct GroupwareMover<'x> {
    server: &'x Server,
    access_token: &'x AccessToken,
    account_id: u32,
    resources: Arc<GroupwareResources>,
    route: GroupwareRoute,
    from: u32,
    to: u32,
    restricted: Option<SupportedComponents>,
    account_info: OnceCell<AccountInfo>,
    created: usize,
}

impl<'x> GroupwareMover<'x> {
    pub async fn open(
        server: &'x Server,
        access_token: &'x AccessToken,
        account_id: u32,
        route: GroupwareRoute,
        transfer: Transfer,
    ) -> trc::Result<Option<Self>> {
        if !allows_write(access_token, route.data_type(), transfer.write_op()) {
            return Ok(None);
        }
        let resources = server
            .fetch_groupware_resources(account_id, account_id, route.sync_collection())
            .await
            .caused_by(trc::location!())?;
        let (from, to) = route.containers();
        if !access_token.is_member(account_id)
            && !(transfer.source_allowed(resources.container_acl(access_token, from))
                && resources.has_access_to_container(access_token, to, Acl::AddItems))
        {
            return Ok(None);
        }
        let restricted = match (route, transfer) {
            (GroupwareRoute::Events { .. }, Transfer::Move) => {
                Some(SupportedComponents::fetch(server, &resources, account_id, to).await?)
                    .filter(SupportedComponents::is_restricted)
            }
            _ => None,
        };
        Ok(Some(GroupwareMover {
            server,
            access_token,
            account_id,
            resources,
            route,
            from,
            to,
            restricted,
            account_info: OnceCell::new(),
            created: 0,
        }))
    }

    pub async fn move_item(&self, document_id: u32) -> trc::Result<GroupwareMove> {
        let mut outcome = self.move_using(document_id, &self.resources).await?;
        for _ in 1..MAX_STATE_ATTEMPTS {
            if !matches!(outcome, GroupwareMove::Refused(WriteFailure::Conflict)) {
                break;
            }
            let resources = self
                .server
                .fetch_current_groupware_resources(
                    self.account_id,
                    self.account_id,
                    self.route.sync_collection(),
                )
                .await
                .caused_by(trc::location!())?;
            outcome = self.move_using(document_id, &resources).await?;
        }
        Ok(outcome)
    }

    async fn move_using(
        &self,
        document_id: u32,
        resources: &GroupwareResources,
    ) -> trc::Result<GroupwareMove> {
        match self.route {
            GroupwareRoute::Cards { .. } => self.move_card(document_id, resources).await,
            GroupwareRoute::Events { .. } => self.move_event(document_id, resources).await,
        }
    }

    pub async fn copy_item(&mut self, document_id: u32) -> trc::Result<GroupwareCopy> {
        let copied = match self.route {
            GroupwareRoute::Cards { .. } => self.copy_card(document_id).await?,
            GroupwareRoute::Events { .. } => self.copy_event(document_id).await?,
        };
        if let GroupwareCopy::Copied { .. } = copied {
            self.created += 1;
        }
        Ok(copied)
    }

    fn target_name(
        &self,
        resources: &GroupwareResources,
        name: String,
        fresh: impl FnOnce() -> String,
    ) -> String {
        if resources.child_named(self.to, &name).is_some() {
            fresh()
        } else {
            name
        }
    }

    async fn archive(
        &self,
        collection: Collection,
        document_id: u32,
    ) -> trc::Result<Option<Archive<ArchiveBytes>>> {
        self.server
            .store()
            .get_value::<Archive<ArchiveBytes>>(ValueKey::archive(
                self.account_id,
                collection,
                document_id,
            ))
            .await
            .caused_by(trc::location!())
    }

    async fn commit(
        &self,
        batch: BatchBuilder,
        collection: SyncCollection,
    ) -> trc::Result<GroupwareMove> {
        match self.server.commit_batch(batch).await {
            Ok(ids) => Ok(GroupwareMove::Moved {
                change_id: ids.change_id(self.account_id, collection),
            }),
            Err(err) => store_failure(err).map(GroupwareMove::Refused),
        }
    }

    async fn move_card(
        &self,
        document_id: u32,
        resources: &GroupwareResources,
    ) -> trc::Result<GroupwareMove> {
        let (Some(archive), Some(path)) = (
            self.archive(Collection::ContactCard, document_id).await?,
            resources.format_resource_path_by_parent(document_id, self.from),
        ) else {
            return Ok(GroupwareMove::Refused(WriteFailure::NotFound));
        };
        let card = archive
            .to_unarchived::<ContactCard>()
            .caused_by(trc::location!())?;
        let Some(index) = card
            .inner
            .names
            .iter()
            .position(|name| name.parent_id == self.from)
        else {
            return Ok(GroupwareMove::Refused(WriteFailure::NotFound));
        };
        let filed = card
            .inner
            .names
            .iter()
            .any(|name| name.parent_id == self.to);
        if !filed
            && !card.inner.uid.is_empty()
            && let Err(err) =
                resources.assert_unique_card_uid(self.to, card.inner.uid.as_str(), None)
        {
            return card_failure(err).map(GroupwareMove::Refused);
        }
        let mut moved = card
            .deserialize::<ContactCard>()
            .caused_by(trc::location!())?;
        let source = moved.names.swap_remove(index);
        if !filed {
            moved.names.push(DavName::new(
                self.target_name(resources, source.name, || card_name(&new_uid())),
                self.to,
            ));
        }
        let mut batch = BatchBuilder::new();
        moved
            .update_meta(
                ItemWrite::new(
                    self.server
                        .charged_to(self.access_token.changed_by(), self.account_id)
                        .await
                        .caused_by(trc::location!())?,
                    self.account_id,
                    document_id,
                ),
                card,
                &mut batch,
            )
            .caused_by(trc::location!())?;
        batch.log_vanished_item(VanishedCollection::AddressBook, path);
        self.commit(batch, SyncCollection::AddressBook).await
    }

    async fn move_event(
        &self,
        document_id: u32,
        resources: &GroupwareResources,
    ) -> trc::Result<GroupwareMove> {
        let (Some(archive), Some(path)) = (
            self.archive(Collection::CalendarEvent, document_id).await?,
            resources.format_resource_path_by_parent(document_id, self.from),
        ) else {
            return Ok(GroupwareMove::Refused(WriteFailure::NotFound));
        };
        let event = archive
            .to_unarchived::<CalendarEvent>()
            .caused_by(trc::location!())?;
        let flags = event.inner.flags.to_native();
        let is_owner = self.access_token.is_member(self.account_id);
        if let Err(err) = EventViewer::new(is_owner).assert_access(Some(event.inner.privacy())) {
            return event_failure(err).map(GroupwareMove::Refused);
        }
        let Some(index) = event
            .inner
            .names
            .iter()
            .position(|name| name.parent_id == self.from)
        else {
            return Ok(GroupwareMove::Refused(WriteFailure::NotFound));
        };
        let filed = event
            .inner
            .names
            .iter()
            .any(|name| name.parent_id == self.to);
        if AttendeeView::is_widened_by_refiling(
            flags,
            EventViewer::new(is_owner),
            resources,
            self.access_token,
            event.inner.calendar_ids(),
            event
                .inner
                .calendar_ids()
                .filter(|calendar_id| *calendar_id != self.from)
                .chain((!filed).then_some(self.to)),
        ) {
            return Ok(GroupwareMove::Refused(WriteFailure::Forbidden));
        }
        if !filed
            && !event.inner.uid.is_empty()
            && let Err(err) = resources.assert_unique_event_uid(
                self.to,
                event.inner.uid.as_str(),
                EventViewer::new(is_owner),
                None,
            )
        {
            return event_failure(err).map(GroupwareMove::Refused);
        }
        if !filed
            && let Some(supported) = &self.restricted
            && let Some(refused) = self.unsupported(supported, document_id).await?
        {
            return Ok(refused);
        }

        let mut batch = BatchBuilder::new();
        let mut content = None;
        let mut notifier = ChangeNotifier::new(self.server, self.access_token, self.account_id)
            .with_calendars(resources);
        notifier
            .removed(
                NotifiedEvent {
                    id: document_id.into(),
                    flags,
                    calendar_ids: &[self.from],
                },
                &mut content,
                &mut batch,
            )
            .await?;
        let mut moved = event
            .deserialize::<CalendarEvent>()
            .caused_by(trc::location!())?;
        let source = moved.names.swap_remove(index);
        if !filed {
            moved.names.push(DavName::new(
                self.target_name(resources, source.name, || event_name(&new_uid())),
                self.to,
            ));
            notifier
                .added(
                    NotifiedEvent {
                        id: document_id.into(),
                        flags,
                        calendar_ids: &[self.to],
                    },
                    &mut content,
                    &mut batch,
                )
                .await?;
        }
        let calendars = moved
            .names
            .iter()
            .map(DavName::parent_id)
            .collect::<Vec<_>>();
        EventAlarmPlanner::new(self.server, self.account_id)
            .reschedule(document_id, event.inner, content, &calendars, &mut batch)
            .await
            .caused_by(trc::location!())?;
        moved
            .update_meta(
                ItemWrite::new(
                    self.server
                        .charged_to(self.access_token.changed_by(), self.account_id)
                        .await
                        .caused_by(trc::location!())?,
                    self.account_id,
                    document_id,
                ),
                event,
                &mut batch,
            )
            .caused_by(trc::location!())?;
        batch.log_vanished_item(VanishedCollection::Calendar, path);
        self.commit(batch, SyncCollection::Calendar).await
    }

    async fn unsupported(
        &self,
        supported: &SupportedComponents,
        document_id: u32,
    ) -> trc::Result<Option<GroupwareMove>> {
        let Some(content) = self
            .server
            .store()
            .get_value::<Archive<ArchiveBytes>>(ValueKey::property(
                self.account_id,
                Collection::CalendarEvent,
                document_id,
                CalendarEventField::Content,
            ))
            .await
            .caused_by(trc::location!())?
        else {
            return Ok(Some(GroupwareMove::Refused(WriteFailure::NotFound)));
        };
        let component = SupportedComponent::of_object(
            &content
                .unarchive::<CalendarEventContent>()
                .caused_by(trc::location!())?
                .unfiltered()
                .event,
        );
        match supported.assert_supports(component) {
            Ok(()) => Ok(None),
            Err(err) => event_failure(err).map(|failure| Some(GroupwareMove::Refused(failure))),
        }
    }

    async fn copy_card(&self, document_id: u32) -> trc::Result<GroupwareCopy> {
        let (Some(archive), Some(content)) = self
            .server
            .archive_and_field(
                self.account_id,
                Collection::ContactCard,
                document_id,
                ContactField::Content.field(),
            )
            .await
            .caused_by(trc::location!())?
        else {
            return Ok(GroupwareCopy::Refused(WriteFailure::NotFound));
        };
        if !archive
            .unarchive::<ContactCard>()
            .caused_by(trc::location!())?
            .names
            .iter()
            .any(|name| name.parent_id == self.from)
        {
            return Ok(GroupwareCopy::Refused(WriteFailure::NotFound));
        }
        let mut vcard = content
            .deserialize::<ContactCardContent>()
            .caused_by(trc::location!())?
            .card;
        let uid = new_uid();
        replace_card_uid(&mut vcard, &uid);
        let Some(size) = card_size(self.server, &vcard) else {
            return Ok(GroupwareCopy::Refused(WriteFailure::Invalid));
        };
        if let Err(err) =
            assert_card_room(self.server, self.account_id, &self.resources, self.created).await
        {
            return store_failure(err).map(GroupwareCopy::Refused);
        }
        let writer = CardWriter {
            server: self.server,
            access_token: self.access_token,
            account_id: self.account_id,
            resources: &self.resources,
        };
        let written = match writer.prepare_create(self.to) {
            Ok(new) => {
                writer
                    .create(
                        new,
                        CardCreate {
                            name: card_name(&uid),
                            vcard,
                            size: Some(size),
                        },
                    )
                    .await
            }
            Err(err) => Err(err),
        };
        match written {
            Ok(written) => Ok(GroupwareCopy::Copied {
                document_id: written.document_id,
                change_id: written.change_id,
            }),
            Err(err) => card_failure(err).map(GroupwareCopy::Refused),
        }
    }

    async fn copy_event(&self, document_id: u32) -> trc::Result<GroupwareCopy> {
        let (Some(archive), Some(content)) = self
            .server
            .archive_and_field(
                self.account_id,
                Collection::CalendarEvent,
                document_id,
                CalendarEventField::Content.into(),
            )
            .await
            .caused_by(trc::location!())?
        else {
            return Ok(GroupwareCopy::Refused(WriteFailure::NotFound));
        };
        let event = archive
            .unarchive::<CalendarEvent>()
            .caused_by(trc::location!())?;
        if !event.names.iter().any(|name| name.parent_id == self.from) {
            return Ok(GroupwareCopy::Refused(WriteFailure::NotFound));
        }
        let viewer = EventViewer::of(self.access_token, self.account_id);
        if let Err(err) = viewer.assert_access(Some(event.privacy())) {
            return event_failure(err).map(GroupwareCopy::Refused);
        }
        let content = content
            .unarchive::<CalendarEventContent>()
            .caused_by(trc::location!())?;
        let mut audience = EventAudience::new(self.server, self.access_token, ViewRules::EXCHANGE);
        audience.set_resources(self.account_id, self.resources.clone());
        let Some(view) = audience
            .view(SharedEvent::of(self.account_id, event, content))
            .await
            .caused_by(trc::location!())?
        else {
            return Ok(GroupwareCopy::Refused(WriteFailure::NotFound));
        };
        let mut ical = view.into_ical().caused_by(trc::location!())?;
        let uid = new_uid();
        set_event_uid(&mut ical, &uid);
        let Some(size) = ical_size(self.server, &ical) else {
            return Ok(GroupwareCopy::Refused(WriteFailure::Invalid));
        };
        if let Err(err) =
            assert_event_room(self.server, self.account_id, &self.resources, self.created).await
        {
            return store_failure(err).map(GroupwareCopy::Refused);
        }
        let account_info = self
            .account_info
            .get_or_try_init(|| self.server.account_info(self.account_id))
            .await?;
        let writer = EventWriter::new(WriteContext {
            server: self.server,
            access_token: self.access_token,
            account_id: self.account_id,
            resources: &self.resources,
            account_info,
        });
        let written = match writer.prepare_create(self.to, &ical).await {
            Ok(new) => {
                writer
                    .create_with(
                        new.with_flags_of(event),
                        EventCreate {
                            name: event_name(&uid),
                            ical,
                            size: Some(size),
                            itip: ItipMode::Suppress,
                        },
                        CreateOptions {
                            attendee_limit: AttendeeLimit::Ignored,
                            ..Default::default()
                        },
                    )
                    .await
            }
            Err(err) => Err(err),
        };
        match written {
            Ok(written) => Ok(GroupwareCopy::Copied {
                document_id: written.document_id,
                change_id: written.change_id,
            }),
            Err(err) => event_failure(err).map(GroupwareCopy::Refused),
        }
    }
}

pub(crate) fn replace_card_uid(vcard: &mut VCard, uid: &str) {
    let value = SmallVec::from([VCardValue::Text(uid.to_string())]);
    match vcard
        .entries
        .iter_mut()
        .find(|entry| entry.name == VCardProperty::Uid)
    {
        Some(entry) => entry.values = value,
        None => vcard.entries.push(VCardEntry {
            group: None,
            name: VCardProperty::Uid,
            params: Vec::new(),
            values: value,
        }),
    }
}

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../stalwart-tests/unit/exchange/src/groupware_move/tests.rs"]
mod tests;
