/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{
    Disposal, SizeWriter,
    calendar::{
        ArchivedCalendarEvent, CalendarEvent, CalendarEventContent, SupportedComponent,
        alarm::{planner::EventAlarmPlanner, schedule::EventAlarms},
        attendee_view::AttendeeView,
        event::{
            delete::EventDelete,
            validate::EventUids,
            view::{CopiedEvent, EventAudience, SharedEvent, ViewRules},
            writer::{EventWriteError, EventWriteResult, SupportedComponents},
        },
        notification::change::{ChangeNotifier, NotifiedEvent},
        privacy::EventViewer,
    },
    metadata::containers::{CopiedMetadata, ItemQuota},
    transfer::{TransferCase, TransferMode, TransferSource, TransferTarget},
    write::ItemWrite,
};
use common::{DavName, Server, auth::AccessToken, storage::dav::CachedUid};
use registry::schema::enums::StorageQuota;
use store::{
    ValueKey,
    write::{Archive, ArchiveBytes, BatchBuilder},
};
use trc::AddContext;
use types::{
    collection::{Collection, VanishedCollection},
    field::CalendarEventField,
};

pub struct EventTransfer<'x> {
    server: &'x Server,
    access_token: &'x AccessToken,
    from: TransferSource,
    to: TransferTarget<'x>,
    mode: TransferMode,
    schedule_tag: Option<u32>,
    notifier: ChangeNotifier<'x>,
}

pub struct EventCopy {
    pub event: CalendarEvent,
    pub content: CalendarEventContent,
    pub alarms: EventAlarms,
}

impl CopiedEvent {
    pub async fn filed_as(
        self,
        event: &Archive<&ArchivedCalendarEvent>,
        name: DavName,
        alarm_calendar_id: u32,
        planner: &mut EventAlarmPlanner<'_>,
    ) -> trc::Result<EventCopy> {
        let CopiedEvent {
            mut content,
            must_expand,
            hides_attendees,
        } = self;
        let mut event = event
            .deserialize::<CalendarEvent>()
            .caused_by(trc::location!())?;
        event.names = vec![name];
        if must_expand {
            planner
                .expand_in(&mut content, [alarm_calendar_id])
                .await
                .caused_by(trc::location!())?;
        }
        if must_expand || hides_attendees {
            event.size = SizeWriter::ical(&content.data.event) as u32;
        }
        let alarms = planner
            .planned_in(&content, event.flags, &[alarm_calendar_id])
            .await
            .caused_by(trc::location!())?;
        Ok(EventCopy {
            event,
            content,
            alarms,
        })
    }
}

impl<'x> EventTransfer<'x> {
    pub fn new(
        server: &'x Server,
        access_token: &'x AccessToken,
        from: TransferSource,
        to: TransferTarget<'x>,
        mode: TransferMode,
    ) -> Self {
        EventTransfer {
            notifier: ChangeNotifier::new(server, access_token, to.account_id)
                .with_calendars(to.resources),
            server,
            access_token,
            from,
            to,
            mode,
            schedule_tag: None,
        }
    }

    pub fn if_schedule_tag(mut self, schedule_tag: Option<u32>) -> Self {
        self.schedule_tag = schedule_tag;
        self
    }

    pub async fn commit(mut self) -> EventWriteResult<Option<u32>> {
        let stored = self
            .stored(self.from.account_id, self.from.document_id)
            .await?
            .ok_or(EventWriteError::NotFound)?;
        let event = stored
            .to_unarchived::<CalendarEvent>()
            .caused_by(trc::location!())?;
        let schedule_tag = event.inner.schedule_tag.as_ref().map(|tag| tag.to_native());
        if self.schedule_tag.is_some() && schedule_tag != self.schedule_tag {
            return Err(EventWriteError::ScheduleTagMismatch);
        }

        let case = TransferCase::new(event.inner.calendar_ids(), &self.from, &self.to, &self.mode)
            .ok_or(EventWriteError::NotFound)?;
        if case == TransferCase::Unchanged {
            return Ok(schedule_tag);
        }
        if self
            .to
            .overwritten_uid(&self.from)
            .is_some_and(|uid| uid != event.inner.uid.cached_uid())
        {
            return Err(EventWriteError::UidChanged(self.to.overwritten_path()));
        }
        let mut content = self.assert_allowed(case, event.inner).await?;

        let mut batch = BatchBuilder::new();
        let overwritten = self.to.overwritten_other(&self.from);
        let is_removed =
            case.leaves_container() || (case == TransferCase::NewDocument && self.mode.is_move());
        let freed = match overwritten {
            Some(document_id) => self.delete_overwritten(document_id, &mut batch).await?,
            None => None,
        };
        if is_removed {
            let removed = NotifiedEvent {
                id: self.from.document_id.into(),
                flags: event.inner.flags.to_native(),
                calendar_ids: &[self.from.container_id],
            };
            if self.from.account_id == self.to.account_id {
                self.notifier
                    .removed(removed, &mut content, &mut batch)
                    .await?;
            } else {
                ChangeNotifier::new(self.server, self.access_token, self.from.account_id)
                    .removed(removed, &mut content, &mut batch)
                    .await?;
            }
        }

        if case == TransferCase::NewDocument {
            self.write_document(event, content, freed, &mut batch)
                .await?;
        } else {
            self.write_names(case, event, content, &mut batch).await?;
        }

        self.server
            .commit_batch(batch)
            .await
            .caused_by(trc::location!())?;
        Ok(schedule_tag)
    }

    async fn assert_allowed(
        &self,
        case: TransferCase,
        event: &ArchivedCalendarEvent,
    ) -> EventWriteResult<Option<Archive<ArchiveBytes>>> {
        if case.adds_to_container() && !event.uid.is_empty() {
            self.to.resources.assert_unique_event_uid(
                self.to.container_id,
                &event.uid,
                EventViewer::of(self.access_token, self.to.account_id),
                self.to.overwritten,
            )?;
        }
        if case.adds_to_container() && self.to.already_holds(event.calendar_ids(), &self.from) {
            return Err(EventWriteError::UidConflict {
                document_id: self.from.document_id,
                href: self
                    .to
                    .resources
                    .format_resource_path_by_parent(self.from.document_id, self.to.container_id),
            });
        }

        if case.leaves_container()
            && AttendeeView::is_widened_by_refiling(
                event.flags.to_native(),
                EventViewer::of(self.access_token, self.from.account_id),
                self.to.resources,
                self.access_token,
                event.calendar_ids(),
                event
                    .calendar_ids()
                    .filter(|calendar_id| *calendar_id != self.from.container_id)
                    .chain([self.to.container_id]),
            )
        {
            return Err(EventWriteError::Forbidden);
        }

        if !case.adds_to_container() {
            return Ok(None);
        }
        let supported_components = SupportedComponents::fetch(
            self.server,
            self.to.resources,
            self.to.account_id,
            self.to.container_id,
        )
        .await?;
        if !supported_components.is_restricted() {
            return Ok(None);
        }
        let content = self.source_content().await?;
        supported_components.assert_supports(SupportedComponent::of_object(
            &content
                .unarchive::<CalendarEventContent>()
                .caused_by(trc::location!())?
                .data
                .event,
        ))?;
        Ok(Some(content))
    }

    async fn write_names(
        &mut self,
        case: TransferCase,
        event: Archive<&ArchivedCalendarEvent>,
        mut content: Option<Archive<ArchiveBytes>>,
        batch: &mut BatchBuilder,
    ) -> EventWriteResult<()> {
        let TransferSource {
            account_id,
            document_id,
            ..
        } = self.from;
        let mut new_event = event
            .deserialize::<CalendarEvent>()
            .caused_by(trc::location!())?;
        case.apply(&mut new_event.names, &self.to);

        if case == TransferCase::Link
            && new_event.names.len() > self.server.core.groupware.max_calendars_per_event
        {
            return Err(EventWriteError::Forbidden);
        }
        if case.adds_to_container() {
            self.notifier
                .added(
                    NotifiedEvent {
                        id: document_id.into(),
                        flags: event.inner.flags.to_native(),
                        calendar_ids: &[self.to.container_id],
                    },
                    &mut content,
                    batch,
                )
                .await?;
        }
        if !matches!(case, TransferCase::Rename { .. }) {
            EventAlarmPlanner::new(self.server, account_id)
                .reschedule(
                    document_id,
                    event.inner,
                    content,
                    &new_event.calendar_ids().collect::<Vec<_>>(),
                    batch,
                )
                .await
                .caused_by(trc::location!())?;
        }
        let changed_by = self
            .server
            .charged_to(self.access_token.changed_by(), account_id)
            .await
            .caused_by(trc::location!())?;
        if let TransferMode::Move { vanished_path } = &mut self.mode {
            batch
                .with_account_id(account_id)
                .log_vanished_item(VanishedCollection::Calendar, std::mem::take(vanished_path));
        }
        new_event
            .update_meta(
                ItemWrite::new(changed_by, account_id, document_id),
                event,
                batch,
            )
            .caused_by(trc::location!())?;
        Ok(())
    }

    async fn write_document(
        &mut self,
        event: Archive<&ArchivedCalendarEvent>,
        content: Option<Archive<ArchiveBytes>>,
        freed: Option<u64>,
        batch: &mut BatchBuilder,
    ) -> EventWriteResult<()> {
        let server = self.server;
        let from = self.from;
        let to = self.to;
        let event_flags = event.inner.flags.to_native();
        let content = match content {
            Some(content) => content,
            None => self.source_content().await?,
        };
        let mut copy = self.copy(&event, &content).await?;
        let metadata = CopiedMetadata::read_as(
            server,
            from.account_id,
            Collection::CalendarEvent,
            from.document_id,
            event.inner.metadata_kinds(),
            to.metadata_copy(self.access_token),
            self.mode.is_move(),
        )
        .await?;
        copy.event.set_metadata_kinds(metadata.kinds());
        let growth = (u64::from(copy.event.size) + metadata.stored_len())
            .saturating_sub(freed.unwrap_or_default());

        let mut vacated_account_id = None;
        if let TransferMode::Move { vanished_path } = &mut self.mode {
            if event.inner.names.len() == 1 {
                vacated_account_id = Some(from.account_id);
            }
            let changed_by = server
                .charged_to(self.access_token.changed_by(), from.account_id)
                .await
                .caused_by(trc::location!())?;
            let cleanup = metadata.source_cleanup(server, changed_by).await?;
            EventDelete::new(server, changed_by, from.account_id, from.document_id, event)
                .with_content(Some(content))
                .with_cleanup(&cleanup)
                .with_disposal(Disposal::Discard)
                .remove_from(
                    &[from.container_id],
                    Some(std::mem::take(vanished_path)),
                    &mut EventAlarmPlanner::new(server, from.account_id),
                    batch,
                )
                .await
                .caused_by(trc::location!())?;
        }

        let to_account = server.account(to.account_id).await?;
        if freed.is_none() {
            server.assert_object_quota(&to_account, StorageQuota::MaxCalendarEvents, 1, || {
                to.resources.resources.count(false)
            })?;
        }
        server
            .limit_item_quota(&to_account, vacated_account_id, growth, batch)
            .await?;
        let document_id = batch.reserve_document_id(to.account_id, Collection::CalendarEvent);
        self.notifier
            .created(
                NotifiedEvent {
                    id: document_id.into(),
                    flags: event_flags,
                    calendar_ids: &[to.container_id],
                },
                &copy.content.data.event,
                batch,
            )
            .await?;
        metadata
            .write(server, to.account_id, document_id, batch)
            .await?;
        copy.event
            .insert(
                copy.content,
                ItemWrite::new(
                    self.access_token.changed_by().charged_to(&to_account),
                    to.account_id,
                    document_id,
                ),
                copy.alarms,
                batch,
            )
            .caused_by(trc::location!())?;
        Ok(())
    }

    async fn copy(
        &self,
        event: &Archive<&ArchivedCalendarEvent>,
        content: &Archive<ArchiveBytes>,
    ) -> EventWriteResult<EventCopy> {
        let content = content
            .unarchive::<CalendarEventContent>()
            .caused_by(trc::location!())?;
        EventAudience::new(self.server, self.access_token, ViewRules::CALDAV)
            .copy(
                SharedEvent::of(self.from.account_id, event.inner, content),
                self.to.account_id,
            )
            .await?
            .filed_as(
                event,
                self.to.dav_name(),
                self.to.container_id,
                &mut EventAlarmPlanner::new(self.server, self.to.account_id),
            )
            .await
            .map_err(EventWriteError::from)
    }

    async fn delete_overwritten(
        &mut self,
        document_id: u32,
        batch: &mut BatchBuilder,
    ) -> EventWriteResult<Option<u64>> {
        let TransferTarget {
            account_id,
            container_id,
            resources,
            ..
        } = self.to;
        let Some(stored) = self.stored(account_id, document_id).await? else {
            return Ok(None);
        };
        let event = stored
            .to_unarchived::<CalendarEvent>()
            .caused_by(trc::location!())?;
        if AttendeeView::is_widened_by_removal(
            event.inner,
            EventViewer::of(self.access_token, account_id),
            resources,
            self.access_token,
            container_id,
        ) {
            return Err(EventWriteError::Forbidden);
        }
        let freed = (event.inner.names.len() == 1).then(|| event.inner.size.to_native().into());
        let mut content = None;
        self.notifier
            .removed(
                NotifiedEvent {
                    id: document_id.into(),
                    flags: event.inner.flags.to_native(),
                    calendar_ids: &[container_id],
                },
                &mut content,
                batch,
            )
            .await?;
        let changed_by = self
            .server
            .charged_to(self.access_token.changed_by(), account_id)
            .await
            .caused_by(trc::location!())?;
        EventDelete::new(self.server, changed_by, account_id, document_id, event)
            .with_content(content)
            .remove_from(
                &[container_id],
                None,
                &mut EventAlarmPlanner::new(self.server, account_id),
                batch,
            )
            .await
            .caused_by(trc::location!())?;
        Ok(freed)
    }

    async fn stored(
        &self,
        account_id: u32,
        document_id: u32,
    ) -> trc::Result<Option<Archive<ArchiveBytes>>> {
        self.server
            .store()
            .get_value::<Archive<ArchiveBytes>>(ValueKey::archive(
                account_id,
                Collection::CalendarEvent,
                document_id,
            ))
            .await
            .caused_by(trc::location!())
    }

    async fn source_content(&self) -> EventWriteResult<Archive<ArchiveBytes>> {
        self.server
            .store()
            .get_value::<Archive<ArchiveBytes>>(ValueKey::property(
                self.from.account_id,
                Collection::CalendarEvent,
                self.from.document_id,
                CalendarEventField::Content,
            ))
            .await
            .caused_by(trc::location!())?
            .ok_or(EventWriteError::NotFound)
    }
}
