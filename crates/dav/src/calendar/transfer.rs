/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{
    DavError,
    common::{
        assert_parent_limit,
        container::{ContainerCopy, ContainerKind, ContainerTransfer, MovedItem},
    },
};
use common::{DavName, storage::index::PresenceFlags};
#[cfg(not(any(feature = "dev_mode", stalwart_tests)))]
use groupware::cache::GroupwareCache;
use groupware::{
    Disposal,
    calendar::{
        ArchivedCalendar, ArchivedCalendarEvent, CALENDAR_SUBSCRIBED, Calendar, CalendarEvent,
        CalendarEventContent, CalendarPreferences, EVENT_HAS_ALARMS, Timezone,
        alarm::{
            alerts::CalendarSettings,
            planner::{AlarmTasks, EventAlarmPlanner},
        },
        container::CalendarContents,
        event::{
            delete::EventDelete,
            transfer::EventCopy,
            view::{EventAudience, SharedEvent, ViewRules},
            writer::EventWriteError,
        },
    },
    removal::ContainerRemoval,
    write::ItemWrite,
};
use http_proto::HttpResponse;
use hyper::StatusCode;
use store::{
    roaring::RoaringBitmap,
    write::{Archive, ArchiveBytes, BatchBuilder, PendingId},
};
use trc::AddContext;
use types::{
    collection::{Collection, VanishedCollection},
    field::CalendarEventField,
};

struct EventCopies<'x> {
    copy: ContainerCopy<'x>,
    calendar_id: PendingId,
    alarm_calendar_id: u32,
    alarm_ids: RoaringBitmap,
    from_alarms: EventAlarmPlanner<'x>,
    to_alarms: EventAlarmPlanner<'x>,
    audience: EventAudience<'x>,
    moved: Vec<MovedEvents>,
}

struct MovedEvents {
    tasks: AlarmTasks,
    events: Vec<MovedItem>,
}

impl ContainerTransfer<'_> {
    pub(super) async fn commit_calendar(self) -> crate::Result<HttpResponse> {
        #[cfg(not(any(feature = "dev_mode", stalwart_tests)))]
        if self.is_move
            && (self.to.overwritten.is_some() || self.is_cross_account())
            && self
                .server
                .default_calendar_id(self.from.account_id)
                .await?
                == Some(self.from.document_id)
        {
            return Err(DavError::forbidden(
                dav_proto::schema::response::CalCondition::DefaultCalendarNeeded,
            ));
        }

        let calendar_ = self.read_source(ContainerKind::CALENDAR).await?;
        let calendar = calendar_
            .to_unarchived::<Calendar>()
            .caused_by(trc::location!())?;
        if self.is_relocation() {
            return self.relocate_calendar(calendar).await;
        }

        let server = self.server;
        let (mut copy, items) = self
            .prepare(ContainerKind::CALENDAR, calendar.inner.metadata_kinds())
            .await?;
        let new_calendar = copy.new_calendar(&calendar)?;
        let mut batch = BatchBuilder::new();
        copy.remove_overwritten_calendar(&items.kept, &mut batch)
            .await?;

        let from_account_id = copy.transfer.from.account_id;
        let to_account_id = copy.transfer.to.account_id;
        let calendar_id = match copy.transfer.to.overwritten {
            Some(document_id) => PendingId::Assigned(document_id),
            None => PendingId::Slot(batch.reserve_document_id(to_account_id, Collection::Calendar)),
        };
        let alarm_calendar_id = calendar_id.assigned().unwrap_or(u32::MAX);
        let mut to_alarms = EventAlarmPlanner::new(server, to_account_id);
        to_alarms.default_alerts.set_calendar_settings(
            to_account_id,
            alarm_calendar_id,
            CalendarSettings::from(&new_calendar),
        );
        copy.metadata
            .write(server, to_account_id, calendar_id, &mut batch)
            .await
            .caused_by(trc::location!())?;
        new_calendar
            .insert(copy.to_changed_by, to_account_id, calendar_id, &mut batch)
            .caused_by(trc::location!())?;

        let mut audience =
            EventAudience::new(server, copy.transfer.access_token, ViewRules::CALDAV);
        audience.set_resources(from_account_id, copy.transfer.from.resources.clone());
        let mut events = EventCopies {
            alarm_ids: copy
                .transfer
                .from
                .resources
                .event_ids_with_flags(EVENT_HAS_ALARMS),
            copy,
            calendar_id,
            alarm_calendar_id,
            from_alarms: EventAlarmPlanner::new(server, from_account_id),
            to_alarms,
            audience,
            moved: Vec::new(),
        };
        for chunk in items.chunks() {
            events.copy_chunk(chunk, &mut batch).await?;
        }
        events.copy.assert_quota().await?;
        events.copy.log_lost_items(&items, &mut batch);

        let copy_commits = batch.commit_point_count();
        if events.copy.transfer.is_move {
            events.copy.log_vanishing_source(&mut batch);
        }
        events.delete_moved(&mut batch).await?;
        let mut copy = events.copy;
        if copy.transfer.is_move {
            copy.delete_source_calendar(calendar, &mut batch).await?;
        }
        copy.commit(batch, copy_commits, &items).await
    }

    async fn relocate_calendar(
        self,
        calendar: Archive<&ArchivedCalendar>,
    ) -> crate::Result<HttpResponse> {
        let server = self.server;
        let account_id = self.from.account_id;
        let document_id = self.from.document_id;
        let mut new_calendar = calendar
            .deserialize::<Calendar>()
            .caused_by(trc::location!())?;
        new_calendar.name = self.to.name.to_string();

        let changed_by = server
            .charged_to(self.access_token.changed_by(), account_id)
            .await?;
        let mut batch = BatchBuilder::new();
        if let Some(overwritten) = self.to.overwritten {
            if let Some(replaced) = self
                .read_overwritten(ContainerKind::CALENDAR, overwritten)
                .await?
            {
                CalendarContents::new(
                    server,
                    self.access_token,
                    account_id,
                    self.to.resources,
                    &[overwritten],
                )
                .remove(&mut batch)
                .await
                .caused_by(trc::location!())?;
                self.log_lost_items(
                    ContainerKind::CALENDAR,
                    overwritten,
                    document_id,
                    |_| true,
                    &mut batch,
                );
                ContainerRemoval::new(server, changed_by, account_id)
                    .in_one_commit(true)
                    .pass_default_to(document_id)
                    .remove(
                        overwritten,
                        replaced
                            .to_unarchived::<Calendar>()
                            .caused_by(trc::location!())?,
                        None,
                        &mut batch,
                    )
                    .await
                    .caused_by(trc::location!())?;
            }
            self.log_moved_items(ContainerKind::CALENDAR, &mut batch);
        }
        batch
            .with_account_id(account_id)
            .log_vanished_item(VanishedCollection::Calendar, self.from.vanished_path);
        new_calendar
            .update(changed_by, calendar, account_id, document_id, &mut batch)
            .caused_by(trc::location!())?;
        server
            .commit_batch(batch)
            .await
            .caused_by(trc::location!())?;

        Ok(HttpResponse::new(if self.to.overwritten.is_some() {
            StatusCode::NO_CONTENT
        } else {
            StatusCode::CREATED
        }))
    }
}

impl ContainerCopy<'_> {
    fn new_calendar(&self, source: &Archive<&ArchivedCalendar>) -> trc::Result<Calendar> {
        let ContainerTransfer {
            access_token,
            from,
            to,
            ..
        } = &self.transfer;
        let mut calendar = source
            .deserialize::<Calendar>()
            .caused_by(trc::location!())?;
        let personal_id = access_token.personal_id(from.account_id, Collection::Calendar);
        let preference = [personal_id, from.account_id]
            .into_iter()
            .find_map(|account_id| {
                calendar
                    .preferences
                    .iter()
                    .position(|preferences| preferences.account_id == account_id)
            })
            .map(|idx| calendar.preferences.swap_remove(idx))
            .unwrap_or_default();
        calendar.set_metadata_kinds(self.metadata.kinds());
        calendar.name = to.name.to_string();
        calendar.acls.clear();
        calendar.preferences = vec![CalendarPreferences {
            account_id: to.account_id,
            name: preference.name,
            description: preference.description,
            default_alerts: preference.default_alerts,
            sort_order: 0,
            color: preference.color,
            flags: CALENDAR_SUBSCRIBED,
            time_zone: Timezone::Default,
        }];
        Ok(calendar)
    }

    async fn remove_overwritten_calendar(
        &mut self,
        kept_event_ids: &[u32],
        batch: &mut BatchBuilder,
    ) -> trc::Result<()> {
        let ContainerTransfer {
            server,
            access_token,
            to,
            ..
        } = &self.transfer;
        let Some(document_id) = to.overwritten else {
            return Ok(());
        };
        let Some(calendar_) = self
            .transfer
            .read_overwritten(ContainerKind::CALENDAR, document_id)
            .await?
        else {
            return Ok(());
        };
        let calendar = calendar_
            .to_unarchived::<Calendar>()
            .caused_by(trc::location!())?;
        self.replaced_size = CalendarContents::new(
            server,
            access_token,
            to.account_id,
            to.resources,
            &[document_id],
        )
        .except(kept_event_ids)
        .remove(batch)
        .await
        .caused_by(trc::location!())?;
        ContainerRemoval::new(server, self.to_changed_by, to.account_id)
            .keep_default()
            .remove(document_id, calendar, None, batch)
            .await
            .caused_by(trc::location!())
    }

    async fn delete_source_calendar(
        &mut self,
        calendar: Archive<&ArchivedCalendar>,
        batch: &mut BatchBuilder,
    ) -> trc::Result<()> {
        let cleanup = self
            .metadata
            .source_cleanup(self.transfer.server, self.from_changed_by)
            .await
            .caused_by(trc::location!())?;
        let vanished_path = std::mem::take(&mut self.transfer.from.vanished_path);
        let ContainerTransfer { server, from, .. } = &self.transfer;
        ContainerRemoval::new(server, self.from_changed_by, from.account_id)
            .with_cleanup(&cleanup)
            .remove(from.document_id, calendar, Some(vanished_path), batch)
            .await
            .caused_by(trc::location!())
    }
}

impl EventCopies<'_> {
    async fn copy_chunk(&mut self, chunk: &[u32], batch: &mut BatchBuilder) -> crate::Result<()> {
        let transfer = &self.copy.transfer;
        let from_account_id = transfer.from.account_id;
        let is_cross_account = transfer.is_cross_account();
        let content_ids = chunk
            .iter()
            .copied()
            .filter(|document_id| is_cross_account || self.alarm_ids.contains(*document_id))
            .collect::<Vec<_>>();
        let mut archives = transfer
            .server
            .archive_chunk(
                from_account_id,
                Collection::CalendarEvent,
                chunk,
                Some((CalendarEventField::Content.field(), &content_ids)),
            )
            .await
            .caused_by(trc::location!())?;
        let is_cross_move = is_cross_account && transfer.is_move;
        let mut moved = None;
        if !is_cross_account || is_cross_move {
            let tasks = AlarmTasks::for_chunk(from_account_id, chunk, &self.alarm_ids, &archives)?;
            if is_cross_move {
                moved = Some(MovedEvents {
                    tasks,
                    events: Vec::with_capacity(chunk.len()),
                });
            } else {
                self.to_alarms.expect_tasks(tasks);
            }
        }

        for &document_id in chunk {
            let Some(event_) = archives.take_archive(document_id) else {
                continue;
            };
            let event = event_
                .to_unarchived::<CalendarEvent>()
                .caused_by(trc::location!())?;
            let Some(name) = self.copy.item_name(&event.inner.names, self.calendar_id) else {
                continue;
            };
            let content = archives.take_value(document_id);
            if is_cross_account {
                let content = content.ok_or(DavError::Code(StatusCode::NOT_FOUND))?;
                self.copy_event(document_id, event, &content, name, batch)
                    .await?;
                if let Some(moved) = &mut moved {
                    moved.events.push(MovedItem {
                        document_id,
                        item: event_,
                        content,
                    });
                }
            } else {
                self.link_event(document_id, event, content, name, batch)
                    .await?;
            }
        }
        self.moved.extend(moved);
        Ok(())
    }

    async fn link_event(
        &mut self,
        document_id: u32,
        event: Archive<&ArchivedCalendarEvent>,
        content: Option<Archive<ArchiveBytes>>,
        name: DavName,
        batch: &mut BatchBuilder,
    ) -> crate::Result<()> {
        let ContainerTransfer { server, from, .. } = &self.copy.transfer;
        let mut new_event = event
            .deserialize::<CalendarEvent>()
            .caused_by(trc::location!())?;
        self.copy.unlink(&mut new_event.names);
        let calendar_ids = new_event
            .calendar_ids()
            .chain([self.alarm_calendar_id])
            .collect::<Vec<_>>();
        new_event.names.push(name);
        assert_parent_limit(
            event.inner.names.len(),
            new_event.names.len(),
            server.core.groupware.max_calendars_per_event,
        )?;
        self.to_alarms
            .reschedule(document_id, event.inner, content, &calendar_ids, batch)
            .await
            .caused_by(trc::location!())?;
        new_event
            .update_meta(
                ItemWrite::new(self.copy.from_changed_by, from.account_id, document_id)
                    .with_parent_slot(self.calendar_id.slot()),
                event,
                batch,
            )
            .caused_by(trc::location!())?;
        Ok(())
    }

    async fn copy_event(
        &mut self,
        document_id: u32,
        event: Archive<&ArchivedCalendarEvent>,
        content: &Archive<ArchiveBytes>,
        name: DavName,
        batch: &mut BatchBuilder,
    ) -> crate::Result<()> {
        let ContainerTransfer {
            from, to, is_move, ..
        } = &self.copy.transfer;
        let stored = content
            .unarchive::<CalendarEventContent>()
            .caused_by(trc::location!())?;
        let copied = match self
            .audience
            .copy(
                SharedEvent::of(from.account_id, event.inner, stored),
                to.account_id,
            )
            .await
        {
            Ok(copied) => copied,
            Err(EventWriteError::NotFound) if !*is_move => return Ok(()),
            Err(err) => return Err(err.into()),
        };
        let EventCopy {
            event: mut new_event,
            content: new_content,
            alarms,
        } = copied
            .filed_as(&event, name, self.alarm_calendar_id, &mut self.to_alarms)
            .await
            .caused_by(trc::location!())?;
        new_event.set_metadata_kinds(self.copy.item_metadata_kinds(document_id));

        let to_account_id = to.account_id;
        let to_document_id = batch.reserve_document_id(to_account_id, Collection::CalendarEvent);
        self.copy
            .write_item_metadata(document_id, to_document_id, batch)
            .await?;
        self.copy
            .count_item(document_id, new_event.size, event.inner.names.len());
        new_event
            .insert(
                new_content,
                ItemWrite::new(self.copy.to_changed_by, to_account_id, to_document_id)
                    .with_parent_slot(self.calendar_id.slot()),
                alarms,
                batch,
            )
            .caused_by(trc::location!())?;
        Ok(())
    }

    async fn delete_moved(&mut self, batch: &mut BatchBuilder) -> trc::Result<()> {
        let ContainerTransfer { server, from, .. } = &self.copy.transfer;
        for MovedEvents { tasks, events } in std::mem::take(&mut self.moved) {
            self.from_alarms.expect_tasks(tasks);
            for MovedItem {
                document_id,
                item,
                content,
            } in events
            {
                let event = item
                    .to_unarchived::<CalendarEvent>()
                    .caused_by(trc::location!())?;
                EventDelete::new(
                    server,
                    self.copy.from_changed_by,
                    from.account_id,
                    document_id,
                    event,
                )
                .with_content(Some(content))
                .with_cleanup(self.copy.item_cleanup())
                .with_disposal(Disposal::Discard)
                .remove_from(&[from.document_id], None, &mut self.from_alarms, batch)
                .await
                .caused_by(trc::location!())?;
            }
        }
        Ok(())
    }
}
