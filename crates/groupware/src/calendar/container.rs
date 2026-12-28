/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{
    Disposal,
    cache::contents::ContainerContents,
    calendar::{
        ArchivedCalendar, Calendar, CalendarEvent, CalendarPreferences, EVENT_HAS_ALARMS,
        alarm::planner::{AlarmTasks, EventAlarmPlanner},
        event::delete::{CancelNotice, EventDelete},
        notification::{
            CalendarNotificationReap,
            change::{ChangeNotifier, NotifiedEvent},
        },
    },
    removal::ContainerRemoval,
};
use common::{
    GroupwareResources, Server,
    auth::{AccessToken, ChangedBy},
    storage::{batch::MAX_BATCH_DOCUMENTS, index::ObjectIndexBuilder},
};
use std::sync::Arc;
use store::{
    roaring::RoaringBitmap,
    write::{Archive, ArchiveBytes, BatchBuilder, PendingId, now},
};
use trc::AddContext;
use types::{collection::Collection, field::CalendarEventField};

impl Calendar {
    pub fn insert(
        self,
        changed_by: ChangedBy,
        account_id: u32,
        document_id: impl Into<PendingId>,
        batch: &mut BatchBuilder,
    ) -> trc::Result<&mut BatchBuilder> {
        let mut calendar = self;
        let now = now() as i64;
        calendar.modified = now;
        calendar.created = now;

        if calendar.preferences.is_empty() {
            calendar.preferences.push(CalendarPreferences {
                account_id,
                name: "default".to_string(),
                ..Default::default()
            });
        }

        batch
            .with_account_id(account_id)
            .with_collection(Collection::Calendar)
            .with_pending_document(document_id.into())
            .custom(
                ObjectIndexBuilder::<(), _>::new()
                    .with_changes(calendar)
                    .with_changed_by(changed_by),
            )
            .map(|b| b.commit_point())
    }

    pub fn update<'x>(
        self,
        changed_by: ChangedBy,
        calendar: Archive<&ArchivedCalendar>,
        account_id: u32,
        document_id: u32,
        batch: &'x mut BatchBuilder,
    ) -> trc::Result<&'x mut BatchBuilder> {
        let mut new_calendar = self;
        new_calendar.modified = now() as i64;

        batch
            .with_account_id(account_id)
            .with_collection(Collection::Calendar)
            .with_document(document_id)
            .custom(
                ObjectIndexBuilder::new()
                    .with_current(calendar)
                    .with_changes(new_calendar)
                    .with_changed_by(changed_by),
            )
            .map(|b| b.commit_point())
    }
}

pub struct CalendarContents<'x> {
    server: &'x Server,
    access_token: &'x AccessToken,
    account_id: u32,
    resources: &'x Arc<GroupwareResources>,
    calendar_ids: &'x [u32],
    except: RoaringBitmap,
    cancel: CancelNotice<'x>,
}

impl<'x> CalendarContents<'x> {
    pub fn new(
        server: &'x Server,
        access_token: &'x AccessToken,
        account_id: u32,
        resources: &'x Arc<GroupwareResources>,
        calendar_ids: &'x [u32],
    ) -> Self {
        CalendarContents {
            server,
            access_token,
            account_id,
            resources,
            calendar_ids,
            except: RoaringBitmap::new(),
            cancel: CancelNotice::Suppress,
        }
    }

    pub fn except(mut self, document_ids: &[u32]) -> Self {
        self.except = document_ids.iter().collect();
        self
    }

    pub fn with_cancel(mut self, cancel: CancelNotice<'x>) -> Self {
        self.cancel = cancel;
        self
    }

    pub async fn remove_calendars(
        self,
        removal: &ContainerRemoval<'_>,
        calendars: &[Archive<ArchiveBytes>],
        batch: &mut BatchBuilder,
    ) -> trc::Result<()> {
        let resources = self.resources;
        let calendar_ids = self.calendar_ids;
        removal.log_vanishing::<ArchivedCalendar>(resources, calendar_ids, batch);
        self.remove(batch).await?;
        for (&document_id, calendar) in calendar_ids.iter().zip(calendars) {
            let path = resources
                .container_resource_path_by_id(document_id)
                .map(|resource| resources.format_resource(resource));
            removal
                .remove(
                    document_id,
                    calendar
                        .to_unarchived::<Calendar>()
                        .caused_by(trc::location!())?,
                    path,
                    batch,
                )
                .await
                .caused_by(trc::location!())?;
        }
        Ok(())
    }

    pub async fn remove(self, batch: &mut BatchBuilder) -> trc::Result<u64> {
        let CalendarContents {
            server,
            access_token,
            account_id,
            resources,
            calendar_ids,
            except,
            cancel,
        } = self;
        server
            .reap_calendar_notifications(access_token, account_id, calendar_ids, batch)
            .await
            .caused_by(trc::location!())?;

        let (mut event_ids, mut with_metadata) = resources.contents_of(calendar_ids);
        if !except.is_empty() {
            event_ids.retain(|document_id| !except.contains(*document_id));
            with_metadata -= &except;
        }
        if event_ids.is_empty() {
            return Ok(0);
        }
        let changed_by = server
            .charged_to(access_token.changed_by(), account_id)
            .await
            .caused_by(trc::location!())?;
        let cleanup = server
            .preload_container_cleanup(
                changed_by,
                account_id,
                Collection::CalendarEvent,
                &with_metadata,
            )
            .await
            .caused_by(trc::location!())?;
        let notifies = !access_token.is_member(account_id);
        let content_for_all = notifies
            || cancel != CancelNotice::Suppress
            || Disposal::Archive
                .retention(server, Collection::CalendarEvent)
                .is_some();
        let alarm_ids = resources.event_ids_with_flags(EVENT_HAS_ALARMS);
        let mut alarms =
            EventAlarmPlanner::new(server, account_id).with_resources(resources.clone());
        let mut notifier =
            ChangeNotifier::new(server, access_token, account_id).with_calendars(resources);
        let mut content_ids = Vec::new();
        let mut freed = 0;
        for chunk in event_ids.chunks(MAX_BATCH_DOCUMENTS) {
            content_ids.clear();
            content_ids.extend(
                chunk
                    .iter()
                    .copied()
                    .filter(|document_id| content_for_all || alarm_ids.contains(*document_id)),
            );
            let mut archives = server
                .archive_chunk(
                    account_id,
                    Collection::CalendarEvent,
                    chunk,
                    Some((CalendarEventField::Content.field(), &content_ids)),
                )
                .await
                .caused_by(trc::location!())?;
            alarms.expect_tasks(AlarmTasks::for_chunk(
                account_id, chunk, &alarm_ids, &archives,
            )?);

            for &document_id in chunk {
                let Some(event_) = archives.take_archive(document_id) else {
                    continue;
                };
                let event = event_
                    .to_unarchived::<CalendarEvent>()
                    .caused_by(trc::location!())?;
                if event
                    .inner
                    .calendar_ids()
                    .all(|calendar_id| calendar_ids.contains(&calendar_id))
                {
                    freed += u64::from(event.inner.size.to_native());
                }
                let event_flags = event.inner.flags.to_native();
                let mut content = archives.take_value(document_id);
                for calendar_id in event
                    .inner
                    .calendar_ids()
                    .filter(|calendar_id| notifies && calendar_ids.contains(calendar_id))
                {
                    notifier
                        .removed(
                            NotifiedEvent {
                                id: document_id.into(),
                                flags: event_flags,
                                calendar_ids: &[calendar_id],
                            },
                            &mut content,
                            batch,
                        )
                        .await?;
                }
                EventDelete::new(server, changed_by, account_id, document_id, event)
                    .with_content(content)
                    .with_cancel(cancel)
                    .with_cleanup(&cleanup)
                    .remove_from(calendar_ids, None, &mut alarms, batch)
                    .await?;
            }
        }

        Ok(freed)
    }
}
