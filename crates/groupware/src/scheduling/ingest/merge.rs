/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

#[cfg(stalwart_tests)]
use crate::scheduling::ingest::ITIP_MERGE_BARRIER;
use crate::{
    SizeWriter,
    cache::GroupwareCache,
    calendar::{
        CalendarEvent, CalendarEventContent, CalendarEventNotification,
        CalendarEventNotificationContent, ChangedBy, EVENT_NOTIFICATION_IS_CHANGE,
        alarm::planner::EventAlarmPlanner,
        booking::{BookingRequest, ResourceBookingHandler},
        notification::{
            CalendarReaders, NotificationAudience,
            hidden::{ChangeAudience, HiddenChange, VersionFlags},
            quota::NotificationQuota,
        },
        privacy::{EventPrivacy, ICalendarPrivacy},
    },
    scheduling::{
        ItipError, ItipMessage,
        inbound::{MergeAction, merge::ICalendarMerge},
        ingest::{ItipIngestError, StoredEventCopy},
    },
    write::{ItemWrite, StoredItem},
};
use calcard::icalendar::{ICalendar, ICalendarProperty};
use common::{Server, auth::AccountInfo};
use store::write::BatchBuilder;
use trc::AddContext;
use types::collection::{Collection, SyncCollection};

pub(in crate::scheduling) struct ItipMergeWriter<'x> {
    pub server: &'x Server,
    pub account_info: &'x AccountInfo,
    pub stored: &'x StoredEventCopy,
    pub itip: ICalendar,
    pub changed_by: ChangedBy,
    pub source: MergeSource<'x>,
}

pub(in crate::scheduling) enum MergeSource<'x> {
    Attendee,
    Organizer { booking: Option<BookingRequest<'x>> },
}

impl ItipMergeWriter<'_> {
    pub async fn commit(
        self,
        mut event: CalendarEvent,
        mut content: CalendarEventContent,
        changes: Vec<MergeAction>,
    ) -> Result<Option<ItipMessage<ICalendar>>, ItipIngestError> {
        let ItipMergeWriter {
            server,
            account_info,
            stored,
            itip,
            changed_by,
            source,
        } = self;
        let StoredEventCopy {
            account_id,
            document_id,
            ..
        } = *stored;
        let event_ = stored
            .event
            .to_unarchived::<CalendarEvent>()
            .caused_by(trc::location!())?;
        let content_ = stored
            .content
            .to_unarchived::<CalendarEventContent>()
            .caused_by(trc::location!())?;

        let privacy = EventPrivacy::from_flags(event_.inner.flags.to_native());
        let previous = content.data.event.clone();
        content.data.event.merge_itip(&itip, changes)?;
        if content
            .data
            .event
            .components
            .iter()
            .filter(|component| component.component_type.is_scheduling_object())
            .any(|component| {
                component
                    .entries
                    .iter()
                    .filter(|entry| entry.name == ICalendarProperty::Class)
                    .filter_map(|entry| entry.values.first())
                    .map(EventPrivacy::from_value)
                    .max()
                    .unwrap_or_default()
                    != privacy
            })
        {
            content.data.event.set_privacy(privacy);
        }
        let reply = match &source {
            MergeSource::Organizer {
                booking: Some(booking),
            } => {
                server
                    .book_resource(
                        account_info,
                        &mut content.data.event,
                        booking,
                        Some(document_id),
                    )
                    .await?
            }
            _ => None,
        };
        let current = content.data.event.clone();

        let new_size = SizeWriter::ical(&content.data.event) as u32;
        if new_size > server.core.groupware.max_ical_size as u32 {
            return Err(ItipIngestError::Message(ItipError::EventTooLarge));
        }

        let account = server.account(account_id).await?;
        // SPDX-SnippetBegin
        // SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
        // SPDX-License-Identifier: LicenseRef-SEL
        #[cfg(feature = "enterprise")]
        let extra_bytes = (new_size as u64).saturating_sub(event_.inner.size.to_native() as u64);
        #[cfg(feature = "enterprise")]
        if extra_bytes > 0 {
            server
                .has_available_tenant_quota(&account, extra_bytes)
                .await?;
        }
        // SPDX-SnippetEnd

        let mut planner = EventAlarmPlanner::new(server, account_id);
        let previous_alarms = planner.stored(event_.inner, content_.inner).await?;
        planner.expand(&event, &mut content).await?;
        let next_alarms = planner.planned(&event, &content).await?;
        if matches!(source, MergeSource::Organizer { .. }) {
            if let Some(schedule_tag) = &mut event.schedule_tag {
                *schedule_tag += 1;
            } else {
                event.schedule_tag = Some(1);
            }
        }

        let calendar_ids = event.calendar_ids().collect::<Vec<_>>();
        let version_flags = VersionFlags {
            previous: event_.inner.flags.to_native(),
            current: event.flags,
        };
        let ChangeAudience {
            audience,
            unaffected,
        } = match NotificationAudience::of_event(version_flags.previous | version_flags.current)
            .with_privacy(privacy.is_public())
        {
            NotificationAudience::Readers if version_flags.may_hide_changes() => {
                let calendars = server
                    .fetch_groupware_resources(account_id, account_id, SyncCollection::Calendar)
                    .await
                    .caused_by(trc::location!())?;
                let readers = CalendarReaders {
                    calendars: &calendars,
                    calendar_ids: &calendar_ids,
                };
                HiddenChange {
                    server,
                    readers,
                    limited_viewers: readers.limited_viewers(
                        |reader_id| matches!(changed_by, ChangedBy::PrincipalId(id) if id == reader_id),
                    ),
                    previous: &previous,
                    current: &current,
                }
                .audience()
                .await?
            }
            audience => audience.into(),
        };
        let notification = CalendarEventNotification {
            changed_by,
            event_id: Some(document_id),
            calendar_ids,
            dismissed_by: unaffected,
            flags: EVENT_NOTIFICATION_IS_CHANGE
                | audience.flags()
                | version_flags.notification_flags(),
            ..Default::default()
        };
        let notification_content = CalendarEventNotificationContent::Itip {
            message: itip,
            previous: Some(previous),
            current: Some(current),
        };

        let mut batch = BatchBuilder::new();
        batch.with_account_id(account_id);
        server.limit_disk_quota(&mut batch, &account);
        event
            .update_full(
                content,
                ItemWrite::new(account_info.changed_by(), account_id, document_id),
                StoredItem {
                    item: event_,
                    content: content_.inner,
                },
                &mut batch,
            )
            .caused_by(trc::location!())?;
        planner
            .replace(document_id, previous_alarms, next_alarms, &mut batch)
            .await?;
        if NotificationQuota::new(account_id)
            .reserve(server, notification_content.stored_size(), &mut batch)
            .await
            .caused_by(trc::location!())?
        {
            let itip_document_id =
                batch.reserve_document_id(account_id, Collection::CalendarEventNotification);
            notification
                .insert(
                    notification_content,
                    ItemWrite::new(account_info.changed_by(), account_id, itip_document_id),
                    &mut batch,
                )
                .caused_by(trc::location!())?;
        }
        #[cfg(stalwart_tests)]
        {
            let barrier = ITIP_MERGE_BARRIER.lock().ok().and_then(|slot| slot.clone());
            if let Some(barrier) = barrier
                && barrier.wait().await.is_leader()
                && let Ok(mut slot) = ITIP_MERGE_BARRIER.lock()
            {
                *slot = None;
            }
        }
        server
            .commit_batch(batch)
            .await
            .caused_by(trc::location!())?;

        Ok(reply)
    }
}
