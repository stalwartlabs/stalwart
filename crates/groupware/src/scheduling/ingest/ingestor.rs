/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{
    cache::GroupwareCache,
    calendar::{
        CalendarEvent, CalendarEventContent, CalendarEventData, CalendarEventNotification,
        CalendarEventNotificationContent, ChangedBy,
        alarm::planner::EventAlarmPlanner,
        booking::{BookingRequest, ResourceBookingHandler},
        notification::{NotificationAudience, quota::NotificationQuota},
        privacy::ICalendarPrivacy,
    },
    scheduling::{
        ItipError, ItipMessage, ItipSnapshots,
        inbound::{InboundItip, MergeResult, UninvitedReply, merge::ICalendarMerge},
        ingest::{
            ItipAutoAdd, ItipIngestError, ItipOrigin, StoredEventCopy, WriteAttempts,
            merge::{ItipMergeWriter, MergeSource},
        },
        recipient::RecipientPolicy,
    },
    write::ItemWrite,
};
use calcard::{
    common::timezone::Tz,
    icalendar::{
        ICalendar, ICalendarComponentType, ICalendarEntry, ICalendarMethod, ICalendarParameterName,
        ICalendarProperty, ICalendarValue,
    },
};
use common::{DavName, Server, auth::AccountInfo};
use registry::schema::{enums::StorageQuota, structs::AutomaticBooking};
use store::{
    rand,
    write::{BatchBuilder, now},
};
use trc::AddContext;
use types::{
    collection::Collection,
    field::{CalendarEventField, ContactField},
};

pub(super) struct ItipIngestor<'x> {
    pub server: &'x Server,
    pub account_info: &'x AccountInfo,
    pub sender: &'x str,
    pub origin: ItipOrigin,
    pub recipient: &'x str,
    pub itip_message: &'x str,
    pub auto_add: ItipAutoAdd,
}

impl ItipIngestor<'_> {
    pub async fn ingest(self) -> Result<Option<ItipMessage<ICalendar>>, ItipIngestError> {
        let ItipIngestor {
            server,
            account_info,
            auto_add,
            ..
        } = self;
        let policy = match auto_add {
            ItipAutoAdd::Policy => server.resource_booking_policy(account_info).await?,
            ItipAutoAdd::Consented => None,
        };
        let (booking_policy, booking_lock) = match policy {
            Some(policy) => match server
                .lock_resource_booking(account_info.account_id())
                .await
            {
                Ok(lock) => (Some(policy), Some(lock)),
                Err(err) => {
                    trc::error!(err.caused_by(trc::location!()));
                    (None, None)
                }
            },
            None => (None, None),
        };
        let mut attempts = WriteAttempts::new();
        let result = loop {
            let result = self.attempt(booking_policy.as_ref()).await;
            match &result {
                Err(ItipIngestError::Internal(err)) if attempts.retries(err).await => {}
                _ => break result,
            }
        };
        if let Some(lock) = booking_lock {
            lock.release().await;
        }
        result
    }

    async fn attempt(
        &self,
        booking_policy: Option<&AutomaticBooking>,
    ) -> Result<Option<ItipMessage<ICalendar>>, ItipIngestError> {
        let ItipIngestor {
            server,
            account_info,
            sender,
            origin,
            auto_add,
            ..
        } = *self;
        let itip = self.parse()?;
        let itip_snapshots = match ItipSnapshots::new(&itip, account_info.addresses()) {
            Ok(itip_snapshots) => itip_snapshots,
            Err(ItipError::NotOrganizerNorAttendee) if origin == ItipOrigin::Submission => {
                return Box::pin(self.forward(&itip)).await;
            }
            Err(err) => return Err(ItipIngestError::Message(err)),
        };
        match itip.itip_method()? {
            ICalendarMethod::Reply | ICalendarMethod::Refresh | ICalendarMethod::Counter => {
                if !itip_snapshots.sender_is_organizer_or_attendee(sender) {
                    return Err(ItipIngestError::Message(
                        ItipError::SenderIsNotOrganizerNorAttendee,
                    ));
                }
            }
            ICalendarMethod::Request => {
                if itip_snapshots.organizer.email.email != sender
                    && !itip_snapshots.components.values().all(|instance| {
                        instance.attendee_by_email(sender).is_some_and(|attendee| {
                            attendee.delegated_to.iter().any(|to| to.is_local)
                        })
                    })
                {
                    return Err(ItipIngestError::Message(ItipError::SenderIsNotOrganizer));
                }
            }
            ICalendarMethod::Add
            | ICalendarMethod::Cancel
            | ICalendarMethod::Publish
            | ICalendarMethod::Declinecounter => {
                if itip_snapshots.organizer.email.email != sender {
                    return Err(ItipIngestError::Message(ItipError::SenderIsNotOrganizer));
                }
            }
        }

        let changed_by = if let Some(id) = server.account_id_from_email(sender, true).await? {
            ChangedBy::PrincipalId(id)
        } else {
            ChangedBy::CalendarAddress(sender.into())
        };
        let uninvited = match (origin, &changed_by) {
            (ItipOrigin::Submission, ChangedBy::PrincipalId(_)) => UninvitedReply::Merge,
            _ => UninvitedReply::Refuse,
        };
        let is_request = itip.itip_method()? == &ICalendarMethod::Request;
        let from_organizer = itip_snapshots.organizer.email.email == sender;
        let booking = booking_policy
            .filter(|_| is_request && from_organizer)
            .map(|policy| BookingRequest {
                policy,
                organizer_is_local: matches!(changed_by, ChangedBy::PrincipalId(_)),
            });

        let account_id = account_info.account_id();
        let document_id = server
            .document_ids_matching(
                account_id,
                Collection::CalendarEvent,
                CalendarEventField::Uid,
                itip_snapshots.uid.as_bytes(),
            )
            .await
            .caused_by(trc::location!())?
            .iter()
            .next();

        if let Some(document_id) = document_id {
            let stored = StoredEventCopy::load(server, account_id, document_id)
                .await?
                .ok_or(ItipIngestError::Message(ItipError::EventNotFound))?;
            let event = stored
                .event
                .deserialize::<CalendarEvent>()
                .caused_by(trc::location!())?;
            let content = stored
                .content
                .deserialize::<CalendarEventContent>()
                .caused_by(trc::location!())?;

            let is_invitation = from_organizer
                && event.schedule_tag.is_some()
                && matches!(
                    itip.itip_method()?,
                    ICalendarMethod::Request | ICalendarMethod::Add
                );
            let snapshots = if is_invitation {
                ItipSnapshots::invited_by(sender, &content.data.event, account_info.addresses())
            } else {
                ItipSnapshots::new(&content.data.event, account_info.addresses())
            }?;
            let is_organizer_update = !itip_snapshots.organizer.email.is_local;
            match (InboundItip {
                ical: &content.data.event,
                snapshots,
                itip: &itip,
                itip_snapshots,
                sender: sender.to_string(),
                last_change: booking.is_none().then_some(event.modified),
                policy: RecipientPolicy::new(&server.core.groupware, event.flags),
                uninvited,
            }
            .process())?
            {
                MergeResult::Actions(changes) => {
                    ItipMergeWriter {
                        server,
                        account_info,
                        stored: &stored,
                        itip,
                        changed_by,
                        source: if is_organizer_update {
                            MergeSource::Organizer { booking }
                        } else {
                            MergeSource::Attendee
                        },
                    }
                    .commit(event, content, changes)
                    .await
                }
                MergeResult::Message(itip_message) => Ok(Some(itip_message)),
                MergeResult::None => Ok(None),
            }
        } else if is_request && !from_organizer {
            Err(ItipIngestError::Message(ItipError::SenderIsNotOrganizer))
        } else {
            if auto_add == ItipAutoAdd::Policy
                && booking.is_none()
                && !server.core.groupware.itip_auto_add
                && !matches!(changed_by, ChangedBy::PrincipalId(_))
                && !server
                    .document_exists(
                        account_id,
                        Collection::ContactCard,
                        ContactField::Email,
                        sender.as_bytes(),
                    )
                    .await
                    .caused_by(trc::location!())?
            {
                return Err(ItipIngestError::Message(ItipError::AutoAddDisabled));
            } else if !is_request {
                return Err(ItipIngestError::Message(ItipError::EventNotFound));
            }

            let mut ical = itip.clone();
            ical.import_itip()?;
            let reply = match &booking {
                Some(booking) => {
                    server
                        .book_resource(account_info, &mut ical, booking, None)
                        .await?
                }
                None => None,
            };

            if booking.as_ref().is_none_or(BookingRequest::is_authorized) {
                self.create_event(ical, itip, changed_by).await?;
            }

            Ok(reply)
        }
    }

    fn parse(&self) -> Result<ICalendar, ItipIngestError> {
        let mut itip = ICalendar::parse(self.itip_message)
            .map_err(|_| ItipIngestError::Message(ItipError::ICalendarParseError))
            .and_then(|ical| {
                if ical.components.len() > 1
                    && ical.components[0].component_type == ICalendarComponentType::VCalendar
                {
                    Ok(ical)
                } else {
                    Err(ItipIngestError::Message(ItipError::ICalendarParseError))
                }
            })?;

        let add_organizer = itip.components[0]
            .property(&ICalendarProperty::Method)
            .and_then(|v| v.values.first())
            .is_some_and(|v| {
                matches!(
                    v,
                    ICalendarValue::Method(ICalendarMethod::Reply | ICalendarMethod::Request)
                )
            });
        for comp in &mut itip.components {
            if comp.component_type.is_scheduling_object() {
                let mut has_organizer = false;
                let mut has_attendee = false;

                for entry in &mut comp.entries {
                    match entry.name {
                        ICalendarProperty::Organizer => has_organizer = true,
                        ICalendarProperty::Attendee => has_attendee = true,
                        _ => continue,
                    }
                    entry.params.retain(|param| {
                        !matches!(param.name, ICalendarParameterName::ScheduleForceSend)
                    });
                }

                if add_organizer && has_attendee && !has_organizer {
                    comp.entries.push(ICalendarEntry {
                        name: ICalendarProperty::Organizer,
                        params: vec![],
                        values: [ICalendarValue::Text(format!("mailto:{}", self.recipient))].into(),
                    });
                }
            }
        }

        Ok(itip)
    }

    async fn forward(
        &self,
        itip: &ICalendar,
    ) -> Result<Option<ItipMessage<ICalendar>>, ItipIngestError> {
        let ItipIngestor {
            server,
            account_info,
            sender,
            recipient,
            ..
        } = *self;
        if itip.itip_method()? != &ICalendarMethod::Request {
            return Err(ItipIngestError::Message(ItipError::NotOrganizerNorAttendee));
        }

        let sender_addresses = [sender.to_string()];
        let sender_snapshots = ItipSnapshots::new(itip, &sender_addresses)?;
        if sender_snapshots.organizer.email.email == sender {
            return Err(ItipIngestError::Message(ItipError::NotOrganizerNorAttendee));
        }
        let Some(sender_id) = server.account_id_from_email(sender, true).await? else {
            return Err(ItipIngestError::Message(ItipError::NotOrganizerNorAttendee));
        };

        if server
            .document_exists(
                account_info.account_id(),
                Collection::CalendarEvent,
                CalendarEventField::Uid,
                sender_snapshots.uid.as_bytes(),
            )
            .await
            .caused_by(trc::location!())?
        {
            return Err(ItipIngestError::Message(ItipError::SenderIsNotOrganizer));
        }

        let mut ical = itip.clone();
        ical.import_itip()?;
        ical.add_uninvited_attendee(recipient);
        self.create_event(ical, itip.clone(), ChangedBy::PrincipalId(sender_id))
            .await?;

        Ok(None)
    }

    async fn create_event(
        &self,
        ical: ICalendar,
        itip: ICalendar,
        changed_by: ChangedBy,
    ) -> Result<(), ItipIngestError> {
        let ItipIngestor {
            server,
            account_info,
            ..
        } = *self;
        let account_id = account_info.account_id();
        let account = server.account(account_id).await?;
        // SPDX-SnippetBegin
        // SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
        // SPDX-License-Identifier: LicenseRef-SEL
        #[cfg(feature = "enterprise")]
        server
            .has_available_tenant_quota(&account, self.itip_message.len() as u64)
            .await?;
        // SPDX-SnippetEnd

        let Some(parent_id) = server
            .get_or_create_default_calendar(account_info.account(), account_info.account())
            .await
            .caused_by(trc::location!())?
        else {
            return Err(ItipIngestError::Message(ItipError::NoDefaultCalendar));
        };

        let now = now() as i64;
        let event = CalendarEvent {
            names: vec![DavName {
                name: format!("{}_{}.ics", now, rand::random::<u64>()),
                parent_id,
            }],
            schedule_tag: Some(1),
            ..Default::default()
        };
        let current = ical.clone();
        let event_content = CalendarEventContent {
            data: CalendarEventData::new(
                ical,
                Tz::Floating,
                server.core.groupware.max_ical_instances,
            ),
            ..Default::default()
        };
        let alarms = EventAlarmPlanner::new(server, account_id)
            .planned(&event, &event_content)
            .await?;

        let notification = CalendarEventNotification {
            event_id: None,
            changed_by,
            calendar_ids: vec![parent_id],
            flags: NotificationAudience::of_event(event.flags)
                .with_privacy(current.privacy().is_public())
                .flags(),
            ..Default::default()
        };
        let notification_content = CalendarEventNotificationContent::Itip {
            message: itip,
            previous: None,
            current: Some(current),
        };

        let mut batch = BatchBuilder::new();
        batch.with_account_id(account_id);
        server.limit_disk_quota(&mut batch, &account);
        server.limit_object_quota(&mut batch, &account, StorageQuota::MaxCalendarEvents);
        let document_id = batch.reserve_document_id(account_id, Collection::CalendarEvent);
        event
            .insert(
                event_content,
                ItemWrite::new(account_info.changed_by(), account_id, document_id),
                alarms,
                &mut batch,
            )
            .caused_by(trc::location!())?;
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
                    ItemWrite::new(account_info.changed_by(), account_id, itip_document_id)
                        .with_parent_slot(Some(document_id)),
                    &mut batch,
                )
                .caused_by(trc::location!())?;
        }
        server
            .commit_batch(batch)
            .await
            .caused_by(trc::location!())?;

        Ok(())
    }
}
