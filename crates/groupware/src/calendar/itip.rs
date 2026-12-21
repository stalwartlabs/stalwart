/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{
    SizeWriter,
    cache::GroupwareCache,
    calendar::{
        ArchivedCalendarEventContent, CalendarEvent, CalendarEventContent, CalendarEventData,
        CalendarEventNotification, CalendarEventNotificationContent, ChangedBy,
        EVENT_HIDE_ATTENDEES, EVENT_NOTIFICATION_IS_CHANGE,
        alerts::DefaultAlertsResolver,
        booking::{BookingRequest, ResourceBookingHandler},
        expand::SECONDS_PER_DAY,
        notification::NotificationAudience,
        privacy::{EventPrivacy, ICalendarPrivacy},
        schedule::{AlarmTasks, EventAlarmScheduler, EventAlarmUsers},
        storage::NotificationQuota,
    },
    scheduling::{
        Email, InstanceId, ItipEntryValue, ItipError, ItipMessage, ItipSnapshots,
        format::hyperlink,
        inbound::{
            MergeAction, MergeResult, UninvitedReply, itip_add_uninvited_attendee,
            itip_import_message, itip_merge_changes, itip_method, itip_process_message,
        },
        itip::{itip_add_tz, itip_build_envelope},
        recipient::RecipientPolicy,
        snapshot::itip_snapshot,
    },
    strip_mailto_scheme,
};
use calcard::{
    common::{IanaString, PartialDateTime, timezone::Tz},
    icalendar::{
        ArchivedICalendarProperty, ICalendar, ICalendarComponent, ICalendarComponentType,
        ICalendarEntry, ICalendarMethod, ICalendarParameter, ICalendarParameterName,
        ICalendarParameterValue, ICalendarParticipationRole, ICalendarParticipationStatus,
        ICalendarProperty, ICalendarValue,
    },
};
use common::{
    DavName, Server,
    auth::{
        AccessToken, AccountInfo,
        link_token::{LinkToken, RsvpClaim},
    },
    brand::public::LocalizedBrand,
};
use compact_str::ToCompactString;
use registry::schema::{
    enums::{Permission, StorageQuota},
    structs::AutomaticBooking,
};
use std::{net::IpAddr, ops::RangeInclusive, time::Duration};
use store::{
    ValueKey,
    rand::{self, RngExt},
    write::{Archive, ArchiveBytes, BatchBuilder, now, serialize::rkyv_deserialize},
};
use trc::AddContext;
use types::{
    collection::Collection,
    field::{CalendarEventField, ContactField},
};
const MAX_RSVP_COMMENT_LEN: usize = 512;
const MAX_WRITE_ATTEMPTS: usize = 3;
const WRITE_RETRY_BACKOFF_MS: RangeInclusive<u64> = 1..=15;

#[cfg(stalwart_tests)]
pub static ITIP_MERGE_BARRIER: std::sync::Mutex<Option<std::sync::Arc<tokio::sync::Barrier>>> =
    std::sync::Mutex::new(None);

pub enum ItipIngestError {
    Message(ItipError),
    Internal(trc::Error),
}

#[derive(Default)]
pub struct ItipRsvpUrl(String);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ItipOrigin {
    Submission,
    Delivery,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ItipSendStatus {
    Send,
    NotRequested,
    SchedulingDisabled,
    NoCalendarAddress,
    NoPermission,
    EventInPast,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ItipAutoAdd {
    Policy,
    Consented,
}

pub trait ItipIngest: Sync + Send {
    fn itip_ingest(
        &self,
        account_info: &AccountInfo,
        sender: &str,
        origin: ItipOrigin,
        recipient: &str,
        itip_message: &str,
    ) -> impl Future<Output = Result<Option<ItipMessage<ICalendar>>, ItipIngestError>> + Send {
        self.itip_ingest_with(
            account_info,
            sender,
            origin,
            recipient,
            itip_message,
            ItipAutoAdd::Policy,
        )
    }

    fn itip_ingest_with(
        &self,
        account_info: &AccountInfo,
        sender: &str,
        origin: ItipOrigin,
        recipient: &str,
        itip_message: &str,
        auto_add: ItipAutoAdd,
    ) -> impl Future<Output = Result<Option<ItipMessage<ICalendar>>, ItipIngestError>> + Send;

    fn itip_updates_known_event(
        &self,
        account_id: u32,
        sender: &str,
        recipient: &str,
        itip_message: &str,
    ) -> impl Future<Output = trc::Result<bool>> + Send;

    fn http_rsvp_url(
        &self,
        account_id: u32,
        document_id: u32,
        attendee: &str,
    ) -> Option<ItipRsvpUrl>;

    fn http_rsvp_handle(
        &self,
        request: RsvpRequest,
        remote_ip: IpAddr,
    ) -> impl Future<Output = trc::Result<Result<RsvpReply, RsvpError>>> + Send;

    #[allow(clippy::too_many_arguments)]
    fn itip_ingest_once(
        &self,
        account_info: &AccountInfo,
        sender: &str,
        origin: ItipOrigin,
        recipient: &str,
        itip_message: &str,
        auto_add: ItipAutoAdd,
        booking_policy: Option<&AutomaticBooking>,
    ) -> impl Future<Output = Result<Option<ItipMessage<ICalendar>>, ItipIngestError>> + Send;

    fn itip_ingest_forward(
        &self,
        account_info: &AccountInfo,
        sender: &str,
        recipient: &str,
        itip: &ICalendar,
        itip_message: &str,
    ) -> impl Future<Output = Result<Option<ItipMessage<ICalendar>>, ItipIngestError>> + Send;

    fn itip_create_event(
        &self,
        account_info: &AccountInfo,
        ical: ICalendar,
        itip: ICalendar,
        changed_by: ChangedBy,
        itip_message: &str,
    ) -> impl Future<Output = Result<(), ItipIngestError>> + Send;

    #[allow(clippy::too_many_arguments)]
    fn commit_itip_merge(
        &self,
        account_info: &AccountInfo,
        account_id: u32,
        document_id: u32,
        archive: &Archive<ArchiveBytes>,
        content_archive: &Archive<ArchiveBytes>,
        event: CalendarEvent,
        content: CalendarEventContent,
        changes: Vec<MergeAction>,
        itip: ICalendar,
        changed_by: ChangedBy,
        is_organizer_update: bool,
        booking: Option<BookingRequest<'_>>,
    ) -> impl Future<Output = Result<Option<ItipMessage<ICalendar>>, ItipIngestError>> + Send;
    fn http_rsvp_sync_attendee_copy(
        &self,
        target: RsvpTarget,
        attendee: &str,
        part_stat: &ICalendarParticipationStatus,
    ) -> impl Future<Output = trc::Result<()>> + Send;

    fn http_rsvp_attendee_copy(
        &self,
        rsvp: &RsvpClaim,
        uid: &str,
        organizer: &str,
        remote_ip: IpAddr,
    ) -> impl Future<Output = trc::Result<Option<RsvpTarget>>> + Send;

    fn decode_rsvp_token(&self, token: &str) -> Result<RsvpClaim, RsvpError>;
}

impl ItipIngest for Server {
    async fn itip_updates_known_event(
        &self,
        account_id: u32,
        sender: &str,
        recipient: &str,
        itip_message: &str,
    ) -> trc::Result<bool> {
        let Ok(itip) = ICalendar::parse(itip_message) else {
            return Ok(false);
        };
        let from_organizer = match itip_method(&itip) {
            Ok(ICalendarMethod::Request | ICalendarMethod::Cancel) => true,
            Ok(ICalendarMethod::Reply | ICalendarMethod::Counter | ICalendarMethod::Refresh) => {
                false
            }
            _ => return Ok(false),
        };
        let Some(uid) = itip.uids().next() else {
            return Ok(false);
        };
        let Some(document_id) = self
            .document_ids_matching(
                account_id,
                Collection::CalendarEvent,
                CalendarEventField::Uid,
                uid.as_bytes(),
            )
            .await
            .caused_by(trc::location!())?
            .iter()
            .next()
        else {
            return Ok(false);
        };
        let Some(content) = self
            .store()
            .get_value::<Archive<ArchiveBytes>>(ValueKey::property(
                account_id,
                Collection::CalendarEvent,
                document_id,
                CalendarEventField::Content,
            ))
            .await
            .caused_by(trc::location!())?
        else {
            return Ok(false);
        };
        let content = content
            .unarchive::<CalendarEventContent>()
            .caused_by(trc::location!())?;

        let organizer_address = if from_organizer { sender } else { recipient };
        let mut organizer_matches = None;
        let mut sender_is_attendee = false;
        let mut delegated_by_recipient = false;
        for entry in content
            .data
            .event
            .components
            .iter()
            .filter(|component| component.component_type.is_scheduling_object())
            .flat_map(|component| component.entries.iter())
        {
            let is_organizer = match entry.name {
                ArchivedICalendarProperty::Organizer => true,
                ArchivedICalendarProperty::Attendee => false,
                _ => continue,
            };
            let Some(address) = entry
                .values
                .first()
                .and_then(|value| value.as_text())
                .map(strip_mailto_scheme)
            else {
                continue;
            };
            if is_organizer {
                let matches = address.eq_ignore_ascii_case(organizer_address);
                if from_organizer && !matches {
                    return Ok(false);
                }
                organizer_matches = Some(organizer_matches.unwrap_or(true) && matches);
            } else if !from_organizer && address.eq_ignore_ascii_case(sender) {
                sender_is_attendee = true;
                delegated_by_recipient |= entry
                    .parameters(&ICalendarParameterName::DelegatedFrom)
                    .filter_map(|value| value.as_text())
                    .any(|value| strip_mailto_scheme(value).eq_ignore_ascii_case(recipient));
            }
        }

        let organizer_matches = organizer_matches == Some(true);
        Ok(if from_organizer {
            organizer_matches
        } else {
            sender_is_attendee && (organizer_matches || delegated_by_recipient)
        })
    }

    async fn itip_ingest_with(
        &self,
        account_info: &AccountInfo,
        sender: &str,
        origin: ItipOrigin,
        recipient: &str,
        itip_message: &str,
        auto_add: ItipAutoAdd,
    ) -> Result<Option<ItipMessage<ICalendar>>, ItipIngestError> {
        let policy = match auto_add {
            ItipAutoAdd::Policy => self.resource_booking_policy(account_info).await?,
            ItipAutoAdd::Consented => None,
        };
        let (booking_policy, booking_lock) = match policy {
            Some(policy) => match self.lock_resource_booking(account_info.account_id()).await {
                Ok(lock) => (Some(policy), Some(lock)),
                Err(err) => {
                    trc::error!(err.caused_by(trc::location!()));
                    (None, None)
                }
            },
            None => (None, None),
        };
        let mut attempt = 1;
        let result = loop {
            match self
                .itip_ingest_once(
                    account_info,
                    sender,
                    origin,
                    recipient,
                    itip_message,
                    auto_add,
                    booking_policy.as_ref(),
                )
                .await
            {
                Err(ItipIngestError::Internal(err))
                    if err.is_assertion_failure() && attempt < MAX_WRITE_ATTEMPTS =>
                {
                    attempt += 1;
                    let backoff = rand::rng().random_range(WRITE_RETRY_BACKOFF_MS);
                    tokio::time::sleep(Duration::from_millis(backoff)).await;
                }
                result => break result,
            }
        };
        if let Some(lock) = booking_lock {
            lock.release().await;
        }
        result
    }

    fn http_rsvp_url(
        &self,
        account_id: u32,
        document_id: u32,
        attendee: &str,
    ) -> Option<ItipRsvpUrl> {
        let base_url = self.core.groupware.itip_http_rsvp_url.as_ref()?;
        let token = LinkToken::Rsvp(RsvpClaim {
            account_id,
            document_id,
            attendee: attendee.to_string(),
            expires: now() + self.core.groupware.itip_http_rsvp_expiration,
        })
        .encode(self.core.groupware.scheduling.link_cipher.as_ref()?)?;
        Some(ItipRsvpUrl(format!("{base_url}#i={token}")))
    }

    async fn http_rsvp_handle(
        &self,
        request: RsvpRequest,
        remote_ip: IpAddr,
    ) -> trc::Result<Result<RsvpReply, RsvpError>> {
        let rsvp = match self.decode_rsvp_token(&request.token) {
            Ok(rsvp) => rsvp,
            Err(reason) => return Ok(Err(reason)),
        };

        let part_stat = match request.part_stat() {
            Ok(part_stat) => part_stat,
            Err(reason) => return Ok(Err(reason)),
        };
        let comment = match request.sanitized_comment() {
            Ok(comment) => comment,
            Err(reason) => return Ok(Err(reason)),
        };

        let (Some(archive), Some(content_archive)) = self
            .archive_and_field(
                rsvp.account_id,
                Collection::CalendarEvent,
                rsvp.document_id,
                CalendarEventField::Content.field(),
            )
            .await
            .caused_by(trc::location!())?
        else {
            return Ok(Err(RsvpError::EventNotFound));
        };

        let organizer_info = self
            .account_info(rsvp.account_id)
            .await
            .caused_by(trc::location!())?;

        // Without a participation status this is a request for the invitation details
        let Some(part_stat) = part_stat else {
            let flags = archive
                .unarchive::<CalendarEvent>()
                .caused_by(trc::location!())?
                .flags
                .to_native();
            let ical = content_archive
                .unarchive::<CalendarEventContent>()
                .and_then(|content| rkyv_deserialize::<_, ICalendar>(&content.data.event))
                .caused_by(trc::location!())?;

            let mut reply = build_rsvp_invitation(
                &ical,
                &rsvp.attendee,
                organizer_info.addresses(),
                flags & EVENT_HIDE_ATTENDEES != 0,
            );
            if let Ok(RsvpReply::Invitation(invitation)) = &mut reply {
                invitation.brand = self
                    .account_brand(rsvp.account_id, request.lang)
                    .await
                    .caused_by(trc::location!())?;
            }
            return Ok(reply);
        };

        // Locate the attendee within the organizer's copy of the event
        let content = content_archive
            .deserialize::<CalendarEventContent>()
            .caused_by(trc::location!())?;
        let Some(snapshots) = itip_snapshot(&content.data.event, organizer_info.addresses(), false)
            .ok()
            .filter(|snapshots| snapshots.organizer.email.is_local)
        else {
            return Ok(Err(RsvpError::NotParticipant));
        };
        let mut is_participant = false;
        let mut instances = Vec::with_capacity(snapshots.components.len());
        for (instance_id, instance) in &snapshots.components {
            let Some(attendee) = instance
                .attendees
                .iter()
                .find(|attendee| attendee.email.email.eq_ignore_ascii_case(&rsvp.attendee))
            else {
                continue;
            };
            is_participant = true;

            if attendee.part_stat != Some(&part_stat) {
                instances.push(instance_id);
            }
        }

        if !is_participant {
            return Ok(Err(RsvpError::NotParticipant));
        }

        // A response identical to the stored one is a no-op, so no reply is sent
        if instances.is_empty() {
            return Ok(Ok(RsvpReply::recorded(&part_stat)));
        }
        instances.sort_unstable();
        let event = archive
            .deserialize::<CalendarEvent>()
            .caused_by(trc::location!())?;

        // Deliver the reply to the organizer without going through the mail queue
        let mut reply = build_rsvp_reply(
            &snapshots,
            &instances,
            &rsvp.attendee,
            &part_stat,
            comment.as_deref(),
        );
        itip_add_tz(&mut reply, &content.data.event);
        let attendee_copy = self
            .http_rsvp_attendee_copy(
                &rsvp,
                snapshots.uid,
                &snapshots.organizer.email.email,
                remote_ip,
            )
            .await?;
        let changed_by = if let Some(account_id) = self
            .account_id_from_email(&rsvp.attendee, true)
            .await
            .caused_by(trc::location!())?
        {
            ChangedBy::PrincipalId(account_id)
        } else {
            ChangedBy::CalendarAddress(rsvp.attendee.as_str().into())
        };

        let merge =
            itip_snapshot(&reply, organizer_info.addresses(), false).and_then(|reply_snapshots| {
                itip_process_message(
                    &content.data.event,
                    snapshots,
                    &reply,
                    reply_snapshots,
                    rsvp.attendee.clone(),
                    RecipientPolicy::new(&self.core.groupware, event.flags),
                    UninvitedReply::Refuse,
                )
            });
        let changes = match merge {
            Ok(MergeResult::Actions(changes)) => changes,
            Ok(MergeResult::Message(_) | MergeResult::None) => {
                trc::event!(
                    Calendar(trc::CalendarEvent::ItipMessageError),
                    AccountId = rsvp.account_id,
                    DocumentId = rsvp.document_id,
                    From = rsvp.attendee.clone(),
                    Details = "RSVP reply did not apply to any instance",
                );

                return Ok(Err(RsvpError::ServerError));
            }
            Err(err) => {
                trc::event!(
                    Calendar(trc::CalendarEvent::ItipMessageError),
                    AccountId = rsvp.account_id,
                    DocumentId = rsvp.document_id,
                    From = rsvp.attendee.clone(),
                    Details = err.to_compact_string(),
                );

                return Ok(Err(RsvpError::ServerError));
            }
        };

        match self
            .commit_itip_merge(
                &organizer_info,
                rsvp.account_id,
                rsvp.document_id,
                &archive,
                &content_archive,
                event,
                content,
                changes,
                reply,
                changed_by,
                false,
                None,
            )
            .await
        {
            Ok(_) => {}
            Err(ItipIngestError::Message(err)) => {
                trc::event!(
                    Calendar(trc::CalendarEvent::ItipMessageError),
                    AccountId = rsvp.account_id,
                    DocumentId = rsvp.document_id,
                    From = rsvp.attendee.clone(),
                    Details = err.to_compact_string(),
                );

                return Ok(Err(RsvpError::ServerError));
            }
            Err(ItipIngestError::Internal(err)) => {
                return Err(err.caused_by(trc::location!()));
            }
        }

        // Only once the organizer holds the reply is the attendee's own copy brought in line
        if let Some(target) = attendee_copy {
            self.http_rsvp_sync_attendee_copy(target, &rsvp.attendee, &part_stat)
                .await?;
        }

        Ok(Ok(RsvpReply::recorded(&part_stat)))
    }

    async fn itip_ingest_once(
        &self,
        account_info: &AccountInfo,
        sender: &str,
        origin: ItipOrigin,
        recipient: &str,
        itip_message: &str,
        auto_add: ItipAutoAdd,
        booking_policy: Option<&AutomaticBooking>,
    ) -> Result<Option<ItipMessage<ICalendar>>, ItipIngestError> {
        // Parse and validate the iTIP message
        let mut itip = ICalendar::parse(itip_message)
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

        // Microsoft Exchange does not include the organizer in REPLY, assume it is the recipient.
        // This will be validated against the stored event anyway.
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
                        values: [ICalendarValue::Text(format!("mailto:{recipient}"))].into(),
                    });
                }
            }
        }

        let itip_snapshots = match itip_snapshot(&itip, account_info.addresses(), false) {
            Ok(itip_snapshots) => itip_snapshots,
            Err(ItipError::NotOrganizerNorAttendee) if origin == ItipOrigin::Submission => {
                return Box::pin(self.itip_ingest_forward(
                    account_info,
                    sender,
                    recipient,
                    &itip,
                    itip_message,
                ))
                .await;
            }
            Err(err) => return Err(ItipIngestError::Message(err)),
        };
        match itip_method(&itip)? {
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

        // Obtain changedBy
        let changed_by = if let Some(id) = self.account_id_from_email(sender, true).await? {
            ChangedBy::PrincipalId(id)
        } else {
            ChangedBy::CalendarAddress(sender.into())
        };
        let uninvited = match (origin, &changed_by) {
            (ItipOrigin::Submission, ChangedBy::PrincipalId(_)) => UninvitedReply::Merge,
            _ => UninvitedReply::Refuse,
        };
        let is_request = itip_method(&itip)? == &ICalendarMethod::Request;
        let from_organizer = itip_snapshots.organizer.email.email == sender;
        let booking = booking_policy
            .filter(|_| is_request && from_organizer)
            .map(|policy| BookingRequest {
                policy,
                organizer_is_local: matches!(changed_by, ChangedBy::PrincipalId(_)),
            });

        // Find event by UID
        let account_id = account_info.account_id();
        let document_id = self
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
            let (archive, content_archive) = self
                .archive_and_field(
                    account_id,
                    Collection::CalendarEvent,
                    document_id,
                    CalendarEventField::Content.field(),
                )
                .await
                .caused_by(trc::location!())?;
            if let Some(archive) = archive {
                let Some(content_archive) = content_archive else {
                    return Err(ItipIngestError::Message(ItipError::EventNotFound));
                };

                let event = archive
                    .deserialize::<CalendarEvent>()
                    .caused_by(trc::location!())?;
                let content = content_archive
                    .deserialize::<CalendarEventContent>()
                    .caused_by(trc::location!())?;

                // Process the iTIP message
                let snapshots =
                    itip_snapshot(&content.data.event, account_info.addresses(), false)?;
                let is_organizer_update = !itip_snapshots.organizer.email.is_local;
                match itip_process_message(
                    &content.data.event,
                    snapshots,
                    &itip,
                    itip_snapshots,
                    sender.to_string(),
                    RecipientPolicy::new(&self.core.groupware, event.flags),
                    uninvited,
                )? {
                    MergeResult::Actions(changes) => {
                        self.commit_itip_merge(
                            account_info,
                            account_id,
                            document_id,
                            &archive,
                            &content_archive,
                            event,
                            content,
                            changes,
                            itip,
                            changed_by,
                            is_organizer_update,
                            booking,
                        )
                        .await
                    }
                    MergeResult::Message(itip_message) => Ok(Some(itip_message)),
                    MergeResult::None => Ok(None),
                }
            } else {
                Err(ItipIngestError::Message(ItipError::EventNotFound))
            }
        } else if is_request && !from_organizer {
            Err(ItipIngestError::Message(ItipError::SenderIsNotOrganizer))
        } else {
            // Verify that auto-adding invitations is allowed
            if auto_add == ItipAutoAdd::Policy
                && booking.is_none()
                && !self.core.groupware.itip_auto_add
                && !matches!(changed_by, ChangedBy::PrincipalId(_))
                && !self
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

            // Import the iTIP message
            let mut ical = itip.clone();
            itip_import_message(&mut ical)?;
            let reply = match &booking {
                Some(booking) => {
                    self.book_resource(account_info, &mut ical, booking, None)
                        .await?
                }
                None => None,
            };

            if booking.as_ref().is_none_or(BookingRequest::is_authorized) {
                self.itip_create_event(account_info, ical, itip, changed_by, itip_message)
                    .await?;
            }

            Ok(reply)
        }
    }

    async fn itip_ingest_forward(
        &self,
        account_info: &AccountInfo,
        sender: &str,
        recipient: &str,
        itip: &ICalendar,
        itip_message: &str,
    ) -> Result<Option<ItipMessage<ICalendar>>, ItipIngestError> {
        if itip_method(itip)? != &ICalendarMethod::Request {
            return Err(ItipIngestError::Message(ItipError::NotOrganizerNorAttendee));
        }

        let sender_addresses = [sender.to_string()];
        let sender_snapshots = itip_snapshot(itip, &sender_addresses, false)?;
        if sender_snapshots.organizer.email.email == sender {
            return Err(ItipIngestError::Message(ItipError::NotOrganizerNorAttendee));
        }
        let Some(sender_id) = self.account_id_from_email(sender, true).await? else {
            return Err(ItipIngestError::Message(ItipError::NotOrganizerNorAttendee));
        };

        if self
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
        itip_import_message(&mut ical)?;
        itip_add_uninvited_attendee(&mut ical, recipient);
        self.itip_create_event(
            account_info,
            ical,
            itip.clone(),
            ChangedBy::PrincipalId(sender_id),
            itip_message,
        )
        .await?;

        Ok(None)
    }

    #[cfg_attr(not(feature = "enterprise"), allow(unused_variables))]
    async fn itip_create_event(
        &self,
        account_info: &AccountInfo,
        ical: ICalendar,
        itip: ICalendar,
        changed_by: ChangedBy,
        itip_message: &str,
    ) -> Result<(), ItipIngestError> {
        let account_id = account_info.account_id();
        let account = self.account(account_id).await?;
        // SPDX-SnippetBegin
        // SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
        // SPDX-License-Identifier: LicenseRef-SEL
        // Validate quota
        #[cfg(feature = "enterprise")]
        if self
            .has_available_tenant_quota(&account, itip_message.len() as u64)
            .await
            .is_err()
        {
            return Err(ItipIngestError::Message(ItipError::QuotaExceeded));
        }
        // SPDX-SnippetEnd

        // Obtain parent calendar
        let Some(parent_id) = self
            .get_or_create_default_calendar(account_info.account(), account_info.account())
            .await
            .caused_by(trc::location!())?
        else {
            return Err(ItipIngestError::Message(ItipError::NoDefaultCalendar));
        };

        // Build event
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
                self.core.groupware.max_ical_instances,
            ),
            ..Default::default()
        };
        let next_email_alarms = self
            .next_event_alarms(
                account_id,
                &EventAlarmUsers::new(account_id, &event_content)?.with_event_flags(event.flags),
                &event_content.data,
                &[parent_id],
                now,
                &mut DefaultAlertsResolver::default(),
            )
            .await
            .caused_by(trc::location!())?;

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

        // Prepare write batch
        let mut batch = BatchBuilder::new();
        batch.with_account_id(account_id);
        self.limit_disk_quota(&mut batch, &account);
        self.limit_object_quota(&mut batch, &account, StorageQuota::MaxCalendarEvents);
        let document_id = batch.reserve_document_id(account_id, Collection::CalendarEvent);
        event
            .insert(
                event_content,
                account_info.changed_by(),
                account_id,
                document_id,
                None,
                next_email_alarms,
                &mut batch,
            )
            .caused_by(trc::location!())?;
        if NotificationQuota::default()
            .reserve(
                self,
                account_id,
                notification_content.stored_size(),
                &mut batch,
            )
            .await
            .caused_by(trc::location!())?
        {
            let itip_document_id =
                batch.reserve_document_id(account_id, Collection::CalendarEventNotification);
            notification
                .insert(
                    notification_content,
                    account_info.changed_by(),
                    account_id,
                    itip_document_id,
                    Some(document_id),
                    &mut batch,
                )
                .caused_by(trc::location!())?;
        }
        self.commit_batch(batch).await.caused_by(trc::location!())?;

        Ok(())
    }

    async fn commit_itip_merge(
        &self,
        account_info: &AccountInfo,
        account_id: u32,
        document_id: u32,
        archive: &Archive<ArchiveBytes>,
        content_archive: &Archive<ArchiveBytes>,
        mut event: CalendarEvent,
        mut content: CalendarEventContent,
        changes: Vec<MergeAction>,
        itip: ICalendar,
        changed_by: ChangedBy,
        is_organizer_update: bool,
        booking: Option<BookingRequest<'_>>,
    ) -> Result<Option<ItipMessage<ICalendar>>, ItipIngestError> {
        let event_ = archive
            .to_unarchived::<CalendarEvent>()
            .caused_by(trc::location!())?;
        let content_ = content_archive
            .to_unarchived::<CalendarEventContent>()
            .caused_by(trc::location!())?;

        // Merge changes
        let privacy = EventPrivacy::from_flags(event_.inner.flags.to_native());
        let previous = content.data.event.clone();
        itip_merge_changes(&mut content.data.event, &itip, changes)?;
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
        let reply = match &booking {
            Some(booking) if is_organizer_update => {
                self.book_resource(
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

        // Calculate the new ical size
        let new_size = SizeWriter::ical(&content.data.event) as u32;
        if new_size > self.core.groupware.max_ical_size as u32 {
            return Err(ItipIngestError::Message(ItipError::EventTooLarge));
        }

        let account = self.account(account_id).await?;
        // SPDX-SnippetBegin
        // SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
        // SPDX-License-Identifier: LicenseRef-SEL
        // Validate quota
        #[cfg(feature = "enterprise")]
        let extra_bytes = (new_size as u64).saturating_sub(event_.inner.size.to_native() as u64);
        #[cfg(feature = "enterprise")]
        if extra_bytes > 0
            && self
                .has_available_tenant_quota(&account, extra_bytes)
                .await
                .is_err()
        {
            return Err(ItipIngestError::Message(ItipError::QuotaExceeded));
        }
        // SPDX-SnippetEnd

        // Build event
        let now = now() as i64;
        let mut resolver = DefaultAlertsResolver::default();
        let default_alerts = resolver
            .resolve_for_content(
                self,
                account_id,
                account_id,
                &content,
                event.names.iter().map(DavName::parent_id),
            )
            .await?;
        let calendar_ids = event
            .names
            .iter()
            .map(DavName::parent_id)
            .collect::<Vec<_>>();
        let prev_email_alarms = self
            .next_event_alarms(
                account_id,
                &EventAlarmUsers::new(account_id, content_.inner)?
                    .with_event_flags(event_.inner.flags.to_native()),
                &content_.inner.data,
                &calendar_ids,
                now,
                &mut resolver,
            )
            .await?;
        content.data = CalendarEventData::new_with_default_alerts(
            content.data.event,
            Tz::Floating,
            self.core.groupware.max_ical_instances,
            &default_alerts,
        );
        let next_email_alarms = self
            .next_event_alarms(
                account_id,
                &EventAlarmUsers::new(account_id, &content)?.with_event_flags(event.flags),
                &content.data,
                &calendar_ids,
                now,
                &mut resolver,
            )
            .await?;
        if is_organizer_update {
            if let Some(schedule_tag) = &mut event.schedule_tag {
                *schedule_tag += 1;
            } else {
                event.schedule_tag = Some(1);
            }
        }

        // Build event for schedule inbox
        let notification = CalendarEventNotification {
            changed_by,
            event_id: Some(document_id),
            calendar_ids: calendar_ids.clone(),
            flags: EVENT_NOTIFICATION_IS_CHANGE
                | NotificationAudience::of_event(event.flags | event_.inner.flags.to_native())
                    .with_privacy(privacy.is_public())
                    .flags(),
            ..Default::default()
        };
        let notification_content = CalendarEventNotificationContent::Itip {
            message: itip,
            previous: Some(previous),
            current: Some(current),
        };

        // Prepare write batch
        let mut batch = BatchBuilder::new();
        batch.with_account_id(account_id);
        self.limit_disk_quota(&mut batch, &account);
        event
            .update_full(
                content,
                account_info.changed_by(),
                event_,
                content_.inner,
                account_id,
                document_id,
                None,
                &mut batch,
            )
            .caused_by(trc::location!())?;
        self.replace_event_alarms(
            account_id,
            document_id,
            prev_email_alarms,
            next_email_alarms,
            &mut AlarmTasks::None,
            &mut batch,
        )
        .await?;
        if NotificationQuota::default()
            .reserve(
                self,
                account_id,
                notification_content.stored_size(),
                &mut batch,
            )
            .await
            .caused_by(trc::location!())?
        {
            let itip_document_id =
                batch.reserve_document_id(account_id, Collection::CalendarEventNotification);
            notification
                .insert(
                    notification_content,
                    account_info.changed_by(),
                    account_id,
                    itip_document_id,
                    None,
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
        self.commit_batch(batch).await.caused_by(trc::location!())?;

        Ok(reply)
    }

    async fn http_rsvp_sync_attendee_copy(
        &self,
        target: RsvpTarget,
        attendee: &str,
        part_stat: &ICalendarParticipationStatus,
    ) -> trc::Result<()> {
        let event = target
            .archive
            .to_unarchived::<CalendarEvent>()
            .caused_by(trc::location!())?;
        let content = target
            .content_archive
            .to_unarchived::<CalendarEventContent>()
            .caused_by(trc::location!())?;
        let new_event = event
            .deserialize::<CalendarEvent>()
            .caused_by(trc::location!())?;
        let mut new_content = content
            .deserialize::<CalendarEventContent>()
            .caused_by(trc::location!())?;
        let mut did_change = false;

        for component in &mut new_content.data.event.components {
            if !component.component_type.is_scheduling_object() {
                continue;
            }

            for entry in &mut component.entries {
                if entry.name != ICalendarProperty::Attendee
                    || !entry
                        .calendar_address()
                        .is_some_and(|v| v.eq_ignore_ascii_case(attendee))
                {
                    continue;
                }

                let mut has_partstat = false;
                for param in &mut entry.params {
                    if let (
                        ICalendarParameterName::Partstat,
                        ICalendarParameterValue::Partstat(current),
                    ) = (&param.name, &mut param.value)
                    {
                        has_partstat = true;
                        if *current != *part_stat {
                            *current = part_stat.clone();
                            did_change = true;
                        }
                    }
                }

                if !has_partstat {
                    entry
                        .params
                        .push(ICalendarParameter::partstat(part_stat.clone()));
                    did_change = true;
                }
            }
        }

        if did_change {
            let attendee_info = self
                .account_info(target.account_id)
                .await
                .caused_by(trc::location!())?;
            let mut batch = BatchBuilder::new();
            new_event
                .update_full(
                    new_content,
                    attendee_info.changed_by(),
                    event,
                    content.inner,
                    target.account_id,
                    target.document_id,
                    None,
                    &mut batch,
                )
                .caused_by(trc::location!())?;
            self.commit_batch(batch).await.caused_by(trc::location!())?;
        }

        Ok(())
    }

    async fn http_rsvp_attendee_copy(
        &self,
        rsvp: &RsvpClaim,
        uid: &str,
        organizer: &str,
        remote_ip: IpAddr,
    ) -> trc::Result<Option<RsvpTarget>> {
        if !self.core.groupware.itip_enabled {
            return Ok(None);
        }

        let Some(account_id) = self
            .account_id_from_email(&rsvp.attendee, true)
            .await
            .caused_by(trc::location!())?
            .filter(|account_id| *account_id != rsvp.account_id)
        else {
            return Ok(None);
        };

        let can_send = match self.access_token(account_id).await {
            Ok(access_token) => {
                AccessToken::new(access_token, remote_ip).is_ok_and(|access_token| {
                    access_token.has_permission(Permission::CalendarSchedulingSend)
                })
            }
            Err(err) => {
                trc::error!(
                    err.account_id(account_id)
                        .caused_by(trc::location!())
                        .details("Failed to obtain access token for RSVP attendee")
                );
                false
            }
        };
        if !can_send {
            return Ok(None);
        }

        for document_id in self
            .document_ids_matching(
                account_id,
                Collection::CalendarEvent,
                CalendarEventField::Uid,
                uid.as_bytes(),
            )
            .await
            .caused_by(trc::location!())?
        {
            let (Some(archive), Some(content_archive)) = self
                .archive_and_field(
                    account_id,
                    Collection::CalendarEvent,
                    document_id,
                    CalendarEventField::Content.field(),
                )
                .await
                .caused_by(trc::location!())?
            else {
                continue;
            };
            if content_archive
                .unarchive::<CalendarEventContent>()
                .caused_by(trc::location!())?
                .is_organized_by(organizer)
            {
                return Ok(Some(RsvpTarget {
                    account_id,
                    document_id,
                    archive,
                    content_archive,
                }));
            }
        }

        Ok(None)
    }

    fn decode_rsvp_token(&self, token: &str) -> Result<RsvpClaim, RsvpError> {
        let cipher = self
            .core
            .groupware
            .scheduling
            .link_cipher
            .as_ref()
            .ok_or(RsvpError::InvalidLink)?;
        match LinkToken::decode(cipher, token) {
            Some(LinkToken::Rsvp(claim)) if claim.expires >= now() => Ok(claim),
            Some(LinkToken::Rsvp(_)) => Err(RsvpError::Expired),
            _ => Err(RsvpError::InvalidLink),
        }
    }
}

pub struct RsvpTarget {
    account_id: u32,
    document_id: u32,
    archive: Archive<ArchiveBytes>,
    content_archive: Archive<ArchiveBytes>,
}

impl ArchivedCalendarEventContent {
    fn is_organized_by(&self, organizer: &str) -> bool {
        let mut organizers = self
            .data
            .event
            .components
            .iter()
            .filter(|component| component.component_type.is_scheduling_object())
            .flat_map(|component| component.entries.iter())
            .filter(|entry| matches!(entry.name, ArchivedICalendarProperty::Organizer))
            .map(|entry| {
                entry
                    .values
                    .first()
                    .and_then(|value| value.as_text())
                    .and_then(|address| Email::new(address, &[]))
            })
            .peekable();
        organizers.peek().is_some()
            && organizers.all(|address| address.is_some_and(|address| address.email == organizer))
    }
}

fn build_rsvp_reply(
    snapshots: &ItipSnapshots<'_>,
    instances: &[&InstanceId],
    attendee: &str,
    part_stat: &ICalendarParticipationStatus,
    comment: Option<&str>,
) -> ICalendar {
    let dt_stamp = PartialDateTime::now();
    let mut message = ICalendar {
        components: Vec::with_capacity(instances.len() + 1),
    };
    message
        .components
        .push(itip_build_envelope(ICalendarMethod::Reply));

    for instance_id in instances {
        let Some(instance) = snapshots.components.get(*instance_id) else {
            continue;
        };
        let mut reply = ICalendarComponent {
            component_type: instance.comp.component_type.clone(),
            entries: Vec::with_capacity(8),
            component_ids: vec![],
        };

        reply.add_property(
            ICalendarProperty::Organizer,
            ICalendarValue::Text(snapshots.organizer.email.to_string()),
        );
        reply.add_property_with_params(
            ICalendarProperty::Attendee,
            [ICalendarParameter::partstat(part_stat.clone())],
            ICalendarValue::Text(format!("mailto:{attendee}")),
        );
        reply.add_uid(snapshots.uid);
        reply.add_dtstamp(dt_stamp.clone());
        reply.add_sequence(instance.sequence.unwrap_or_default());

        if !matches!(instance_id, InstanceId::Main)
            && let Some(recurrence_id) = instance
                .comp
                .entries
                .iter()
                .find(|entry| entry.name == ICalendarProperty::RecurrenceId)
        {
            reply.entries.push(recurrence_id.clone());
        }

        if let Some(comment) = comment {
            reply.add_property(
                ICalendarProperty::Comment,
                ICalendarValue::Text(comment.to_string()),
            );
        }

        reply.entries.push(ICalendarEntry {
            name: ICalendarProperty::RequestStatus,
            params: vec![],
            values: vec![
                ICalendarValue::Text("2.0".to_string()),
                ICalendarValue::Text("Success".to_string()),
            ]
            .into(),
        });

        let comp_id = message.components.len() as u32;
        message.components[0].component_ids.push(comp_id);
        message.components.push(reply);
    }

    message
}

fn utc_midnight(date: &PartialDateTime) -> Option<i64> {
    PartialDateTime {
        hour: Some(0),
        minute: Some(0),
        second: Some(0),
        tz_hour: None,
        tz_minute: None,
        tz_minus: false,
        ..date.clone()
    }
    .to_timestamp()
}

fn build_rsvp_invitation(
    ical: &ICalendar,
    attendee: &str,
    account_emails: &[String],
    hide_attendees: bool,
) -> Result<RsvpReply, RsvpError> {
    let Ok(snapshots) = itip_snapshot(ical, account_emails, false) else {
        return Err(RsvpError::NotParticipant);
    };
    let instance = snapshots.main_instance_or_default();
    let Some(participant) = instance
        .attendees
        .iter()
        .find(|candidate| candidate.email.email.eq_ignore_ascii_case(attendee))
    else {
        return Err(RsvpError::NotParticipant);
    };

    let mut invitation = RsvpInvitation {
        kind: if instance.comp.entries.iter().any(|entry| {
            entry.name == ICalendarProperty::Status
                && entry
                    .values
                    .first()
                    .and_then(|value| value.as_text())
                    .is_some_and(|value| value.eq_ignore_ascii_case("CANCELLED"))
        }) {
            "cancel"
        } else if instance.sequence.is_some_and(|sequence| sequence > 0) {
            "update"
        } else {
            "request"
        },
        attendee: RsvpParticipant {
            name: participant.name.map(|name| name.to_string()),
            email: participant.email.email.clone(),
            partstat: Some(
                participant
                    .part_stat
                    .map_or(ICalendarParticipationStatus::NeedsAction.as_str(), |v| {
                        v.as_str()
                    }),
            ),
            is_organizer: false,
        },
        ..Default::default()
    };

    let mut end = None;
    let mut length = None;
    for entry in &instance.entries {
        match (&entry.name, &entry.value) {
            (ICalendarProperty::Summary, ItipEntryValue::Text(text)) => {
                invitation.summary = Some(text.to_string())
            }
            (ICalendarProperty::Description, ItipEntryValue::Text(text)) => {
                invitation.description = Some(text.to_string())
            }
            (ICalendarProperty::Location, ItipEntryValue::Text(text)) => {
                invitation.location = Some(text.to_string())
            }
            (ICalendarProperty::Conference, ItipEntryValue::Text(text))
                if invitation.conference.is_none() =>
            {
                invitation.conference = Some(RsvpConference {
                    url: hyperlink(text).map(|url| url.to_string()),
                    value: text.to_string(),
                });
            }
            (ICalendarProperty::Rrule, ItipEntryValue::RRule(rrule))
                if invitation.rrule.is_none() =>
            {
                invitation.rrule = Some(rrule.to_string())
            }
            (ICalendarProperty::Dtstart, ItipEntryValue::DateTime(start)) => {
                invitation.all_day = !start.date.has_time();
                if invitation.all_day {
                    invitation.start = utc_midnight(start.date).unwrap_or(start.timestamp);
                    invitation.time_zone = None;
                } else {
                    invitation.start = start.timestamp;
                    invitation.time_zone = start.tz_id.map(|tz| tz.to_string());
                }
            }
            (ICalendarProperty::Dtend, ItipEntryValue::DateTime(date)) => {
                end = Some(if date.date.has_time() {
                    date.timestamp
                } else {
                    utc_midnight(date.date).unwrap_or(date.timestamp)
                })
            }
            (ICalendarProperty::Duration, ItipEntryValue::Duration(duration)) => {
                length = Some(duration.as_seconds())
            }
            _ => {}
        }
    }
    invitation.end = end.unwrap_or_else(|| {
        invitation
            .start
            .saturating_add(length.unwrap_or(if invitation.all_day {
                SECONDS_PER_DAY
            } else {
                0
            }))
    });

    // hideAttendees limits the list to the owners and the requesting participant
    let mut attendees = Vec::with_capacity(if hide_attendees {
        2
    } else {
        instance.attendees.len() + 1
    });
    attendees.push(RsvpParticipant {
        name: snapshots.organizer.name.map(|name| name.to_string()),
        email: snapshots.organizer.email.email.clone(),
        partstat: instance
            .attendees
            .iter()
            .find(|candidate| {
                candidate
                    .email
                    .email
                    .eq_ignore_ascii_case(&snapshots.organizer.email.email)
            })
            .map(|candidate| {
                candidate.part_stat.map_or(
                    ICalendarParticipationStatus::NeedsAction.as_str(),
                    |part_stat| part_stat.as_str(),
                )
            }),
        is_organizer: true,
    });
    attendees.extend(
        instance
            .attendees
            .iter()
            .filter(|candidate| {
                !candidate
                    .email
                    .email
                    .eq_ignore_ascii_case(&snapshots.organizer.email.email)
                    && (!hide_attendees
                        || candidate.role == Some(&ICalendarParticipationRole::Owner)
                        || candidate.email.email.eq_ignore_ascii_case(attendee))
            })
            .map(|candidate| RsvpParticipant {
                name: candidate.name.map(|name| name.to_string()),
                email: candidate.email.email.clone(),
                partstat: Some(candidate.part_stat.map_or(
                    ICalendarParticipationStatus::NeedsAction.as_str(),
                    |part_stat| part_stat.as_str(),
                )),
                is_organizer: false,
            }),
    );

    // Attendees are held in a hash set, so they are sorted to keep the response stable
    attendees[1..].sort_unstable_by(|a, b| a.email.cmp(&b.email));
    invitation.attendees = attendees;

    Ok(RsvpReply::Invitation(Box::new(invitation)))
}

impl ItipSendStatus {
    pub fn resolve(
        server: &Server,
        access_token: &AccessToken,
        account_info: &AccountInfo,
        event_range_end: i64,
    ) -> Self {
        if !server.core.groupware.itip_enabled {
            Self::SchedulingDisabled
        } else if account_info.addresses().is_empty() {
            Self::NoCalendarAddress
        } else if !access_token.has_permission(Permission::CalendarSchedulingSend) {
            Self::NoPermission
        } else if event_range_end <= now() as i64 {
            Self::EventInPast
        } else {
            Self::Send
        }
    }

    #[inline(always)]
    pub fn is_send(&self) -> bool {
        matches!(self, Self::Send)
    }

    #[inline(always)]
    pub fn is_denied(&self) -> bool {
        matches!(
            self,
            Self::SchedulingDisabled | Self::NoCalendarAddress | Self::NoPermission
        )
    }

    pub fn reason(&self) -> Option<&'static str> {
        match self {
            Self::Send | Self::NotRequested => None,
            Self::SchedulingDisabled => Some("Calendar scheduling is disabled on this server."),
            Self::NoCalendarAddress => {
                Some("This account has no calendar address to send scheduling messages from.")
            }
            Self::NoPermission => {
                Some("This account is not allowed to send calendar scheduling messages.")
            }
            Self::EventInPast => {
                Some("No scheduling messages were sent because the event lies in the past.")
            }
        }
    }
}

#[derive(Debug, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RsvpRequest {
    pub token: String,
    #[serde(default)]
    pub partstat: Option<String>,
    #[serde(default)]
    pub comment: Option<String>,
    #[serde(default)]
    pub lang: Option<String>,
}

#[derive(Debug, serde::Serialize)]
#[serde(untagged)]
pub enum RsvpReply {
    Invitation(Box<RsvpInvitation>),
    Recorded { recorded: &'static str },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RsvpError {
    InvalidLink,
    InvalidPartStat,
    CommentTooLong,
    Expired,
    EventNotFound,
    NotParticipant,
    ServerError,
}

#[derive(Debug, Default, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RsvpInvitation {
    pub kind: &'static str,
    pub summary: Option<String>,
    pub description: Option<String>,
    pub location: Option<String>,
    pub conference: Option<RsvpConference>,
    pub start: i64,
    pub end: i64,
    pub time_zone: Option<String>,
    pub all_day: bool,
    pub rrule: Option<String>,
    pub attendee: RsvpParticipant,
    pub attendees: Vec<RsvpParticipant>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub brand: Option<LocalizedBrand>,
}

#[derive(Debug, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RsvpConference {
    pub value: String,
    pub url: Option<String>,
}

#[derive(Debug, Default, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RsvpParticipant {
    pub name: Option<String>,
    pub email: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub partstat: Option<&'static str>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub is_organizer: bool,
}

impl RsvpReply {
    fn recorded(part_stat: &ICalendarParticipationStatus) -> Self {
        RsvpReply::Recorded {
            recorded: part_stat.as_str(),
        }
    }
}

impl RsvpRequest {
    fn part_stat(&self) -> Result<Option<ICalendarParticipationStatus>, RsvpError> {
        match self.partstat.as_deref() {
            Some(partstat) => hashify::fnc_map_ignore_case!(partstat.as_bytes(),
                "ACCEPTED" => Some(ICalendarParticipationStatus::Accepted),
                "DECLINED" => Some(ICalendarParticipationStatus::Declined),
                "TENTATIVE" => Some(ICalendarParticipationStatus::Tentative),
                _ => None,
            )
            .map(Some)
            .ok_or(RsvpError::InvalidPartStat),
            None => Ok(None),
        }
    }

    fn sanitized_comment(&self) -> Result<Option<String>, RsvpError> {
        match self
            .comment
            .as_deref()
            .map(|comment| comment.trim())
            .filter(|comment| !comment.is_empty())
        {
            Some(comment) if comment.len() > MAX_RSVP_COMMENT_LEN => Err(RsvpError::CommentTooLong),
            Some(comment) => Ok(Some(
                comment
                    .chars()
                    .filter(|ch| !ch.is_control() || *ch == '\n')
                    .collect(),
            )),
            None => Ok(None),
        }
    }
}

impl ItipRsvpUrl {
    pub fn url(&self, partstat: &ICalendarParticipationStatus) -> String {
        format!("{}&m={}", self.0, partstat.as_str())
    }
}

impl From<ItipError> for ItipIngestError {
    fn from(err: ItipError) -> Self {
        ItipIngestError::Message(err)
    }
}

impl From<trc::Error> for ItipIngestError {
    fn from(err: trc::Error) -> Self {
        if err.matches(trc::EventType::Limit(trc::LimitEvent::Quota)) {
            ItipIngestError::Message(ItipError::QuotaExceeded)
        } else {
            ItipIngestError::Internal(err)
        }
    }
}

impl CalendarEventNotificationContent {
    fn stored_size(&self) -> u64 {
        self.snapshots()
            .into_iter()
            .flatten()
            .map(|ical| SizeWriter::ical(ical) as u64)
            .sum()
    }
}
