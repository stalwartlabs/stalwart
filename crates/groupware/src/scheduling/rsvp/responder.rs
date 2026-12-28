/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{
    calendar::{
        ArchivedCalendarEventContent, CalendarEvent, CalendarEventContent, ChangedBy,
        EVENT_HIDE_ATTENDEES,
    },
    is_same_mailbox,
    scheduling::{
        Email, ItipSnapshots,
        inbound::{InboundItip, MergeResult, UninvitedReply},
        ingest::{
            ItipIngestError, StoredEventCopy, WriteAttempts,
            merge::{ItipMergeWriter, MergeSource},
        },
        itip::ItipExport,
        recipient::RecipientPolicy,
        rsvp::{RsvpError, RsvpInvitation, RsvpReply},
    },
    write::{ItemWrite, StoredItem},
};
use calcard::icalendar::{
    ArchivedICalendarProperty, ICalendar, ICalendarParameter, ICalendarParameterName,
    ICalendarParameterValue, ICalendarParticipationStatus, ICalendarProperty,
};
use common::{
    Server,
    auth::{
        AccessToken,
        link_token::{LinkToken, RsvpClaim},
    },
};
use compact_str::{CompactString, ToCompactString};
use registry::schema::enums::Permission;
use std::net::IpAddr;
use store::write::{BatchBuilder, now, serialize::rkyv_deserialize};
use trc::AddContext;
use types::{collection::Collection, field::CalendarEventField};

pub(super) struct RsvpResponder<'x> {
    server: &'x Server,
    claim: RsvpClaim,
    remote_ip: IpAddr,
}

impl<'x> RsvpResponder<'x> {
    pub fn open(server: &'x Server, token: &str, remote_ip: IpAddr) -> Result<Self, RsvpError> {
        let cipher = server
            .core
            .groupware
            .scheduling
            .link_cipher
            .as_ref()
            .ok_or(RsvpError::InvalidLink)?;
        match LinkToken::decode(cipher, token) {
            Some(LinkToken::Rsvp(claim)) if claim.expires >= now() => Ok(RsvpResponder {
                server,
                claim,
                remote_ip,
            }),
            Some(LinkToken::Rsvp(_)) => Err(RsvpError::Expired),
            _ => Err(RsvpError::InvalidLink),
        }
    }

    pub async fn invitation(
        &self,
        lang: Option<String>,
    ) -> trc::Result<Result<RsvpReply, RsvpError>> {
        let RsvpResponder { server, claim, .. } = self;
        let Some(stored) =
            StoredEventCopy::load(server, claim.account_id, claim.document_id).await?
        else {
            return Ok(Err(RsvpError::EventNotFound));
        };
        let organizer_info = server
            .account_info(claim.account_id)
            .await
            .caused_by(trc::location!())?;
        let flags = stored
            .event
            .unarchive::<CalendarEvent>()
            .caused_by(trc::location!())?
            .flags
            .to_native();
        let ical = stored
            .content
            .unarchive::<CalendarEventContent>()
            .and_then(|content| rkyv_deserialize::<_, ICalendar>(&content.data.event))
            .caused_by(trc::location!())?;

        let mut invitation = match RsvpInvitation::new(
            &ical,
            &claim.attendee,
            organizer_info.addresses(),
            flags & EVENT_HIDE_ATTENDEES != 0,
        ) {
            Ok(invitation) => invitation,
            Err(reason) => return Ok(Err(reason)),
        };
        invitation.brand = server
            .account_brand(claim.account_id, lang)
            .await
            .caused_by(trc::location!())?;
        Ok(Ok(RsvpReply::Invitation(Box::new(invitation))))
    }

    pub async fn respond(
        &self,
        part_stat: &ICalendarParticipationStatus,
        comment: Option<&str>,
    ) -> trc::Result<Result<RsvpReply, RsvpError>> {
        let mut attempts = WriteAttempts::new();
        let attendee_copy = loop {
            match self.record(part_stat, comment).await {
                Ok(Ok(attendee_copy)) => break attendee_copy,
                Ok(Err(reason)) => return Ok(Err(reason)),
                Err(err) if attempts.retries(&err).await => {}
                Err(err) => return Err(err),
            }
        };

        if let Some(attendee_copy) = attendee_copy {
            self.sync_attendee_copy(attendee_copy, part_stat).await?;
        }

        Ok(Ok(RsvpReply::recorded(part_stat)))
    }

    async fn record(
        &self,
        part_stat: &ICalendarParticipationStatus,
        comment: Option<&str>,
    ) -> trc::Result<Result<Option<StoredEventCopy>, RsvpError>> {
        let RsvpResponder { server, claim, .. } = self;
        let Some(stored) =
            StoredEventCopy::load(server, claim.account_id, claim.document_id).await?
        else {
            return Ok(Err(RsvpError::EventNotFound));
        };
        let organizer_info = server
            .account_info(claim.account_id)
            .await
            .caused_by(trc::location!())?;

        let content = stored
            .content
            .deserialize::<CalendarEventContent>()
            .caused_by(trc::location!())?;
        let Some(snapshots) = ItipSnapshots::new(&content.data.event, organizer_info.addresses())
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
                .find(|attendee| attendee.email.email.eq_ignore_ascii_case(&claim.attendee))
            else {
                continue;
            };
            is_participant = true;

            if attendee.part_stat != Some(part_stat) {
                instances.push(instance_id);
            }
        }

        if !is_participant {
            return Ok(Err(RsvpError::NotParticipant));
        }

        if instances.is_empty() {
            return Ok(Ok(None));
        }
        instances.sort_unstable();
        let event = stored
            .event
            .deserialize::<CalendarEvent>()
            .caused_by(trc::location!())?;

        let mut reply = snapshots.rsvp_reply(&instances, &claim.attendee, part_stat, comment);
        reply.add_itip_timezones(&content.data.event);
        let attendee_copy = self
            .attendee_copy(snapshots.uid, &snapshots.organizer.email.email)
            .await?;
        let changed_by = if let Some(account_id) = server
            .account_id_from_email(&claim.attendee, true)
            .await
            .caused_by(trc::location!())?
        {
            ChangedBy::PrincipalId(account_id)
        } else {
            ChangedBy::CalendarAddress(claim.attendee.as_str().into())
        };

        let merge =
            ItipSnapshots::new(&reply, organizer_info.addresses()).and_then(|reply_snapshots| {
                InboundItip {
                    ical: &content.data.event,
                    snapshots,
                    itip: &reply,
                    itip_snapshots: reply_snapshots,
                    sender: claim.attendee.clone(),
                    last_change: None,
                    policy: RecipientPolicy::new(&server.core.groupware, event.flags),
                    uninvited: UninvitedReply::Refuse,
                }
                .process()
            });
        let changes = match merge {
            Ok(MergeResult::Actions(changes)) => changes,
            Ok(MergeResult::Message(_) | MergeResult::None) => {
                self.log_rejected("RSVP reply did not apply to any instance".into());
                return Ok(Err(RsvpError::ServerError));
            }
            Err(err) => {
                self.log_rejected(err.to_compact_string());
                return Ok(Err(RsvpError::ServerError));
            }
        };

        let writer = ItipMergeWriter {
            server,
            account_info: &organizer_info,
            stored: &stored,
            itip: reply,
            changed_by,
            source: MergeSource::Attendee,
        };
        match writer.commit(event, content, changes).await {
            Ok(_) => Ok(Ok(attendee_copy)),
            Err(ItipIngestError::Message(err)) => {
                self.log_rejected(err.to_compact_string());
                Ok(Err(RsvpError::ServerError))
            }
            Err(ItipIngestError::Internal(err)) => Err(err.caused_by(trc::location!())),
        }
    }

    async fn attendee_copy(
        &self,
        uid: &str,
        organizer: &str,
    ) -> trc::Result<Option<StoredEventCopy>> {
        let RsvpResponder { server, claim, .. } = self;
        if !server.core.groupware.itip_enabled {
            return Ok(None);
        }

        let Some(account_id) = server
            .account_id_from_email(&claim.attendee, true)
            .await
            .caused_by(trc::location!())?
            .filter(|account_id| *account_id != claim.account_id)
        else {
            return Ok(None);
        };

        let can_send = match server.access_token(account_id).await {
            Ok(access_token) => {
                AccessToken::new(access_token, self.remote_ip).is_ok_and(|access_token| {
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

        for document_id in server
            .document_ids_matching(
                account_id,
                Collection::CalendarEvent,
                CalendarEventField::Uid,
                uid.as_bytes(),
            )
            .await
            .caused_by(trc::location!())?
        {
            if let Some(copy) = StoredEventCopy::load(server, account_id, document_id).await?
                && copy
                    .content
                    .unarchive::<CalendarEventContent>()
                    .caused_by(trc::location!())?
                    .is_organized_by(organizer)
            {
                return Ok(Some(copy));
            }
        }

        Ok(None)
    }

    async fn sync_attendee_copy(
        &self,
        mut stored: StoredEventCopy,
        part_stat: &ICalendarParticipationStatus,
    ) -> trc::Result<()> {
        let mut attempts = WriteAttempts::new();
        loop {
            match self.update_attendee_copy(&stored, part_stat).await {
                Err(err) if attempts.retries(&err).await => {}
                result => return result,
            }
            match StoredEventCopy::load(self.server, stored.account_id, stored.document_id).await? {
                Some(current) => stored = current,
                None => return Ok(()),
            }
        }
    }

    async fn update_attendee_copy(
        &self,
        stored: &StoredEventCopy,
        part_stat: &ICalendarParticipationStatus,
    ) -> trc::Result<()> {
        let event = stored
            .event
            .to_unarchived::<CalendarEvent>()
            .caused_by(trc::location!())?;
        let content = stored
            .content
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
                        .is_some_and(|address| is_same_mailbox(address, &self.claim.attendee))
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
                .server
                .account_info(stored.account_id)
                .await
                .caused_by(trc::location!())?;
            let mut batch = BatchBuilder::new();
            new_event
                .update_full(
                    new_content,
                    ItemWrite::new(
                        attendee_info.changed_by(),
                        stored.account_id,
                        stored.document_id,
                    ),
                    StoredItem {
                        item: event,
                        content: content.inner,
                    },
                    &mut batch,
                )
                .caused_by(trc::location!())?;
            self.server
                .commit_batch(batch)
                .await
                .caused_by(trc::location!())?;
        }

        Ok(())
    }

    fn log_rejected(&self, details: CompactString) {
        trc::event!(
            Calendar(trc::CalendarEvent::ItipMessageError),
            AccountId = self.claim.account_id,
            DocumentId = self.claim.document_id,
            From = self.claim.attendee.clone(),
            Details = details,
        );
    }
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
