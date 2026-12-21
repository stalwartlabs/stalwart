/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

use super::{Events, utc, write::EventScope};
use crate::{
    access::may_import_invitation,
    ews::{
        context::EwsContext,
        directory::ROUTING_SMTP,
        groupware::{items::GroupwareRef, write::CalendarWriter},
        item::{
            EmailIds, ItemError, MailItem,
            fields::ItemFieldSet,
            render::{LoadedMail, MailShape},
        },
    },
};
use calcard::icalendar::ICalendar;
use common::{MessageStoreCache, Server};
use compact_str::ToCompactString;
use email::message::metadata::{AddressHeader, ArchivedMessageMetadata, Occurrence, PartView};
use exchange_proto::{
    common::UtcSeconds,
    convert::ical::{
        AttendeeRole, EventOccurrence, EventOccurrences, Invitation, MeetingRole, OccurrenceBounds,
        RecurrenceId, event_attendees, event_invitation, event_invitation_span, event_meeting_role,
        event_occurrences, event_response_requested, meeting_progress,
    },
    ews::{
        calendar::{CalendarFieldSet, invitation_recurrence, legacy_free_busy, response_type},
        schema::{CalendarItemType, LegacyFreeBusy, MailboxType, MeetingRequestType, ResponseType},
        types::{
            address::EmailAddress,
            ids::{BaseItemId, ItemId},
            item::{
                Item,
                calendar::{Attendee, Attendees, DeletedOccurrence, OccurrenceInfo},
            },
            recurrence::Recurrence,
            value::{DateTime, List},
        },
    },
};
use groupware::{
    calendar::itip::{ItipAutoAdd, ItipIngest, ItipIngestError, ItipOrigin},
    scheduling::ItipError,
};
use std::{borrow::Cow, iter};
use trc::AddContext;
use utils::sanitize_email;

pub(crate) async fn mail_invitation<'c>(
    server: &Server,
    ctx: &EwsContext,
    ids: &EmailIds,
    cache: &'c MessageStoreCache,
    reference: &ItemId<'_>,
) -> trc::Result<Result<MailInvitation<'c>, ItemError>> {
    let item = match ids.resolve(ctx, cache, &BaseItemId::Item(reference.clone())) {
        Ok(item) => item,
        Err(err) => return Ok(Err(err)),
    };
    let Some(mail) = LoadedMail::load(
        server,
        ids.account_id(),
        cache,
        item,
        &MailShape::metadata_only(),
    )
    .await?
    else {
        return Ok(Err(ItemError::NotFound));
    };
    let ical = request_ical(server, &mail, &mail.headers()?).await?;
    Ok(ical.map(|ical| MailInvitation { ical, mail }))
}

pub(crate) struct MailInvitation<'c> {
    pub ical: ICalendar,
    mail: LoadedMail<'c>,
}

impl MailInvitation<'_> {
    pub(crate) fn item(&self) -> MailItem {
        self.mail.item
    }

    fn sender(&self) -> trc::Result<Option<String>> {
        Ok(self.mail.meta()?.and_then(|meta| {
            meta.root()
                .envelope()
                .addresses(AddressHeader::From, Occurrence::Last)
                .mailboxes()
                .find_map(|mailbox| mailbox.address.and_then(sanitize_email))
        }))
    }
}

pub(crate) async fn request_ical(
    server: &Server,
    mail: &LoadedMail<'_>,
    headers: &[u8],
) -> trc::Result<Result<ICalendar, ItemError>> {
    let Some(meta) = mail.meta()? else {
        return Ok(Err(ItemError::NotAMessage));
    };
    match invitation_part(meta, server.core.groupware.itip_inbound_max_ical_size) {
        Ok(part) => part_ical(server, mail, headers, meta, part).await,
        Err(err) => Ok(Err(err)),
    }
}

async fn meeting_ical(
    server: &Server,
    mail: &LoadedMail<'_>,
    headers: &[u8],
) -> trc::Result<Result<(MeetingMethod, ICalendar), ItemError>> {
    let Some(meta) = mail.meta()? else {
        return Ok(Err(ItemError::NotAMessage));
    };
    match meeting_part(meta)
        .filter(|(_, part)| within_limit(part, server.core.groupware.itip_inbound_max_ical_size))
    {
        Some((method, part)) => Ok(part_ical(server, mail, headers, meta, part)
            .await?
            .map(|ical| (method, ical))),
        None => Ok(Err(ItemError::NotAMessage)),
    }
}

pub(crate) async fn meeting_location(
    server: &Server,
    mail: &LoadedMail<'_>,
    headers: &[u8],
) -> trc::Result<Option<String>> {
    Ok(meeting_ical(server, mail, headers)
        .await?
        .ok()
        .and_then(|(_, ical)| event_invitation_span(&ical)?.location.map(str::to_owned)))
}

async fn part_ical(
    server: &Server,
    mail: &LoadedMail<'_>,
    headers: &[u8],
    meta: &ArchivedMessageMetadata,
    part: PartView<'_>,
) -> trc::Result<Result<ICalendar, ItemError>> {
    let fetched;
    let blob = match mail.blob() {
        Some(blob) => blob,
        None => {
            let Some(blob) = server
                .fetch_blob(&meta.blob_hash(), 0..usize::MAX, Some(meta.size() as u64))
                .await
                .caused_by(trc::location!())?
            else {
                return Ok(Err(ItemError::NotAMessage));
            };
            fetched = blob;
            &*fetched
        }
    };
    let raw = meta.raw_message(Some(headers), blob);
    let Some(text) = meta
        .source(part.message(), raw)
        .and_then(|source| part.text(&source))
    else {
        return Ok(Err(ItemError::NotAMessage));
    };
    Ok(ICalendar::parse(text.text.as_ref()).map_err(|_| ItemError::NotAMessage))
}

#[derive(Default)]
pub(crate) struct MeetingValues {
    start: Option<DateTime>,
    end: Option<DateTime>,
    proposed_start: Option<DateTime>,
    proposed_end: Option<DateTime>,
    all_day: Option<bool>,
    location: Option<Cow<'static, str>>,
    free_busy: Option<LegacyFreeBusy>,
    uid: Option<Cow<'static, str>>,
    recurrence_id: Option<DateTime>,
    original_start: Option<DateTime>,
    associated: Option<ItemId<'static>>,
    response_requested: Option<bool>,
    request_type: Option<MeetingRequestType>,
    processed: Option<bool>,
    response: Option<ResponseType>,
    out_of_date: Option<bool>,
    recurrence: Option<Box<Recurrence>>,
    recurring: Option<bool>,
    item_type: Option<CalendarItemType>,
    first: Option<OccurrenceInfo<'static>>,
    last: Option<OccurrenceInfo<'static>>,
    modified: Option<List<OccurrenceInfo<'static>>>,
    deleted: Option<List<DeletedOccurrence>>,
    required: Option<Attendees<'static>>,
    optional: Option<Attendees<'static>>,
    resources: Option<Attendees<'static>>,
}

impl MeetingValues {
    pub(crate) async fn load(
        server: &Server,
        events: Option<&Events>,
        mail: &LoadedMail<'_>,
        headers: &[u8],
        fields: ItemFieldSet,
    ) -> trc::Result<Self> {
        let mut values = MeetingValues::default();
        let events = events.filter(|_| fields.has(ItemFieldSet::MEETING_LOOKUP));
        if events.is_none()
            && !fields.has(
                ItemFieldSet::MEETING_SPAN
                    | ItemFieldSet::MEETING_INVITATION
                    | ItemFieldSet::MEETING_SERIES
                    | ItemFieldSet::MEETING_ATTENDEES,
            )
        {
            return Ok(values);
        }
        let Ok((method, ical)) = meeting_ical(server, mail, headers).await? else {
            return Ok(values);
        };
        if fields.has(ItemFieldSet::MEETING_ATTENDEES) {
            values.set_attendees(&ical);
        }
        if fields.has(ItemFieldSet::MEETING_SPAN)
            && let Some(span) = event_invitation_span(&ical)
        {
            let proposal = span.proposal;
            let (start, end) = proposal
                .and_then(|proposal| proposal.original)
                .unwrap_or((span.start, span.end));
            if fields.has(ItemFieldSet::MEETING_START) {
                values.start = Some(utc(start.as_second()));
            }
            if fields.has(ItemFieldSet::MEETING_END) {
                values.end = Some(utc(end.as_second()));
            }
            if fields.has(ItemFieldSet::MEETING_PROPOSED)
                && let Some(proposal) = proposal
            {
                values.proposed_start = Some(utc(proposal.start.as_second()));
                values.proposed_end = Some(utc(proposal.end.as_second()));
            }
            if fields.has(ItemFieldSet::MEETING_ALL_DAY) {
                values.all_day = Some(span.all_day);
            }
            if fields.has(ItemFieldSet::MEETING_LOCATION) {
                values.location = span
                    .location
                    .map(|location| Cow::Owned(location.to_owned()));
            }
            if fields.has(ItemFieldSet::MEETING_FREE_BUSY) {
                values.free_busy = Some(legacy_free_busy(Some(span.intended_status)));
            }
        }
        if fields.has(ItemFieldSet::MEETING_RECURRENCE) {
            values.recurrence = invitation_recurrence(&ical).map(Box::new);
        }
        let bounds = if fields.has(ItemFieldSet::MEETING_LAST) {
            OccurrenceBounds::FirstAndLast
        } else {
            OccurrenceBounds::First
        };
        let occurrences = fields
            .has(ItemFieldSet::MEETING_OCCURRENCES)
            .then(|| event_occurrences(&ical, bounds))
            .flatten();
        if fields.has(ItemFieldSet::MEETING_DELETED)
            && let Some(occurrences) = &occurrences
            && !occurrences.deleted.is_empty()
        {
            values.deleted = Some(List(
                occurrences
                    .deleted
                    .iter()
                    .map(|instance| DeletedOccurrence {
                        start: Some(utc(instance.0.as_second())),
                    })
                    .collect(),
            ));
        }
        if events.is_none()
            && !fields.has(
                ItemFieldSet::MEETING_INVITATION
                    | ItemFieldSet::MEETING_RECURRING
                    | ItemFieldSet::MEETING_ITEM_TYPE,
            )
        {
            return Ok(values);
        }
        let Some(invitation) = event_invitation(&ical) else {
            return Ok(values);
        };
        let series = invitation.instance.is_none() && occurrences.is_some();
        if fields.has(ItemFieldSet::MEETING_RECURRING) {
            values.recurring = Some(series || invitation.instance.is_some());
        }
        if fields.has(ItemFieldSet::MEETING_ITEM_TYPE) {
            values.item_type = Some(if series {
                CalendarItemType::RecurringMaster
            } else {
                CalendarItemType::Single
            });
        }
        if fields.has(ItemFieldSet::MEETING_UID) {
            values.uid = Some(Cow::Owned(invitation.uid.to_owned()));
        }
        if let Some(instance) = invitation.instance {
            let instance = DateTime::utc(UtcSeconds(instance.0.as_second()));
            if fields.has(ItemFieldSet::MEETING_RECURRENCE_ID) {
                values.recurrence_id = Some(instance);
            }
            if fields.has(ItemFieldSet::MEETING_ORIGINAL_START) {
                values.original_start = Some(instance);
            }
        }
        if fields.has(ItemFieldSet::MEETING_RESPONSE_REQUESTED) {
            values.response_requested = Some(event_response_requested(&ical));
        }
        if fields.has(ItemFieldSet::MEETING_REQUEST_TYPE) {
            values.request_type = Some(if invitation.sequence > 0 {
                MeetingRequestType::FullUpdate
            } else {
                MeetingRequestType::NewMeetingRequest
            });
        }
        let role = match method {
            MeetingMethod::Reply | MeetingMethod::Counter => MeetingRole::Organizer,
            MeetingMethod::Request | MeetingMethod::Cancel => MeetingRole::Attendee,
        };
        let Some(events) = events else {
            return Ok(values);
        };
        let Ok((event, scope)) = events.invited_event(server, invitation, role).await? else {
            let answered = matches!(method, MeetingMethod::Request) && mail.is_answered();
            if fields.has(ItemFieldSet::MEETING_PROCESSED) {
                values.processed = Some(answered);
            }
            if answered && fields.has(ItemFieldSet::MEETING_RESPONSE) {
                values.response = Some(ResponseType::Decline);
            }
            return Ok(values);
        };
        if fields.has(ItemFieldSet::MEETING_EVENT) {
            values.associated = Some(match scope {
                EventScope::Instance(instance) => events.unversioned_occurrence_id(event, instance),
                EventScope::Master | EventScope::Indexed(_) => events.unversioned_id(event),
            });
        }
        if fields.has(ItemFieldSet::MEETING_PROCESSED) {
            values.processed = Some(true);
        }
        let listed = occurrences.as_ref().filter(|occurrences| {
            (fields.has(ItemFieldSet::MEETING_FIRST) && occurrences.first.is_some())
                || (fields.has(ItemFieldSet::MEETING_LAST) && occurrences.last.is_some())
                || (fields.has(ItemFieldSet::MEETING_MODIFIED) && !occurrences.modified.is_empty())
        });
        let stored = if fields.has(ItemFieldSet::MEETING_EVENT_STATE) {
            events.load_ical(server, event).await?.ok()
        } else {
            None
        };
        if let Some(EventOccurrences {
            first,
            last,
            modified,
            ..
        }) = listed
        {
            let change_id = match &stored {
                Some((_, change_id, _)) => Some(*change_id),
                None => events.change_id(server, event).await?,
            };
            let info = |occurrence: &EventOccurrence| {
                let instance = occurrence.instance.0.as_second();
                OccurrenceInfo {
                    item_id: Some(match change_id {
                        Some(change_id) => events.occurrence_id(event, change_id, instance),
                        None => events.unversioned_occurrence_id(event, instance),
                    }),
                    start: Some(utc(occurrence.start.as_second())),
                    end: Some(utc(occurrence.end.as_second())),
                    original_start: Some(utc(occurrence.original.as_second())),
                }
            };
            if fields.has(ItemFieldSet::MEETING_FIRST) {
                values.first = first.as_ref().map(info);
            }
            if fields.has(ItemFieldSet::MEETING_LAST) {
                values.last = last.as_ref().map(info);
            }
            if fields.has(ItemFieldSet::MEETING_MODIFIED) && !modified.is_empty() {
                values.modified = Some(List(modified.iter().map(info).collect()));
            }
        }
        if fields.has(ItemFieldSet::MEETING_EVENT_STATE)
            && let Some((event_ical, ..)) = &stored
            && let Some(progress) = meeting_progress(
                event_ical,
                events.account_info(server).await?.addresses(),
                invitation.instance,
            )
        {
            if fields.has(ItemFieldSet::MEETING_RESPONSE) {
                values.response = Some(response_type(progress.response_status));
            }
            if fields.has(ItemFieldSet::MEETING_OUT_OF_DATE) {
                values.out_of_date = Some(progress.sequence > invitation.sequence);
            }
        }
        Ok(values)
    }

    fn set_attendees(&mut self, ical: &ICalendar) {
        for attendee in event_attendees(ical) {
            let list = match attendee.role {
                AttendeeRole::Required => &mut self.required,
                AttendeeRole::Optional => &mut self.optional,
                AttendeeRole::Resource => &mut self.resources,
            };
            list.get_or_insert_with(|| List(Vec::new()))
                .0
                .push(Attendee {
                    mailbox: Some(EmailAddress {
                        name: Some(Cow::Owned(
                            attendee.name.unwrap_or(attendee.email).to_owned(),
                        )),
                        email_address: Some(Cow::Owned(attendee.email.to_owned())),
                        routing_type: Some(Cow::Borrowed(ROUTING_SMTP)),
                        mailbox_type: Some(MailboxType::OneOff),
                        ..Default::default()
                    }),
                    response_type: Some(ResponseType::Unknown),
                    ..Default::default()
                });
        }
    }

    pub(crate) fn apply(self, item: &mut Item<'_>, delegated: Option<bool>) {
        let meeting = match item {
            Item::MeetingRequest(request) => {
                let times = &mut request.request;
                times.start = self.start;
                times.end = self.end;
                times.is_all_day_event = self.all_day;
                times.location = self.location;
                times.intended_free_busy_status = self.free_busy;
                times.original_start = self.original_start;
                times.meeting_request_type = self.request_type;
                times.recurrence = self.recurrence;
                times.is_recurring = self.recurring;
                times.calendar_item_type = self.item_type;
                times.first_occurrence = self.first;
                times.last_occurrence = self.last;
                times.modified_occurrences = self.modified;
                times.deleted_occurrences = self.deleted;
                times.required_attendees = self.required;
                times.optional_attendees = self.optional;
                times.resources = self.resources;
                if request.message.is_response_requested.is_none() {
                    request.message.is_response_requested = self.response_requested;
                }
                &mut request.meeting
            }
            Item::MeetingResponse(response) => {
                let times = &mut response.response;
                times.start = self.start;
                times.end = self.end;
                times.proposed_start = self.proposed_start;
                times.proposed_end = self.proposed_end;
                times.location = self.location;
                &mut response.meeting
            }
            Item::MeetingCancellation(cancellation) => {
                let times = &mut cancellation.cancellation;
                times.start = self.start;
                times.end = self.end;
                times.location = self.location;
                &mut cancellation.meeting
            }
            _ => return,
        };
        meeting.uid = self.uid;
        meeting.recurrence_id = self.recurrence_id;
        meeting.associated_calendar_item_id = self.associated;
        meeting.has_been_processed = self.processed;
        meeting.response_type = self.response;
        meeting.is_out_of_date = self.out_of_date;
        meeting.is_delegated = delegated;
    }
}

pub(crate) fn invitation_part(
    meta: &ArchivedMessageMetadata,
    max_size: usize,
) -> Result<PartView<'_>, ItemError> {
    request_part(meta)
        .filter(|part| within_limit(part, max_size))
        .ok_or(ItemError::NotAMessage)
}

pub(crate) fn within_limit(part: &PartView<'_>, max_size: usize) -> bool {
    usize::try_from(part.decoded_size()).is_ok_and(|size| size < max_size)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum MeetingMethod {
    Request,
    Reply,
    Counter,
    Cancel,
}

impl MeetingMethod {
    fn parse(method: &str) -> Option<Self> {
        hashify::map_ignore_case!(method.trim().as_bytes(), MeetingMethod,
            "REQUEST" => MeetingMethod::Request,
            "REPLY" => MeetingMethod::Reply,
            "COUNTER" => MeetingMethod::Counter,
            "CANCEL" => MeetingMethod::Cancel,
        )
        .copied()
    }
}

pub(crate) fn meeting_part(
    meta: &ArchivedMessageMetadata,
) -> Option<(MeetingMethod, PartView<'_>)> {
    meta.root().parts().find_map(|part| {
        let content = part.content_type()?;
        if !content.ctype().eq_ignore_ascii_case("text")
            || !content
                .subtype()
                .is_some_and(|subtype| subtype.eq_ignore_ascii_case("calendar"))
        {
            return None;
        }
        MeetingMethod::parse(content.attribute("method")?).map(|method| (method, part))
    })
}

pub(crate) fn request_part(meta: &ArchivedMessageMetadata) -> Option<PartView<'_>> {
    meeting_part(meta)
        .filter(|(method, _)| *method == MeetingMethod::Request)
        .map(|(_, part)| part)
}

impl Events {
    pub(crate) async fn invited_event(
        &self,
        server: &Server,
        invitation: Invitation<'_>,
        role: MeetingRole,
    ) -> trc::Result<Result<(GroupwareRef, EventScope), ItemError>> {
        let mut candidates = self
            .resources
            .uid_matches(invitation.uid)
            .into_iter()
            .filter_map(|document_id| {
                let container = self
                    .resources
                    .item_by_id(document_id)?
                    .child_names()
                    .first()?
                    .parent_id;
                Some(GroupwareRef {
                    container,
                    document_id,
                })
            })
            .filter(|item| self.check(self.account_id, *item).is_ok());
        let Some(first) = candidates.next() else {
            return Ok(Err(ItemError::NotFound));
        };
        let mut event = first;
        let mut rest = candidates.peekable();
        if rest.peek().is_some() {
            let owner = self.account_info(server).await?.addresses();
            for candidate in iter::once(first).chain(rest) {
                if let Ok((ical, ..)) = self.load_ical(server, candidate).await?
                    && event_meeting_role(&ical, owner) == role
                {
                    event = candidate;
                    break;
                }
            }
        }
        let scope = match invitation.instance {
            Some(RecurrenceId(at)) => EventScope::Instance(at.as_second()),
            None => EventScope::Master,
        };
        Ok(Ok((event, scope)))
    }
}

pub(crate) struct InvitedEvent {
    pub event: GroupwareRef,
    pub scope: EventScope,
    pub imported: Option<Events>,
}

impl CalendarWriter<'_, CalendarFieldSet> {
    pub(crate) async fn invited(
        &self,
        ctx: &EwsContext,
        mail: &MailInvitation<'_>,
    ) -> trc::Result<Result<InvitedEvent, ItemError>> {
        let ical = &mail.ical;
        let Some(invitation) = event_invitation(ical) else {
            return Ok(Err(ItemError::NotAMessage));
        };
        match self
            .items
            .invited_event(self.server, invitation, MeetingRole::Attendee)
            .await?
        {
            Ok((event, scope)) => {
                return Ok(Ok(InvitedEvent {
                    event,
                    scope,
                    imported: None,
                }));
            }
            Err(ItemError::NotFound) => (),
            Err(err) => return Ok(Err(err)),
        }
        if let Err(err) = self.import_invitation(mail).await? {
            return Ok(Err(err));
        }
        let events = match Events::load(self.server, ctx).await? {
            Ok(events) => events,
            Err(err) => return Ok(Err(err)),
        };
        Ok(events
            .invited_event(self.server, invitation, MeetingRole::Attendee)
            .await?
            .map(|(event, scope)| InvitedEvent {
                event,
                scope,
                imported: Some(events),
            }))
    }

    async fn import_invitation(
        &self,
        mail: &MailInvitation<'_>,
    ) -> trc::Result<Result<(), ItemError>> {
        let access_token = self.caller.access_token;
        if !may_import_invitation(self.server, access_token, self.items.account_id) {
            return Ok(Err(ItemError::NotFound));
        }
        let Some(sender) = mail.sender()? else {
            return Ok(Err(ItemError::NotFound));
        };
        let ical = &mail.ical;
        let account_info = self.items.account_info(self.server).await?;
        let owner = account_info.addresses();
        if event_meeting_role(ical, owner) != MeetingRole::Attendee {
            return Ok(Err(ItemError::Unsupported));
        }
        let Some(recipient) = owner.first() else {
            return Ok(Err(ItemError::NotFound));
        };
        match self
            .server
            .itip_ingest_with(
                account_info,
                &sender,
                ItipOrigin::Delivery,
                recipient,
                &ical.to_string(),
                ItipAutoAdd::Consented,
            )
            .await
        {
            Ok(_) => Ok(Ok(())),
            Err(ItipIngestError::Message(ItipError::QuotaExceeded)) => Ok(Err(ItemError::Quota)),
            Err(ItipIngestError::Message(err)) => {
                trc::event!(
                    Calendar(trc::CalendarEvent::ItipMessageError),
                    AccountId = self.items.account_id,
                    Details = err.to_compact_string(),
                );
                Ok(Err(ItemError::NotFound))
            }
            Err(ItipIngestError::Internal(err)) => Err(err.caused_by(trc::location!())),
        }
    }
}
