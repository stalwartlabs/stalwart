/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

use super::{
    groupware_save::event_error,
    load::{MAX_DECODED, convert_error},
    meeting_decline::Representing,
    save::meeting_message,
};
use crate::{
    groupware_write::{
        MeetingError, MeetingReply, MeetingResponse, UnchangedReply, meeting_counter, uid_events,
    },
    mapi::emsmdb::execute::{RopContext, RopError},
};
use calcard::icalendar::ICalendar;
use exchange_proto::{
    convert::{
        ical::{
            MeetingMessage, ParticipationError, meeting_instance, meeting_instance_date,
            meeting_proposal, meeting_uid, proposal_zone,
        },
        mime::{BodySource, source_text},
        model::{MessageContent, PropBag},
    },
    mapi::{
        ErrorCode,
        prop::{OwnedPropValue, PropKeyRef, PropType, tags},
    },
};
use groupware::{
    cache::GroupwareCache,
    calendar::event::writer::{EventWriteError, EventWriter, ItipMode},
    scheduling::{ItipError, ItipMessage, counter::TimeProposal},
    write::WriteContext,
};
use jiff::Timestamp;
use std::borrow::Cow;
use trc::AddContext;
use types::{collection::SyncCollection, type_state::DataType};

#[derive(Debug, Clone, Copy)]
pub(super) struct ProposedResponse {
    reply: MeetingReply,
    start: Timestamp,
    end: Timestamp,
}

impl ProposedResponse {
    pub(super) fn of(content: &MessageContent) -> Result<Option<Self>, ErrorCode> {
        let reply = match meeting_message(content) {
            Some(MeetingMessage::Accepted) => MeetingReply::Accept,
            Some(MeetingMessage::Tentative) => MeetingReply::Tentative,
            Some(MeetingMessage::Declined) => MeetingReply::Decline,
            Some(MeetingMessage::Request | MeetingMessage::Cancel) | None => return Ok(None),
        };
        match meeting_proposal(&content.props) {
            Ok(proposal) => Ok(proposal.map(|(start, end)| ProposedResponse { reply, start, end })),
            Err(_) => Err(ErrorCode::INVALID_PARAM),
        }
    }
}

pub(super) fn proposes_time(content: &MessageContent) -> bool {
    !matches!(ProposedResponse::of(content), Ok(None))
}

fn response_note(props: &PropBag) -> Result<Cow<'_, str>, RopError> {
    if let Some(OwnedPropValue::Unicode(body)) =
        props.get(PropKeyRef::Tag(tags::BODY.id()), PropType::Unicode)
        && !body.is_empty()
    {
        return Ok(Cow::Borrowed(body));
    }
    for source in [BodySource::Html, BodySource::Rtf] {
        if let Some(text) = source_text(props, source, MAX_DECODED).map_err(convert_error)? {
            return Ok(text);
        }
    }
    Ok(Cow::Borrowed(""))
}

impl RopContext<'_, '_> {
    pub(super) async fn response_counter(
        &mut self,
        content: &MessageContent,
        account_id: u32,
        proposed: ProposedResponse,
    ) -> Result<ItipMessage<ICalendar>, RopError> {
        if !self.types.contains(DataType::CalendarEvent) {
            return Err(RopError::Code(ErrorCode::ACCESS_DENIED));
        }
        let uid = meeting_uid(&content.props).ok_or(ErrorCode::NOT_FOUND)?;
        let server = self.request.server;
        let account_info = server
            .account_info(account_id)
            .await
            .caused_by(trc::location!())?;
        if !Representing::of(&content.props).is_owner(account_id, account_info.addresses()) {
            return Err(RopError::Code(ErrorCode::NOT_SUPPORTED));
        }
        let resources = server
            .fetch_groupware_resources(account_id, account_id, SyncCollection::Calendar)
            .await
            .caused_by(trc::location!())?;
        let mut candidates = uid_events(&resources, &uid).peekable();
        if candidates.peek().is_none() {
            return Err(RopError::Code(ErrorCode::NOT_FOUND));
        }
        let proposal = TimeProposal {
            start: proposed.start,
            end: proposed.end,
            zone: proposal_zone(
                proposed.start,
                proposed.end,
                self.cached_zone(account_id).await?,
            ),
        };
        let note = response_note(&content.props)?;
        let instance = meeting_instance(&content.props).ok().flatten();
        let occurrence_date = meeting_instance_date(&content.props);
        let writer = EventWriter::new(WriteContext {
            server,
            access_token: self.request.access_token,
            account_id,
            resources: &resources,
            account_info: &account_info,
        });
        for (calendar_id, document_id) in candidates {
            let response = MeetingResponse {
                calendar_id,
                document_id,
                instance,
                occurrence_date,
                reply: proposed.reply,
                note: &note,
                itip: ItipMode::Send,
                unchanged: UnchangedReply::Ignore,
                proposal: Some(proposal),
            };
            match meeting_counter(&writer, response)
                .await
                .caused_by(trc::location!())?
            {
                Err(
                    MeetingError::Participation(
                        ParticipationError::Organizer | ParticipationError::NotAttendee,
                    )
                    | MeetingError::Write(EventWriteError::NotFound),
                ) => {}
                Ok(counter) => return Ok(counter),
                Err(err) => return Err(counter_error(err)),
            }
        }
        Err(RopError::Code(ErrorCode::NOT_SUPPORTED))
    }
}

fn counter_error(err: MeetingError) -> RopError {
    RopError::Code(match err {
        MeetingError::Write(err) => return event_error(err),
        MeetingError::TooLarge => ErrorCode::TOO_BIG,
        MeetingError::Counter(ItipError::InvalidProposal) => ErrorCode::INVALID_PARAM,
        MeetingError::Participation(ParticipationError::NoInstance) => ErrorCode::NOT_FOUND,
        MeetingError::Participation(_) | MeetingError::Counter(_) => ErrorCode::NOT_SUPPORTED,
    })
}
