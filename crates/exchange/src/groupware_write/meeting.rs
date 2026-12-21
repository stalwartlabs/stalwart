/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

use super::{EventEdit, ical_size};
use crate::access::{WriteOp, allows_write};
use calcard::icalendar::{ICalendar, ICalendarParticipationStatus};
use common::GroupwareResources;
use exchange_proto::convert::ical::{
    ParticipationError, RecurrenceId, carried_occurrence, force_reply, meeting_occurrence,
    response_component, set_comment, set_participation,
};
use groupware::{
    calendar::write::{EventWriteError, EventWriter, ItipMode},
    scheduling::{
        ItipError, ItipMessage,
        counter::{TimeProposal, itip_counter},
    },
};
use jiff::civil::Date;
use std::borrow::Cow;
use store::write::now;
use trc::{EventType, StoreEvent};
use types::type_state::DataType;

const MAX_ATTEMPTS: usize = 2;
const MAX_NOTE_CHARS: usize = 2048;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MeetingReply {
    Accept,
    Tentative,
    Decline,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnchangedReply {
    Apply,
    Ignore,
}

#[derive(Debug, Clone, Copy)]
pub struct MeetingResponse<'x> {
    pub calendar_id: u32,
    pub document_id: u32,
    pub instance: Option<RecurrenceId>,
    pub occurrence_date: Option<Date>,
    pub reply: MeetingReply,
    pub note: &'x str,
    pub itip: ItipMode,
    pub unchanged: UnchangedReply,
    pub proposal: Option<TimeProposal>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MeetingOutcome {
    Updated,
    Deleted,
}

#[derive(Debug)]
pub enum MeetingError {
    Participation(ParticipationError),
    TooLarge,
    Counter(ItipError),
    Write(EventWriteError),
}

struct Answer {
    ical: ICalendar,
    instance: Option<RecurrenceId>,
    changed: bool,
    noted: bool,
}

impl MeetingReply {
    pub(crate) fn status(self) -> ICalendarParticipationStatus {
        match self {
            MeetingReply::Accept => ICalendarParticipationStatus::Accepted,
            MeetingReply::Tentative => ICalendarParticipationStatus::Tentative,
            MeetingReply::Decline => ICalendarParticipationStatus::Declined,
        }
    }
}

pub fn uid_events<'x>(
    resources: &'x GroupwareResources,
    uid: &str,
) -> impl Iterator<Item = (u32, u32)> + 'x {
    resources
        .uid_matches(uid)
        .into_iter()
        .filter_map(|document_id| {
            let calendar_id = resources
                .item_by_id(document_id)?
                .child_names()
                .first()?
                .parent_id;
            Some((calendar_id, document_id))
        })
}

pub(crate) fn set_note(ical: &mut ICalendar, instance: Option<RecurrenceId>, note: &str) -> bool {
    let note = note.trim();
    let note = note
        .char_indices()
        .nth(MAX_NOTE_CHARS)
        .and_then(|(end, _)| note.get(..end))
        .map_or(note, str::trim_end);
    let excluded = |c: char| c.is_control() && !matches!(c, '\n' | '\t');
    let note = if note.contains(excluded) {
        Cow::Owned(note.chars().filter(|c| !excluded(*c)).collect())
    } else {
        Cow::Borrowed(note)
    };
    let note = note.trim();
    !note.is_empty() && set_comment(ical, instance, note)
}

pub async fn respond_to_meeting(
    writer: &EventWriter<'_>,
    response: MeetingResponse<'_>,
) -> trc::Result<Result<MeetingOutcome, MeetingError>> {
    if !allows_write(
        writer.access_token,
        DataType::CalendarEvent,
        WriteOp::Update,
    ) {
        return Ok(Err(MeetingError::Write(EventWriteError::Forbidden)));
    }
    let Some(path) = writer
        .resources
        .format_resource_path_by_parent(response.document_id, response.calendar_id)
    else {
        return Ok(Err(MeetingError::Write(EventWriteError::NotFound)));
    };
    let mut attempt = 1;
    loop {
        match respond_once(writer, response, &path).await? {
            Err(MeetingError::Write(EventWriteError::Store(err)))
                if attempt < MAX_ATTEMPTS
                    && matches!(
                        err.as_ref(),
                        EventType::Store(StoreEvent::AssertValueFailed)
                    ) =>
            {
                attempt += 1;
            }
            Err(MeetingError::Write(EventWriteError::Store(err))) => return Err(err),
            outcome => return Ok(outcome),
        }
    }
}

pub async fn meeting_counter(
    writer: &EventWriter<'_>,
    response: MeetingResponse<'_>,
) -> trc::Result<Result<ItipMessage<ICalendar>, MeetingError>> {
    let Some(proposal) = &response.proposal else {
        return Ok(Err(MeetingError::Counter(ItipError::NothingToSend)));
    };
    let edit = match EventEdit::open(writer, response.calendar_id, response.document_id).await {
        Ok(edit) => edit,
        Err(err) => return Ok(Err(MeetingError::Write(err))),
    };
    let Answer {
        mut ical, instance, ..
    } = match answer(writer, &edit, &response)? {
        Ok(answer) => answer,
        Err(err) => return Ok(Err(err)),
    };
    build_counter(writer, &edit, &mut ical, instance, response.itip, proposal)
}

fn answer(
    writer: &EventWriter<'_>,
    edit: &EventEdit<'_>,
    response: &MeetingResponse<'_>,
) -> trc::Result<Result<Answer, MeetingError>> {
    let mut ical = edit.to_ical()?;
    let instance = match response.occurrence_date {
        Some(date) => match meeting_occurrence(&ical, date).or(response.instance) {
            Some(id) => Some(id),
            None => {
                return Ok(Err(MeetingError::Participation(
                    ParticipationError::NoInstance,
                )));
            }
        },
        None => response.instance,
    }
    .map(|id| carried_occurrence(&ical, id));
    let changed = match set_participation(
        &mut ical,
        writer.account_info.addresses(),
        instance,
        response.reply.status(),
    ) {
        Ok(changed) => changed,
        Err(err) => return Ok(Err(MeetingError::Participation(err))),
    };
    let noted = set_note(&mut ical, instance, response.note);
    Ok(Ok(Answer {
        ical,
        instance,
        changed,
        noted,
    }))
}

async fn respond_once(
    writer: &EventWriter<'_>,
    response: MeetingResponse<'_>,
    path: &str,
) -> trc::Result<Result<MeetingOutcome, MeetingError>> {
    let MeetingResponse {
        calendar_id,
        document_id,
        reply,
        itip,
        unchanged,
        proposal,
        ..
    } = response;
    let edit = match EventEdit::open(writer, calendar_id, document_id).await {
        Ok(edit) => edit,
        Err(err) => return Ok(Err(MeetingError::Write(err))),
    };
    let Answer {
        mut ical,
        instance,
        changed,
        noted,
    } = match answer(writer, &edit, &response)? {
        Ok(answer) => answer,
        Err(err) => return Ok(Err(err)),
    };
    let addresses = writer.account_info.addresses();
    let removes_series = reply == MeetingReply::Decline
        && instance.is_none()
        && allows_write(
            writer.access_token,
            DataType::CalendarEvent,
            WriteOp::Destroy,
        );
    if let Some(proposal) = proposal {
        if let Err(err) = propose(writer, edit, ical, instance, itip, &proposal).await? {
            return Ok(Err(err));
        }
    } else {
        let changed = match unchanged {
            _ if changed => {
                if sends_reply(writer, &edit, itip)? {
                    force_reply(&mut ical, addresses, instance);
                }
                true
            }
            UnchangedReply::Ignore => return Ok(Ok(MeetingOutcome::Updated)),
            UnchangedReply::Apply => {
                let forced = sends_reply(writer, &edit, itip)?
                    && force_reply(&mut ical, addresses, instance);
                forced || noted
            }
        };
        if changed && (!removes_series || itip.sends()) {
            if ical_size(writer.server, &ical).is_none() {
                return Ok(Err(MeetingError::TooLarge));
            }
            if let Err(err) = edit.commit(ical, itip).await {
                return Ok(Err(MeetingError::Write(err)));
            }
        }
    }
    if !removes_series {
        return Ok(Ok(MeetingOutcome::Updated));
    }
    let deleted = match writer.prepare_delete(calendar_id, document_id).await {
        Ok(deletion) => {
            writer
                .delete(deletion, None, ItipMode::Suppress, Some(path.to_string()))
                .await
        }
        Err(err) => Err(err),
    };
    match deleted {
        Ok(()) => Ok(Ok(MeetingOutcome::Deleted)),
        Err(err) => Ok(Err(MeetingError::Write(err))),
    }
}

async fn propose(
    writer: &EventWriter<'_>,
    edit: EventEdit<'_>,
    mut ical: ICalendar,
    instance: Option<RecurrenceId>,
    itip: ItipMode,
    proposal: &TimeProposal,
) -> trc::Result<Result<(), MeetingError>> {
    let counter = match build_counter(writer, &edit, &mut ical, instance, itip, proposal)? {
        Ok(counter) => counter,
        Err(err) => return Ok(Err(err)),
    };
    Ok(edit
        .commit_counter(ical, counter)
        .await
        .map(drop)
        .map_err(MeetingError::Write))
}

fn build_counter(
    writer: &EventWriter<'_>,
    edit: &EventEdit<'_>,
    ical: &mut ICalendar,
    instance: Option<RecurrenceId>,
    itip: ItipMode,
    proposal: &TimeProposal,
) -> trc::Result<Result<ItipMessage<ICalendar>, MeetingError>> {
    if !writer.sends_itip(itip) {
        return Ok(Err(MeetingError::Counter(ItipError::NothingToSend)));
    }
    if edit.event()?.inner.event_range_end() <= now() as i64 {
        return Ok(Err(MeetingError::Counter(ItipError::EventEnded)));
    }
    let Some(component_id) =
        response_component(ical, instance).and_then(|index| u16::try_from(index).ok())
    else {
        return Ok(Err(MeetingError::Participation(
            ParticipationError::NoInstance,
        )));
    };
    let counter = match itip_counter(
        ical,
        writer.account_info.addresses(),
        component_id,
        proposal,
    ) {
        Ok(counter) => counter,
        Err(err) => return Ok(Err(MeetingError::Counter(err))),
    };
    if ical_size(writer.server, ical).is_none() {
        return Ok(Err(MeetingError::TooLarge));
    }
    Ok(Ok(counter))
}

fn sends_reply(
    writer: &EventWriter<'_>,
    edit: &EventEdit<'_>,
    itip: ItipMode,
) -> trc::Result<bool> {
    Ok(writer.sends_itip(itip) && edit.event()?.inner.event_range_end() > now() as i64)
}
