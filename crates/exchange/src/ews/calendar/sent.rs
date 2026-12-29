/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

use crate::ews::groupware::write::Scheduling;
use calcard::icalendar::{
    ICalendar, ICalendarMethod, ICalendarParticipationStatus, ICalendarProperty,
};
use common::Server;
use exchange_proto::convert::ical::{RecurrenceId, response_component};
use groupware::{
    calendar::event::writer::ItipMode,
    scheduling::{
        ItipField, ItipMessage, ItipSummary, ItipValue,
        counter::TimeProposal,
        recipient::RecipientPolicy,
        sender::{ItipSender, Unanswered},
    },
};
use mail_builder::{
    MessageBuilder,
    headers::content_type::ContentType,
    mime::{BodyPart, MimePart},
};
use std::borrow::Cow;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum MeetingSend {
    Suppress,
    Send,
    SendAndSave,
    SendToChanged,
    SendToChangedAndSave,
}

impl MeetingSend {
    pub fn itip(self) -> ItipMode {
        match self {
            MeetingSend::Suppress => ItipMode::Suppress,
            MeetingSend::Send | MeetingSend::SendAndSave => ItipMode::Send,
            MeetingSend::SendToChanged | MeetingSend::SendToChangedAndSave => {
                ItipMode::SendToChanged
            }
        }
    }

    pub fn updates_all(self) -> bool {
        matches!(self, MeetingSend::Send | MeetingSend::SendAndSave)
    }

    pub fn saves_copy(self) -> bool {
        matches!(
            self,
            MeetingSend::SendAndSave | MeetingSend::SendToChangedAndSave
        )
    }
}

#[derive(Default)]
pub(crate) struct SentCopies(Vec<ItipMessage<ICalendar>>);

pub(crate) struct CopyMaker<'x> {
    sender: ItipSender<'x>,
    itip: ItipMode,
}

impl<'x> CopyMaker<'x> {
    pub fn new(server: &Server, owner: &'x [String], itip: ItipMode) -> Self {
        CopyMaker {
            sender: ItipSender::new(owner, RecipientPolicy::new(&server.core.groupware, 0)),
            itip,
        }
    }

    pub fn owner(&self) -> &'x [String] {
        self.sender.addresses()
    }

    pub fn created(&self, mut ical: ICalendar, tag: Option<u32>) -> SentCopies {
        if tag.is_none() {
            return SentCopies::default();
        }
        SentCopies(self.sender.create(&mut ical).unwrap_or_default())
    }

    pub fn updated(
        &self,
        mut ical: ICalendar,
        previous: &ICalendar,
        before: Scheduling,
        is_announced: bool,
    ) -> SentCopies {
        let mut messages = match before.tag {
            Some(_) => self.sender.update(&mut ical, previous),
            None => self.sender.unscheduled_update(&mut ical, previous),
        };
        if self.itip == ItipMode::SendToChanged && !before.is_draft {
            messages =
                messages.and_then(|messages| self.sender.retain_changed(messages, previous, &ical));
        }
        let messages = messages.unwrap_or_default();
        let sent = match messages.first() {
            Some(message) if message.from_organizer => is_announced,
            Some(_) => before.is_upcoming(),
            None => false,
        };
        if sent {
            SentCopies(messages)
        } else {
            SentCopies::default()
        }
    }

    pub fn proposed(
        &self,
        mut ical: ICalendar,
        instance: Option<RecurrenceId>,
        proposal: &TimeProposal,
        before: Scheduling,
    ) -> SentCopies {
        if !before.is_upcoming() {
            return SentCopies::default();
        }
        response_component(&mut ical, instance)
            .and_then(|index| u16::try_from(index).ok())
            .and_then(|component| proposal.counter(&ical, self.owner(), component).ok())
            .map(|message| SentCopies(vec![message]))
            .unwrap_or_default()
    }

    pub fn deleted(&self, ical: &ICalendar, before: Scheduling) -> SentCopies {
        if before.tag.is_none() || !before.is_upcoming() {
            return SentCopies::default();
        }
        SentCopies(
            self.sender
                .cancel(ical, Unanswered::Ignore)
                .unwrap_or_default(),
        )
    }
}

impl SentCopies {
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn messages(&self) -> impl Iterator<Item = Vec<u8>> + '_ {
        self.0.iter().filter_map(sent_message)
    }
}

fn sent_message(message: &ItipMessage<ICalendar>) -> Option<Vec<u8>> {
    let fields = match &message.summary {
        ItipSummary::Invite(fields) | ItipSummary::Cancel(fields) => fields,
        ItipSummary::Update { current, .. } | ItipSummary::Rsvp { current, .. } => current,
    };
    let summary = text_field(fields, &ICalendarProperty::Summary).unwrap_or_default();
    let subject = match subject_prefix(&message.summary) {
        Some(prefix) => Cow::Owned(format!("{prefix}: {summary}")),
        None => Cow::Borrowed(summary),
    };
    let description = text_field(fields, &ICalendarProperty::Description).unwrap_or_default();
    MessageBuilder::new()
        .from(message.from.as_str())
        .to(message.to.iter().map(String::as_str).collect::<Vec<_>>())
        .subject(subject)
        .body(MimePart::new(
            "multipart/alternative",
            BodyPart::Multipart(vec![
                MimePart::new(
                    ContentType::new("text/plain").attribute("charset", "utf-8"),
                    BodyPart::Text(description.into()),
                ),
                MimePart::new(
                    ContentType::new("text/calendar")
                        .attribute("method", message.summary.method())
                        .attribute("charset", "utf-8"),
                    BodyPart::Text(message.message.to_string().into()),
                ),
            ]),
        ))
        .write_to_vec()
        .ok()
}

fn text_field<'x>(fields: &'x [ItipField], name: &ICalendarProperty) -> Option<&'x str> {
    fields.iter().find_map(|field| match &field.value {
        ItipValue::Text(text) if field.name == *name => Some(text.as_str()),
        _ => None,
    })
}

fn subject_prefix(summary: &ItipSummary) -> Option<&'static str> {
    match summary {
        ItipSummary::Cancel(_)
        | ItipSummary::Update {
            method: ICalendarMethod::Cancel,
            ..
        } => Some("Canceled"),
        ItipSummary::Update {
            method: ICalendarMethod::Counter,
            ..
        } => Some("New Time Proposed"),
        ItipSummary::Rsvp { part_stat, .. } => match part_stat {
            ICalendarParticipationStatus::Accepted => Some("Accepted"),
            ICalendarParticipationStatus::Declined => Some("Declined"),
            ICalendarParticipationStatus::Tentative => Some("Tentative"),
            _ => None,
        },
        ItipSummary::Invite(_) | ItipSummary::Update { .. } => None,
    }
}
