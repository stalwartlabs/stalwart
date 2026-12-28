/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::{
    grid::{Availability, CELL_IF_NEED_BE, CELL_YES, GridLayout},
    is_counted,
    notify::{PollMail, StatusNotice},
    option_span,
};
use crate::{
    Scheduler,
    booking::commit::cancel_sequence,
    event::{Attendee, EventSpec, EventStatus, PartStat, Person, utc},
    mail::{Notice, fill, format_time},
    objects::Loaded,
    schedule::local_timestamp,
    video::RoomSchedule,
};
use calcard::{common::timezone::Tz, icalendar::ICalendarMethod};
use common::{
    auth::link_token::VideoSource,
    i18n::{Locale, locale_or_default},
};
use groupware::{
    calendar::{event::writer::ItipMode, working_hours::WorkingHoursHandler},
    scheduling::{
        ItipTime, ItipTimeKind, ItipValue,
        format::{DateStyle, TextFormatter},
    },
};
use registry::{
    schema::{
        enums::PollAnswer,
        structs::{Poll, PollFinal, PollKind, PollOptionTime, PollResponse},
    },
    types::{EnumImpl, datetime::UTCDateTime, duration::Duration, map::Map},
};
use store::rand::{RngExt, rng};
use trc::AddContext;
use types::id::Id;

pub(crate) const MAX_EXTRA_INVITEES: usize = 100;

#[derive(Default, Clone, Copy)]
pub(crate) struct FinalSent {
    pub requests: usize,
    pub notices: usize,
}

#[derive(Clone, Copy)]
pub(crate) struct Choice {
    pub start: i64,
    pub duration: u64,
    pub all_day: bool,
}

impl Choice {
    pub fn begins(&self, tz: Tz) -> i64 {
        if self.all_day {
            i32::try_from(self.start.div_euclid(86_400))
                .ok()
                .and_then(|day| local_timestamp(tz, day, 0))
                .unwrap_or(self.start)
        } else {
            self.start
        }
    }
}

struct Invitee {
    response: Option<usize>,
    name: Option<String>,
    email: String,
    partstat: PartStat,
    optional: bool,
    internal: bool,
}

enum FinalMail<'x> {
    Scheduled(Choice),
    Withdrawn(StatusNotice, Option<&'x str>),
}

impl Choice {
    fn end(&self) -> i64 {
        self.start
            .saturating_add(i64::try_from(self.duration).unwrap_or(i64::MAX))
    }
}

pub(crate) fn final_choice(
    poll: &Poll,
    outcome: &PollFinal,
    tz: Tz,
    max_range: u64,
) -> Result<Choice, &'static str> {
    match &poll.kind {
        PollKind::Times(times) => {
            let option = outcome
                .option
                .as_deref()
                .and_then(|key| times.options.get(key))
                .ok_or("Unknown option")?;
            let (start, duration) = option_span(&option.when);
            let all_day = matches!(option.when, PollOptionTime::AllDay(_))
                && outcome.start.is_none()
                && outcome.duration.is_none();
            Ok(Choice {
                start: outcome.start.map_or(start, |start| start.timestamp()),
                duration: outcome
                    .duration
                    .map_or(duration, |duration| duration.as_secs()),
                all_day,
            })
        }
        PollKind::Grid(grid) => {
            let start = outcome.start.ok_or("Start is required")?.timestamp();
            let duration = outcome
                .duration
                .or(grid.meeting_duration)
                .ok_or("Duration is required")?
                .as_secs();
            GridLayout::new(grid, max_range)
                .and_then(|layout| layout.window(tz, start, duration))
                .ok_or("The time is outside the grid")?;
            Ok(Choice {
                start,
                duration,
                all_day: false,
            })
        }
    }
}

pub(crate) fn apply_choice(outcome: &mut PollFinal, choice: Choice, automatic: bool, now: i64) {
    outcome.start = Some(UTCDateTime::from_timestamp(choice.start));
    outcome.duration = Some(Duration::from_millis(choice.duration.saturating_mul(1000)));
    outcome.automatic = automatic;
    outcome.finalized_at = Some(UTCDateTime::from_timestamp(now));
    outcome.conference = None;
    outcome.event_id = None;
    outcome.event_uid = None;
    outcome
        .extra_invitees
        .inner_mut()
        .truncate(MAX_EXTRA_INVITEES);
}

pub(crate) fn vote_answer(
    poll: &Poll,
    outcome: &PollFinal,
    response: &PollResponse,
    layout: Option<(&GridLayout, Tz)>,
    choice: Choice,
) -> Option<PollAnswer> {
    match &poll.kind {
        PollKind::Times(times) => {
            let key = outcome.option.as_deref()?;
            let option = times.options.get(key)?;
            response
                .votes
                .get(key)
                .filter(|vote| vote.revision == option.revision)
                .map(|vote| vote.answer)
        }
        PollKind::Grid(_) => {
            let (layout, tz) = layout?;
            if response.availability_revision != poll.option_revision {
                return None;
            }
            let window = layout.window(tz, choice.start, choice.duration)?;
            match Availability::decode(layout, response.availability.as_deref()?)?.min_over(window)
            {
                CELL_YES => Some(PollAnswer::Yes),
                CELL_IF_NEED_BE => Some(PollAnswer::IfNeedBe),
                _ => Some(PollAnswer::No),
            }
        }
    }
}

impl Scheduler<'_> {
    pub(crate) async fn write_final_event(
        &self,
        poll_id: Id,
        poll: &mut Poll,
        responses: &[Loaded<PollResponse>],
        mail: &PollMail,
    ) -> trc::Result<Option<FinalSent>> {
        let Some(outcome) = poll.outcome.as_ref() else {
            return Ok(None);
        };
        let (Some(start), Some(duration)) = (outcome.start, outcome.duration) else {
            return Ok(None);
        };
        let choice = Choice {
            start: start.timestamp(),
            duration: duration.as_secs(),
            all_day: is_all_day(poll, outcome),
        };
        let owner = poll.account_id.document_id();
        let invitees = self.final_invitees(poll, responses, mail, choice).await?;
        let calendar_id = match outcome.calendar_id {
            Some(id) => Some(id),
            None => {
                self.calendar_settings(owner)
                    .await
                    .caused_by(trc::location!())?
                    .settings
                    .poll_defaults
                    .calendar_id
            }
        }
        .map(|id| id.document_id());
        let conference = match &poll.conference {
            Some(setting) => {
                self.assign_room(
                    setting,
                    owner,
                    &mail.site.base_url,
                    VideoSource::Poll(poll_id.id()),
                    &RoomSchedule {
                        title: &poll.title,
                        start: choice.start,
                        end: choice.end(),
                    },
                )
                .await?
            }
            None => None,
        };
        let uid = format!(
            "stalwart-poll-{:x}-{:016x}",
            poll_id.id(),
            rng().random::<u64>()
        );
        let organizer_email = self.organizer_address(mail);
        let location = option_location(poll, outcome).or(poll.location.as_deref());
        let spec = EventSpec {
            uid: uid.as_str(),
            start: choice.start,
            end: choice.end(),
            all_day: choice.all_day,
            summary: poll.title.as_str(),
            description: poll.description.as_deref(),
            location,
            status: EventStatus::Confirmed,
            sequence: 0,
            organizer: Person {
                name: Some(mail.organizer_name.as_str()),
                email: organizer_email.as_str(),
            },
            attendees: invitees.iter().map(Invitee::attendee).collect(),
            conference_url: conference
                .as_ref()
                .and_then(|room| room.join_url.as_deref()),
            time_zone: Some(mail.tz),
        };
        let ical = spec.ical();
        let skip = external_emails(&invitees);
        let written = match self
            .create_event(owner, calendar_id, ical, ItipMode::Send, &skip)
            .await
        {
            Ok(Some(written)) => written,
            result => {
                if let Some(room) = &conference {
                    self.discard_room(room).await;
                }
                return result.map(|_| None);
            }
        };
        let mut external = spec;
        let notices: Vec<(usize, String)> = invitees
            .iter()
            .enumerate()
            .filter(|(_, invitee)| !invitee.internal)
            .map(|(idx, invitee)| {
                external.attendees = vec![invitee.attendee()];
                (idx, external.render(ICalendarMethod::Request))
            })
            .collect();
        if let Some(outcome) = poll.outcome.as_mut() {
            outcome.calendar_id = Some(Id::from(written.calendar_id));
            outcome.event_id = Some(Id::from(written.document_id));
            outcome.event_uid = Some(uid);
            outcome.conference = conference;
        }
        let sent = self
            .send_final_notices(
                poll_id,
                poll,
                responses,
                mail,
                (&invitees, &notices),
                choice,
            )
            .await
            .unwrap_or_else(|err| {
                trc::error!(err.id(poll_id.id()).caused_by(trc::location!()));
                FinalSent::default()
            });
        if let Err(err) = self.send_host_links(poll, mail, choice).await {
            trc::error!(err.id(poll_id.id()).caused_by(trc::location!()));
        }
        Ok(Some(sent))
    }

    async fn send_host_links(
        &self,
        poll: &Poll,
        mail: &PollMail,
        choice: Choice,
    ) -> trc::Result<()> {
        let Some(host_url) = poll
            .outcome
            .as_ref()
            .and_then(|outcome| outcome.conference.as_ref())
            .and_then(|room| {
                room.host_url
                    .as_deref()
                    .filter(|url| room.join_url.as_deref() != Some(*url))
            })
        else {
            return Ok(());
        };
        for (email, locale) in self.organizer_recipients(poll).await? {
            let mut notice =
                scheduled_notice(locale, poll, mail, choice, Some(host_url.to_string()));
            notice.event_title = Some(poll.title.clone());
            notice.action = Some((locale.scheduling_poll_open_action, mail.poll_url(poll)));
            notice.footer = Some(locale.scheduling_poll_footer);
            self.send_poll(poll, mail, &email, &notice, None).await;
        }
        Ok(())
    }

    async fn send_final_notices(
        &self,
        poll_id: Id,
        poll: &Poll,
        responses: &[Loaded<PollResponse>],
        mail: &PollMail,
        (invitees, notices): (&[Invitee], &[(usize, String)]),
        choice: Choice,
    ) -> trc::Result<FinalSent> {
        let mut sent = FinalSent::default();
        for (idx, ics) in notices {
            if let Some(invitee) = invitees.get(*idx)
                && self
                    .send_final_mail(
                        poll_id,
                        poll,
                        mail,
                        (
                            invitee.response.and_then(|idx| responses.get(idx)),
                            &invitee.email,
                        ),
                        FinalMail::Scheduled(choice),
                        Some(("REQUEST", ics.as_str())),
                    )
                    .await?
            {
                sent.requests += 1;
            }
        }
        if !poll
            .outcome
            .as_ref()
            .is_some_and(|outcome| outcome.notify_others)
        {
            return Ok(sent);
        }
        let mut invited = vec![false; responses.len()];
        for idx in invitees.iter().filter_map(|invitee| invitee.response) {
            if let Some(flag) = invited.get_mut(idx) {
                *flag = true;
            }
        }
        for (response, invited) in responses.iter().zip(invited) {
            if invited || !is_counted(response.object.status) || !response.object.wants_final {
                continue;
            }
            if let Some(email) = self.response_address(&response.object).await?
                && self
                    .send_final_mail(
                        poll_id,
                        poll,
                        mail,
                        (Some(response), &email),
                        FinalMail::Scheduled(choice),
                        None,
                    )
                    .await?
            {
                sent.notices += 1;
            }
        }
        Ok(sent)
    }

    pub(crate) async fn cancel_final_event(
        &self,
        poll_id: Id,
        poll: &Poll,
        responses: &[Loaded<PollResponse>],
        mail: &PollMail,
        notice: StatusNotice,
        message: Option<&str>,
    ) -> trc::Result<Vec<String>> {
        let Some(outcome) = poll.outcome.as_ref() else {
            return Ok(Vec::new());
        };
        if let Some(room) = &outcome.conference {
            self.end_poll_room(room).await;
        }
        let (Some(start), Some(duration), Some(uid)) = (
            outcome.start,
            outcome.duration,
            outcome.event_uid.as_deref(),
        ) else {
            return Ok(Vec::new());
        };
        let owner = poll.account_id.document_id();
        let stored = match outcome.event_id {
            Some(event_id) => {
                self.stored_event_sequence(owner, event_id.document_id())
                    .await?
            }
            None => None,
        };
        let choice = Choice {
            start: start.timestamp(),
            duration: duration.as_secs(),
            all_day: is_all_day(poll, outcome),
        };
        let invitees = self.final_invitees(poll, responses, mail, choice).await?;
        if let (Some(calendar_id), Some(event_id)) = (outcome.calendar_id, outcome.event_id) {
            self.delete_event(
                owner,
                calendar_id.document_id(),
                event_id.document_id(),
                ItipMode::Send,
                &external_emails(&invitees),
            )
            .await
            .caused_by(trc::location!())?;
        }
        let organizer_email = self.organizer_address(mail);
        let mut spec = EventSpec {
            uid,
            start: choice.start,
            end: choice.end(),
            all_day: choice.all_day,
            summary: poll.title.as_str(),
            description: None,
            location: None,
            status: EventStatus::Cancelled,
            sequence: cancel_sequence(stored),
            organizer: Person {
                name: Some(mail.organizer_name.as_str()),
                email: organizer_email.as_str(),
            },
            attendees: Vec::new(),
            conference_url: None,
            time_zone: Some(mail.tz),
        };
        let mut notified = Vec::with_capacity(invitees.len());
        for invitee in invitees.iter().filter(|invitee| !invitee.internal) {
            spec.attendees = vec![invitee.attendee()];
            let ics = spec.render(ICalendarMethod::Cancel);
            self.send_final_mail(
                poll_id,
                poll,
                mail,
                (
                    invitee.response.and_then(|idx| responses.get(idx)),
                    &invitee.email,
                ),
                FinalMail::Withdrawn(notice, message),
                Some(("CANCEL", ics.as_str())),
            )
            .await?;
            notified.push(invitee.email.clone());
        }
        Ok(notified)
    }

    async fn final_invitees(
        &self,
        poll: &Poll,
        responses: &[Loaded<PollResponse>],
        mail: &PollMail,
        choice: Choice,
    ) -> trc::Result<Vec<Invitee>> {
        let Some(outcome) = poll.outcome.as_ref() else {
            return Ok(Vec::new());
        };
        let layout = match &poll.kind {
            PollKind::Grid(grid) => {
                GridLayout::new(grid, self.core.groupware.scheduling.poll.max_grid_range)
                    .map(|layout| (layout, mail.tz))
            }
            PollKind::Times(_) => None,
        };
        let sorted = |ids: &Map<Id>| {
            let mut ids = ids.iter().copied().collect::<Vec<_>>();
            ids.sort_unstable();
            ids
        };
        let required_ids = sorted(&outcome.invitee_ids);
        let optional_ids = sorted(&outcome.optional_invitee_ids);
        let mut invitees =
            Vec::with_capacity(outcome.invitee_ids.len() + outcome.extra_invitees.len());
        for (idx, response) in responses.iter().enumerate() {
            let optional = optional_ids.binary_search(&response.id).is_ok();
            if !optional && required_ids.binary_search(&response.id).is_err() {
                continue;
            }
            if !is_counted(response.object.status) {
                continue;
            }
            let Some(email) = self.response_address(&response.object).await? else {
                continue;
            };
            let partstat = if outcome.preset_rsvp {
                match vote_answer(
                    poll,
                    outcome,
                    &response.object,
                    layout.as_ref().map(|(layout, tz)| (layout, *tz)),
                    choice,
                ) {
                    Some(PollAnswer::Yes) => PartStat::Accepted,
                    Some(PollAnswer::IfNeedBe) => PartStat::Tentative,
                    _ => PartStat::NeedsAction,
                }
            } else {
                PartStat::NeedsAction
            };
            invitees.push(Invitee {
                response: Some(idx),
                name: response.object.name.clone(),
                email,
                partstat,
                optional,
                internal: response.object.principal_id.is_some(),
            });
        }
        for email in outcome.extra_invitees.iter().take(MAX_EXTRA_INVITEES) {
            if invitees
                .iter()
                .any(|invitee| invitee.email.eq_ignore_ascii_case(email))
            {
                continue;
            }
            invitees.push(Invitee {
                response: None,
                name: None,
                email: email.clone(),
                partstat: PartStat::NeedsAction,
                optional: false,
                internal: false,
            });
        }
        Ok(invitees)
    }

    fn organizer_address(&self, mail: &PollMail) -> String {
        mail.organizer_email.clone().unwrap_or_else(|| {
            format!(
                "{}@{}",
                self.core.groupware.scheduling.poll.from_local_part, mail.site.site.domain_name
            )
        })
    }

    async fn send_final_mail(
        &self,
        poll_id: Id,
        poll: &Poll,
        mail: &PollMail,
        (response, email): (Option<&Loaded<PollResponse>>, &str),
        kind: FinalMail<'_>,
        ics: Option<(&'static str, &str)>,
    ) -> trc::Result<bool> {
        if self.poll_opted_out(email).await? {
            return Ok(false);
        }
        let locale: &'static Locale = match response {
            Some(response) => self.response_locale(poll, mail, &response.object),
            None => locale_or_default(
                poll.language
                    .map_or(mail.owner_language, |locale| locale.as_str()),
            ),
        };
        let mut notice = match kind {
            FinalMail::Scheduled(choice) => scheduled_notice(
                locale,
                poll,
                mail,
                choice,
                poll.outcome
                    .as_ref()
                    .and_then(|outcome| outcome.conference.as_ref())
                    .and_then(|room| room.join_url.clone()),
            ),
            FinalMail::Withdrawn(kind, message) => {
                let (subject, header) = kind.subject_and_header(locale);
                let mut notice = Notice::new(
                    locale.name,
                    fill(subject, &[("{title}", poll.title.as_str())]),
                );
                notice.header = Some(header.to_string());
                notice.color = Some(kind.color());
                notice.quote = message.map(str::to_string);
                notice
            }
        };
        notice.event_title = Some(poll.title.clone());
        if let Some(response) = response
            && let Some(token) = self.edit_token(poll_id, response.id, response.object.generation)
        {
            notice.action = Some((
                locale.scheduling_poll_open_action,
                mail.personal_url(poll, &token),
            ));
        }
        notice.footer = Some(locale.scheduling_poll_footer);
        self.send_poll(poll, mail, email, &notice, ics).await;
        Ok(true)
    }
}

fn scheduled_notice(
    locale: &'static Locale,
    poll: &Poll,
    mail: &PollMail,
    choice: Choice,
    join_url: Option<String>,
) -> Notice {
    let mut notice = Notice::new(
        locale.name,
        fill(
            locale.scheduling_poll_final_subject,
            &[("{title}", poll.title.as_str())],
        ),
    );
    notice.header = Some(locale.scheduling_poll_final_header.to_string());
    notice.color = Some("info");
    notice.detail(
        locale.scheduling_label_when,
        format_when(locale, mail.tz, choice),
    );
    if !choice.all_day {
        notice.detail(
            locale.calendar_end,
            format_time(locale.name, mail.tz, choice.end()),
        );
    }
    if let Some(location) = poll
        .outcome
        .as_ref()
        .and_then(|outcome| option_location(poll, outcome))
        .or(poll.location.as_deref())
    {
        notice.detail(locale.scheduling_label_location, location);
    }
    if let Some(join_url) = join_url {
        notice.detail_link(locale.scheduling_label_join, join_url.clone(), join_url);
    }
    notice.quote = poll
        .outcome
        .as_ref()
        .and_then(|outcome| outcome.message.clone());
    notice
}

impl Invitee {
    fn attendee(&self) -> Attendee<'_> {
        Attendee {
            person: Person {
                name: self.name.as_deref(),
                email: self.email.as_str(),
            },
            partstat: self.partstat,
            optional: self.optional,
            resource: false,
            client_scheduled: false,
            language: None,
        }
    }
}

fn external_emails(invitees: &[Invitee]) -> Vec<String> {
    invitees
        .iter()
        .filter(|invitee| !invitee.internal)
        .map(|invitee| invitee.email.clone())
        .collect()
}

pub(crate) fn is_all_day(poll: &Poll, outcome: &PollFinal) -> bool {
    match (&poll.kind, outcome.start, outcome.duration) {
        (PollKind::Times(times), Some(start), Some(duration)) => outcome
            .option
            .as_deref()
            .and_then(|key| times.options.get(key))
            .is_some_and(|option| match &option.when {
                PollOptionTime::AllDay(_) => {
                    option_span(&option.when) == (start.timestamp(), duration.as_secs())
                }
                PollOptionTime::Slot(_) => false,
            }),
        _ => false,
    }
}

pub(crate) fn option_location<'x>(poll: &'x Poll, outcome: &PollFinal) -> Option<&'x str> {
    match &poll.kind {
        PollKind::Times(times) => times
            .options
            .get(outcome.option.as_deref()?)?
            .location
            .as_deref(),
        PollKind::Grid(_) => None,
    }
}

pub(crate) fn format_when(locale: &'static Locale, tz: Tz, choice: Choice) -> String {
    if !choice.all_day {
        return format_time(locale.name, tz, choice.start);
    }
    match TextFormatter::new(locale.name) {
        Ok(formatter) => formatter.field_to_string(
            &ItipValue::Time(ItipTime {
                start: choice.start,
                tz_id: Tz::UTC.as_id(),
                kind: ItipTimeKind::Date,
            }),
            DateStyle::Long,
        ),
        Err(_) => utc(choice.start),
    }
}
