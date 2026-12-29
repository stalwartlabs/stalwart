/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::{has_answered, option_span, option_start};
use crate::{
    Scheduler,
    event::{EventSpec, EventStatus, Person},
    mail::fill,
    objects::Saved,
};
use calcard::common::timezone::Tz;
use common::i18n;
use groupware::calendar::event::writer::ItipMode;
use registry::{
    schema::{
        enums::{PollAnswer, PollStatus},
        structs::{Poll, PollHold, PollKind, PollOptionTime, PollResponse},
    },
    types::{EnumImpl, datetime::UTCDateTime, duration::Duration, list::List},
};
use store::{
    rand::{RngExt, rng},
    write::now,
};
use trc::AddContext;
use types::id::Id;

const MAX_HOLDS: usize = 100;
const HOLD_UID_PREFIX: &str = "stalwart-poll-hold-";

struct Wanted<'x> {
    key: &'x str,
    start: i64,
    duration: u64,
    all_day: bool,
}

impl Scheduler<'_> {
    pub(crate) async fn sync_holds(
        &self,
        poll_id: Id,
        poll: &Poll,
        response_id: Id,
        response: &mut PollResponse,
    ) -> Vec<PollHold> {
        let mut created = Vec::new();
        if let Err(err) = self
            .sync_holds_inner(poll_id, poll, response_id, response, &mut created)
            .await
        {
            trc::error!(err.id(response_id.id()).caused_by(trc::location!()));
            for hold in &created {
                response.held_events.push(hold.clone());
            }
        }
        created
    }

    async fn sync_holds_inner(
        &self,
        poll_id: Id,
        poll: &Poll,
        response_id: Id,
        response: &mut PollResponse,
        created: &mut Vec<PollHold>,
    ) -> trc::Result<()> {
        let Some(account_id) = response.principal_id.map(|id| id.document_id()) else {
            return Ok(());
        };
        let now = now() as i64;
        let tz = self.poll_tz(poll).await?;
        let wanted = wanted_holds(poll, response, now, tz);
        let mut kept = List::with_capacity(wanted.len());
        let prefix = hold_prefix(poll_id);
        for hold in response.held_events.values() {
            if wanted.iter().any(|wanted| wanted.matches(hold)) {
                kept.push(hold.clone());
            } else {
                self.delete_hold(account_id, &prefix, hold).await?;
            }
        }
        if wanted.len() > kept.len() {
            let email = self
                .account_info(account_id)
                .await?
                .addresses()
                .first()
                .cloned()
                .unwrap_or_default();
            let locale =
                i18n::locale_or_default(response.locale.map_or("en-US", |locale| locale.as_str()));
            let summary = fill(
                locale.scheduling_poll_hold_summary,
                &[("{title}", poll.title.as_str())],
            );
            for wanted in &wanted {
                if kept.values().any(|hold| wanted.matches(hold)) {
                    continue;
                }
                let uid = format!(
                    "{prefix}{:x}-{:016x}",
                    response_id.id(),
                    rng().random::<u64>()
                );
                let ical = EventSpec {
                    uid: uid.as_str(),
                    start: wanted.start,
                    end: wanted
                        .start
                        .saturating_add(i64::try_from(wanted.duration).unwrap_or(0)),
                    all_day: wanted.all_day,
                    summary: summary.as_str(),
                    description: poll.description.as_deref(),
                    location: poll.location.as_deref(),
                    status: EventStatus::Tentative,
                    sequence: 0,
                    organizer: Person {
                        name: None,
                        email: email.as_str(),
                    },
                    attendees: Vec::new(),
                    conference_url: None,
                    time_zone: None,
                }
                .ical();
                if let Some(written) = self
                    .create_event(account_id, None, ical, ItipMode::Suppress, &[])
                    .await?
                {
                    let hold = PollHold {
                        option: wanted.key.to_string(),
                        calendar_id: Id::from(written.calendar_id),
                        event_id: Id::from(written.document_id),
                        start: UTCDateTime::from_timestamp(wanted.start),
                        duration: Duration::from_millis(wanted.duration.saturating_mul(1000)),
                    };
                    created.push(hold.clone());
                    kept.push(hold);
                }
            }
        }
        response.held_events = kept;
        Ok(())
    }

    async fn delete_hold(&self, account_id: u32, prefix: &str, hold: &PollHold) -> trc::Result<()> {
        let event_id = hold.event_id.document_id();
        if self
            .stored_event_uid_starts_with(account_id, event_id, prefix)
            .await?
        {
            self.delete_event(
                account_id,
                hold.calendar_id.document_id(),
                event_id,
                ItipMode::Suppress,
                &[],
            )
            .await
            .caused_by(trc::location!())?;
        }
        Ok(())
    }

    pub(crate) async fn drop_holds(&self, response: &PollResponse) {
        self.drop_hold_list(
            response.principal_id,
            response.poll_id,
            response.held_events.values(),
        )
        .await;
    }

    pub(crate) async fn drop_created_holds(&self, response: &PollResponse, created: &[PollHold]) {
        self.drop_hold_list(response.principal_id, response.poll_id, created.iter())
            .await;
    }

    pub(crate) async fn drop_hold_list<'x>(
        &self,
        principal_id: Option<Id>,
        poll_id: Id,
        holds: impl Iterator<Item = &'x PollHold>,
    ) {
        let Some(account_id) = principal_id.map(|id| id.document_id()) else {
            return;
        };
        let prefix = hold_prefix(poll_id);
        for hold in holds {
            if let Err(err) = self.delete_hold(account_id, &prefix, hold).await {
                trc::error!(err.caused_by(trc::location!()));
            }
        }
    }

    pub(crate) async fn reconcile_poll_holds(&self, poll_id: Id, poll: &Poll) -> trc::Result<()> {
        for response in self.poll_responses(poll_id).await? {
            if response.object.held_events.is_empty() && !response.object.holds {
                continue;
            }
            let mut updated = response.object.clone();
            let id = response.id;
            let created = self.sync_holds(poll_id, poll, id, &mut updated).await;
            if updated.held_events != response.object.held_events {
                let written = self.save(response, updated).await?;
                if let Saved::Conflict = written.saved {
                    self.drop_created_holds(&written.new, &created).await;
                }
            }
        }
        Ok(())
    }
}

fn hold_prefix(poll_id: Id) -> String {
    format!("{HOLD_UID_PREFIX}{:x}-", poll_id.id())
}

impl Wanted<'_> {
    fn matches(&self, hold: &PollHold) -> bool {
        hold.option == self.key
            && hold.start.timestamp() == self.start
            && hold.duration.as_secs() == self.duration
    }
}

fn wanted_holds<'x>(poll: &'x Poll, response: &PollResponse, now: i64, tz: Tz) -> Vec<Wanted<'x>> {
    let PollKind::Times(times) = &poll.kind else {
        return Vec::new();
    };
    if poll.status != PollStatus::Open
        || !poll.tentative_holds
        || !response.holds
        || !has_answered(response.status)
    {
        return Vec::new();
    }
    times
        .options
        .iter()
        .filter(|(key, option)| {
            response.votes.get(key.as_str()).is_some_and(|vote| {
                vote.answer == PollAnswer::Yes && vote.revision == option.revision
            })
        })
        .filter(|(_, option)| option_start(&option.when, tz) > now)
        .map(|(key, option)| {
            let (start, duration) = option_span(&option.when);
            Wanted {
                key: key.as_str(),
                start,
                duration,
                all_day: matches!(option.when, PollOptionTime::AllDay(_)),
            }
        })
        .take(MAX_HOLDS)
        .collect()
}
