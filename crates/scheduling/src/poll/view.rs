/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::{
    finalize::{is_all_day, option_location},
    has_answered, is_counted, is_organizer,
    vote::deadline_passed,
};
use crate::{
    Scheduler,
    api::{ApiResult, Challenge, Ctx, SignIn, SignedIn},
    objects::{Loaded, Saved},
};
use ahash::AHashMap;
use common::{
    auth::link_token::{LinkToken, PowAction},
    brand::public::LocalizedBrand,
};
use registry::{
    schema::{
        enums::{
            PollEditPolicy, PollParticipation, PollResponseSource, PollResponseStatus, PollStatus,
        },
        structs::{Poll, PollKind, PollOptionTime, PollResponse},
    },
    types::{EnumImpl, datetime::UTCDateTime},
};
use serde::{Deserialize, Serialize, ser::SerializeMap};
use types::id::Id;

#[derive(Debug, Deserialize)]
pub(crate) struct GetRequest {
    pub path: String,
    #[serde(default)]
    pub token: Option<String>,
    #[serde(default)]
    pub lang: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct PollPage {
    canonical_path: Option<String>,
    poll: PollInfo,
    responses: Vec<ResponseRow>,
    comments: Vec<CommentRow>,
    me: Option<Me>,
    signed_in: Option<SignedIn>,
    permissions: Permissions,
    challenge: Option<Challenge>,
    #[serde(skip_serializing_if = "Option::is_none")]
    brand: Option<LocalizedBrand>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct PollInfo {
    title: String,
    description: Option<String>,
    location: Option<String>,
    has_conference: bool,
    organizer: Organizer,
    kind: &'static str,
    options: Vec<OptionView>,
    grid: Option<GridView>,
    time_zone: &'static str,
    lock_time_zone: bool,
    participation: &'static str,
    voter_email: &'static str,
    verify_email: bool,
    edit_policy: &'static str,
    allow_if_need_be: bool,
    blank_is_no: bool,
    max_votes_per_voter: Option<u64>,
    deadline: Option<i64>,
    allow_comments: bool,
    tentative_holds: bool,
    status: &'static str,
    close_reason: Option<&'static str>,
    status_message: Option<String>,
    outcome: Option<OutcomeView>,
    full: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Organizer {
    display_name: String,
    avatar: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct OptionView {
    key: String,
    start: Option<i64>,
    duration: Option<u64>,
    date: Option<String>,
    description: Option<String>,
    location: Option<String>,
    revision: u64,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct GridView {
    start_date: String,
    end_date: String,
    day_start: String,
    day_end: String,
    cell_duration: u64,
    meeting_duration: Option<u64>,
    revision: u64,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct OutcomeView {
    option: Option<String>,
    start: Option<i64>,
    duration: Option<u64>,
    all_day: bool,
    location: Option<String>,
    event_uid: Option<String>,
    automatic: bool,
    message: Option<String>,
    conference: Option<ConferenceView>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ConferenceView {
    join_url: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ResponseRow {
    id: Id,
    name: Option<String>,
    email: Option<String>,
    status: &'static str,
    required: bool,
    votes: Answers,
    availability: Option<String>,
    is_organizer: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct CommentRow {
    author: String,
    text: String,
    created_at: i64,
    response_id: Option<Id>,
    is_organizer: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Me {
    response_id: Id,
    token: Option<String>,
    name: Option<String>,
    email: Option<String>,
    votes: MyAnswers,
    follow_votes: bool,
    wants_reminders: bool,
    wants_final: bool,
    holds: bool,
    held_options: Vec<String>,
    status: &'static str,
    invited: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Permissions {
    vote: bool,
    edit_all: bool,
    comment: bool,
    organizer: bool,
    delete: bool,
}

struct Answers(Vec<(String, &'static str)>);

struct MyAnswers(Vec<(String, MyAnswer)>);

#[derive(Serialize)]
struct MyAnswer {
    answer: &'static str,
    stale: bool,
}

impl Serialize for Answers {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut map = serializer.serialize_map(Some(self.0.len()))?;
        for (key, answer) in &self.0 {
            map.serialize_entry(key, answer)?;
        }
        map.end()
    }
}

impl Serialize for MyAnswers {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut map = serializer.serialize_map(Some(self.0.len()))?;
        for (key, answer) in &self.0 {
            map.serialize_entry(key, answer)?;
        }
        map.end()
    }
}

impl Scheduler<'_> {
    pub(crate) async fn get_response(
        &self,
        ctx: &Ctx<'_>,
        request: GetRequest,
    ) -> ApiResult<PollPage> {
        let poll = self.public_poll(ctx, &request.path).await?;
        let signed_in = self.signed_in_account(ctx, SignIn::Optional).await?;
        let mut responses = self.counted_poll_responses(poll.id).await?;
        let me = match self.find_me(&poll, &responses, request.token.as_deref(), signed_in) {
            Some(index) => Some(index),
            None => match signed_in {
                Some(account_id) => {
                    let info = self.account_info(account_id).await?;
                    let account = Id::from(account_id);
                    responses.iter().position(|response| {
                        response.object.source == PollResponseSource::Invited
                            && response
                                .object
                                .principal_id
                                .is_none_or(|principal| principal == account)
                            && response.object.email.as_deref().is_some_and(|email| {
                                info.addresses()
                                    .iter()
                                    .any(|address| address.eq_ignore_ascii_case(email))
                            })
                    })
                }
                None => None,
            },
        };
        if let Some(index) = me
            && let Some(response) = responses.get_mut(index)
            && response.object.status == PollResponseStatus::Invited
            && poll.object.status == PollStatus::Open
        {
            let mut opened = response.object.clone();
            opened.status = PollResponseStatus::Opened;
            opened.opened_at = Some(UTCDateTime::from_timestamp(ctx.now as i64));
            let current = Loaded {
                id: response.id,
                revision: response.revision,
                object: std::mem::replace(&mut response.object, opened),
            };
            let written = self
                .save(current, std::mem::take(&mut response.object))
                .await?;
            response.object = written.new;
            if let Saved::Conflict = written.saved {
                response.object.status = PollResponseStatus::Invited;
                response.object.opened_at = None;
            }
        }
        let owner_id = poll.object.account_id.document_id();
        let mut page = self.poll_page(ctx, poll, responses, me, signed_in).await?;
        page.brand = self.account_brand(owner_id, request.lang).await?;
        Ok(page)
    }

    pub(crate) fn find_me(
        &self,
        poll: &Loaded<Poll>,
        responses: &[Loaded<PollResponse>],
        token: Option<&str>,
        signed_in: Option<u32>,
    ) -> Option<usize> {
        if let Some(token) = token.filter(|token| !token.is_empty())
            && let Some(cipher) = self.core.groupware.scheduling.link_cipher.as_ref()
            && let Some(LinkToken::PollEdit(claim)) = LinkToken::decode(cipher, token)
            && claim.poll_id == poll.id.id()
            && let Some(index) = responses.iter().position(|response| {
                response.id.id() == claim.response_id
                    && response.object.generation == claim.generation
                    && is_counted(response.object.status)
            })
        {
            return Some(index);
        }
        let account = signed_in.map(Id::from)?;
        responses.iter().position(|response| {
            response.object.principal_id == Some(account) && is_counted(response.object.status)
        })
    }

    pub(crate) async fn poll_page(
        &self,
        ctx: &Ctx<'_>,
        poll: Loaded<Poll>,
        responses: Vec<Loaded<PollResponse>>,
        me: Option<usize>,
        signed_in: Option<u32>,
    ) -> ApiResult<PollPage> {
        let poll_id = poll.id;
        let poll = poll.object;
        let organizer = is_organizer(&poll, signed_in);
        let tz = self.poll_tz(&poll).await?;
        let display_name = self
            .account_display_name(poll.account_id.document_id())
            .await?;
        let counted = responses
            .iter()
            .filter(|response| is_counted(response.object.status))
            .count();
        let full = counted >= self.participant_cap(&poll);
        let open = poll.status == PollStatus::Open && !deadline_passed(&poll, ctx.now);

        let mut revisions = AHashMap::new();
        if let PollKind::Times(times) = &poll.kind {
            revisions.reserve(times.options.len());
            for (key, option) in times.options.iter() {
                revisions.entry(key.as_str()).or_insert(option.revision);
            }
        }

        let answered = me
            .and_then(|index| responses.get(index))
            .is_some_and(|response| has_answered(response.object.status));
        let final_vote = poll.edit_policy == PollEditPolicy::None && answered;
        let me = me.and_then(|index| responses.get(index)).map(|response| {
            let object = &response.object;
            Me {
                response_id: response.id,
                token: self.edit_token(poll_id, response.id, object.generation),
                name: object.name.clone(),
                email: object.email.clone(),
                votes: MyAnswers(
                    object
                        .votes
                        .iter()
                        .filter_map(|(key, vote)| {
                            let revision = *revisions.get(key.as_str())?;
                            Some((
                                key.clone(),
                                MyAnswer {
                                    answer: vote.answer.as_str(),
                                    stale: vote.revision != revision,
                                },
                            ))
                        })
                        .collect(),
                ),
                follow_votes: object.follow_votes,
                wants_reminders: object.wants_reminders,
                wants_final: object.wants_final,
                holds: object.holds,
                held_options: object
                    .held_events
                    .values()
                    .map(|hold| hold.option.clone())
                    .collect(),
                status: object.status.as_str(),
                invited: object.source == PollResponseSource::Invited,
            }
        });
        let permissions = Permissions {
            vote: open
                && !final_vote
                && (me.is_some()
                    || (!full && (organizer || poll.participation == PollParticipation::OpenLink))),
            edit_all: open
                && poll.edit_policy == PollEditPolicy::Any
                && (poll.participation == PollParticipation::OpenLink || me.is_some() || organizer),
            comment: open && poll.allow_comments && (organizer || answered),
            organizer,
            delete: signed_in == Some(poll.account_id.document_id()),
        };

        let organizers = |account: Option<Id>| {
            account.is_some_and(|account| {
                poll.account_id == account || poll.co_host_ids.contains(&account)
            })
        };
        let rows = responses
            .into_iter()
            .filter(|response| is_counted(response.object.status))
            .map(|response| {
                let object = response.object;
                let is_organizer = object.source == PollResponseSource::Organizer
                    || organizers(object.principal_id);
                ResponseRow {
                    id: response.id,
                    votes: Answers(
                        object
                            .votes
                            .into_iter()
                            .filter(|(key, vote)| {
                                revisions.get(key.as_str()) == Some(&vote.revision)
                            })
                            .map(|(key, vote)| (key, vote.answer.as_str()))
                            .collect(),
                    ),
                    availability: object
                        .availability
                        .filter(|_| object.availability_revision == poll.option_revision),
                    name: object.name,
                    email: object.email.filter(|_| organizer),
                    status: match object.status {
                        PollResponseStatus::Opened if !organizer => {
                            PollResponseStatus::Invited.as_str()
                        }
                        status => status.as_str(),
                    },
                    required: object.required,
                    is_organizer,
                }
            })
            .collect();
        let comments = comment_rows(&poll);
        let challenge = self.page_challenge(PowAction::Vote, poll_id.id(), ctx.now);

        let (kind, options, grid) = match &poll.kind {
            PollKind::Times(times) => (
                "times",
                times
                    .options
                    .iter()
                    .map(|(key, option)| {
                        let (start, duration, date) = match &option.when {
                            PollOptionTime::Slot(slot) => (
                                Some(slot.start.timestamp()),
                                Some(slot.duration.as_secs()),
                                None,
                            ),
                            PollOptionTime::AllDay(day) => (None, None, Some(day.date.to_string())),
                        };
                        OptionView {
                            key: key.clone(),
                            start,
                            duration,
                            date,
                            description: option.description.clone(),
                            location: option.location.clone(),
                            revision: option.revision,
                        }
                    })
                    .collect(),
                None,
            ),
            PollKind::Grid(grid) => (
                "grid",
                Vec::new(),
                Some(GridView {
                    start_date: grid.start_date.to_string(),
                    end_date: grid.end_date.to_string(),
                    day_start: grid.day_start.to_string(),
                    day_end: grid.day_end.to_string(),
                    cell_duration: grid.cell_duration.as_secs(),
                    meeting_duration: grid.meeting_duration.map(|d| d.as_secs()),
                    revision: poll.option_revision,
                }),
            ),
        };
        let outcome_place = poll.outcome.as_ref().map(|outcome| {
            (
                is_all_day(&poll, outcome),
                option_location(&poll, outcome)
                    .or(poll.location.as_deref())
                    .map(str::to_string),
            )
        });
        let outcome = poll
            .outcome
            .zip(outcome_place)
            .map(|(outcome, (all_day, location))| OutcomeView {
                option: outcome.option,
                start: outcome.start.map(|start| start.timestamp()),
                duration: outcome.duration.map(|duration| duration.as_secs()),
                all_day,
                location,
                event_uid: outcome.event_uid,
                automatic: outcome.automatic,
                message: outcome.message,
                conference: outcome
                    .conference
                    .and_then(|room| room.join_url)
                    .map(|join_url| ConferenceView { join_url }),
            });
        let signed_in = match signed_in {
            Some(account_id) => Some(self.signed_in_view(account_id).await?),
            None => None,
        };
        Ok(PollPage {
            canonical_path: None,
            poll: PollInfo {
                title: poll.title,
                description: poll.description,
                location: poll.location,
                has_conference: poll.conference.is_some(),
                organizer: Organizer {
                    display_name,
                    avatar: None,
                },
                kind,
                options,
                grid,
                time_zone: tz.iana_name().unwrap_or("UTC"),
                lock_time_zone: poll.lock_time_zone,
                participation: poll.participation.as_str(),
                voter_email: poll.voter_email.as_str(),
                verify_email: poll.verify_email,
                edit_policy: poll.edit_policy.as_str(),
                allow_if_need_be: poll.allow_if_need_be,
                blank_is_no: poll.blank_is_no,
                max_votes_per_voter: poll.max_votes_per_voter,
                deadline: poll.deadline.map(|deadline| deadline.timestamp()),
                allow_comments: poll.allow_comments,
                tentative_holds: poll.tentative_holds,
                status: poll.status.as_str(),
                close_reason: poll.close_reason.map(|reason| reason.as_str()),
                status_message: poll.status_message,
                outcome,
                full,
            },
            responses: rows,
            comments,
            me,
            signed_in,
            permissions,
            challenge,
            brand: None,
        })
    }
}

pub(crate) fn comment_rows(poll: &Poll) -> Vec<CommentRow> {
    poll.comments
        .values()
        .map(|comment| CommentRow {
            author: comment.author.clone(),
            text: comment.text.clone(),
            created_at: comment.created_at.timestamp(),
            response_id: comment.response_id,
            is_organizer: comment.author_account_id.is_some_and(|account| {
                poll.account_id == account || poll.co_host_ids.contains(&account)
            }),
        })
        .collect()
}
