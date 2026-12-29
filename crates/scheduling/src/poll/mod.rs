/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

pub mod comment;
pub mod finalize;
pub mod grid;
pub mod holds;
pub mod hooks;
pub mod notify;
pub mod organizer;
pub mod prefs;
pub mod tasks;
pub mod view;
pub mod vote;

use crate::{
    Scheduler,
    api::{ApiError, ApiResult, Ctx},
    booking::{Empty, lease::LeaseGuard},
    objects::Loaded,
    schedule::local_timestamp,
};
use calcard::common::timezone::Tz;
use common::auth::{
    BuildAccessToken,
    link_token::{LinkToken, PollResponseClaim, PowAction},
};
use groupware::calendar::working_hours::{ResolveTz, WorkingHoursHandler};
use registry::{
    schema::{
        enums::{
            Permission, PollActivityAction, PollAnswer, PollParticipation, PollResponseStatus,
            PollStatus,
        },
        prelude::{ObjectType, Property},
        structs::{Poll, PollActivity, PollKind, PollOptionTime, PollResponse},
    },
    types::{EnumImpl, datetime::UTCDateTime, index::composite_u64},
};
use store::registry::{RegistryObjectCounter, RegistryQuery};
use trc::AddContext;
use types::id::Id;

pub(crate) use comment::{CommentRequest, CommentResponse};
pub(crate) use organizer::{OrganizerRequest, OrganizerResponse};
pub(crate) use prefs::{PrefsRequest, PrefsResponse};
pub(crate) use view::{GetRequest, PollPage};
pub(crate) use vote::{RecoverRequest, ResendRequest, VerifyRequest, VoteRequest, VoteResponse};

pub(crate) const MAX_ACTIVITY: usize = 200;
pub(crate) const LIMIT_COMMENT: usize = 2000;
pub(crate) const LIMIT_MESSAGE: usize = 1000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PollRefusal {
    NotOpen,
    TooSoon,
    AllAnswered,
    NoMail,
    Finalizing,
    OutcomeChanged,
    DeadlinePassed,
    InviteLimit,
    ChoicePassed,
}

impl Scheduler<'_> {
    pub(crate) async fn poll_get(&self, ctx: &Ctx<'_>, request: GetRequest) -> ApiResult<PollPage> {
        self.guard_read(ctx).await?;
        self.get_response(ctx, request).await
    }

    pub(crate) async fn poll_vote(
        &self,
        ctx: &Ctx<'_>,
        request: VoteRequest,
    ) -> ApiResult<VoteResponse> {
        let ip_count = self.guard_write_ip(ctx).await?;
        let poll = self.public_poll(ctx, &request.path).await?;
        self.guard_write_target(
            ctx,
            PowAction::Vote,
            poll.id.id(),
            request.pow.as_ref(),
            ip_count,
        )
        .await?;
        let lease = self.poll_lease(poll.id).await?;
        let result = self.vote_locked(ctx, poll.id, request).await;
        lease.release().await;
        self.after_vote(ctx, result?).await
    }

    pub(crate) async fn poll_verify(
        &self,
        ctx: &Ctx<'_>,
        request: VerifyRequest,
    ) -> ApiResult<VoteResponse> {
        let (response_id, poll_id) = self.verify_target(ctx, &request.token).await?;
        self.guard_write_ip(ctx).await?;
        let lease = self.poll_lease(poll_id).await?;
        let result = self
            .poll_verify_locked(ctx, response_id, request.code.as_deref())
            .await;
        lease.release().await;
        self.after_vote(ctx, result?).await
    }

    pub(crate) async fn poll_resend(
        &self,
        ctx: &Ctx<'_>,
        request: ResendRequest,
    ) -> ApiResult<VoteResponse> {
        self.poll_resend_response(ctx, request).await
    }

    pub(crate) async fn poll_comment(
        &self,
        ctx: &Ctx<'_>,
        request: CommentRequest,
    ) -> ApiResult<CommentResponse> {
        self.poll_comment_response(ctx, request).await
    }

    pub(crate) async fn poll_recover(
        &self,
        ctx: &Ctx<'_>,
        request: RecoverRequest,
    ) -> ApiResult<Empty> {
        self.recover_response(ctx, request).await
    }

    pub(crate) async fn poll_prefs(
        &self,
        ctx: &Ctx<'_>,
        request: PrefsRequest,
    ) -> ApiResult<PrefsResponse> {
        self.poll_prefs_response(ctx, request).await
    }

    pub(crate) async fn poll_organizer(
        &self,
        ctx: &Ctx<'_>,
        request: OrganizerRequest,
    ) -> ApiResult<OrganizerResponse> {
        Box::pin(self.poll_organizer_response(ctx, request)).await
    }
}

impl Scheduler<'_> {
    pub(crate) async fn public_poll(&self, ctx: &Ctx<'_>, path: &str) -> ApiResult<Loaded<Poll>> {
        let poll = self.resolve_poll_path(ctx, path).await?;
        if self.poll_runs(&poll.object).await? {
            Ok(poll)
        } else {
            Err(ApiError::NotAvailable)
        }
    }

    pub(crate) async fn poll_runs(&self, poll: &Poll) -> trc::Result<bool> {
        let permission = match poll.participation {
            PollParticipation::OpenLink => Permission::CalendarPollPublicLink,
            PollParticipation::InvitedOnly => Permission::CalendarPollInvite,
        };
        self.access_token(poll.account_id.document_id())
            .await
            .caused_by(trc::location!())
            .map(|token| token.build().has_permission(permission))
    }

    pub(crate) async fn may_invite(&self, account_id: u32) -> trc::Result<bool> {
        self.access_token(account_id)
            .await
            .caused_by(trc::location!())
            .map(|token| token.build().has_permission(Permission::CalendarPollInvite))
    }

    pub(crate) async fn poll_lease(&self, poll_id: Id) -> ApiResult<LeaseGuard<'_>> {
        self.acquire_poll_lease(poll_id.id())
            .await?
            .ok_or(ApiError::RateLimited { retry_after: 1 })
    }

    pub(crate) async fn poll_response_ids(&self, poll_id: Id) -> trc::Result<Vec<Id>> {
        self.registry()
            .query::<Vec<Id>>(
                RegistryQuery::new(ObjectType::PollResponse).equal(Property::PollId, poll_id.id()),
            )
            .await
            .caused_by(trc::location!())
    }

    pub(crate) async fn pending_response_ids(&self, poll_id: Id) -> trc::Result<Vec<Id>> {
        self.registry()
            .query::<Vec<Id>>(pending_responses(poll_id))
            .await
            .caused_by(trc::location!())
    }

    pub(crate) async fn pending_response_count(&self, poll_id: Id) -> trc::Result<usize> {
        self.registry()
            .query::<RegistryObjectCounter>(pending_responses(poll_id))
            .await
            .caused_by(trc::location!())
            .map(|count| count.0)
    }

    pub(crate) async fn counted_response_count(&self, poll_id: Id) -> trc::Result<usize> {
        self.response_count(poll_id, COUNTED).await
    }

    pub(crate) async fn response_count(
        &self,
        poll_id: Id,
        statuses: (PollResponseStatus, PollResponseStatus),
    ) -> trc::Result<usize> {
        self.registry()
            .query::<RegistryObjectCounter>(responses_between(poll_id, statuses))
            .await
            .caused_by(trc::location!())
            .map(|count| count.0)
    }

    pub(crate) async fn counted_poll_responses(
        &self,
        poll_id: Id,
    ) -> trc::Result<Vec<Loaded<PollResponse>>> {
        let ids = self
            .registry()
            .query::<Vec<Id>>(responses_between(poll_id, COUNTED))
            .await
            .caused_by(trc::location!())?;
        let mut responses = Vec::with_capacity(ids.len());
        for id in ids {
            if let Some(response) = self.load::<PollResponse>(id).await?
                && response.object.poll_id == poll_id
                && is_counted(response.object.status)
            {
                responses.push(response);
            }
        }
        Ok(responses)
    }

    pub(crate) async fn poll_responses(
        &self,
        poll_id: Id,
    ) -> trc::Result<Vec<Loaded<PollResponse>>> {
        let ids = self.poll_response_ids(poll_id).await?;
        let mut responses = Vec::with_capacity(ids.len());
        for id in ids {
            if let Some(response) = self.load::<PollResponse>(id).await?
                && response.object.poll_id == poll_id
            {
                responses.push(response);
            }
        }
        Ok(responses)
    }

    pub(crate) async fn poll_tz(&self, poll: &Poll) -> trc::Result<Tz> {
        match poll.time_zone {
            Some(time_zone) => Ok(time_zone.resolve_tz()),
            None => self
                .account_time_zone(poll.account_id.document_id())
                .await
                .caused_by(trc::location!())
                .map(ResolveTz::resolve_tz),
        }
    }

    pub(crate) fn edit_token(
        &self,
        poll_id: Id,
        response_id: Id,
        generation: u64,
    ) -> Option<String> {
        LinkToken::PollEdit(PollResponseClaim {
            poll_id: poll_id.id(),
            response_id: response_id.id(),
            generation,
        })
        .encode(self.core.groupware.scheduling.link_cipher.as_ref()?)
    }

    pub(crate) fn prefs_token(
        &self,
        poll_id: Id,
        response_id: Id,
        generation: u64,
    ) -> Option<String> {
        LinkToken::PollPrefs(PollResponseClaim {
            poll_id: poll_id.id(),
            response_id: response_id.id(),
            generation,
        })
        .encode(self.core.groupware.scheduling.link_cipher.as_ref()?)
    }

    pub(crate) fn participant_cap(&self, poll: &Poll) -> usize {
        let server = self.core.groupware.scheduling.poll.max_participants;
        poll.max_participants
            .and_then(|max| usize::try_from(max).ok())
            .map_or(server, |max| max.min(server))
    }

    pub(crate) fn poll_purge_at(&self, poll: &Poll, from: i64) -> Option<UTCDateTime> {
        let retention = match (
            poll.retention.map(|retention| retention.as_secs()),
            self.core.groupware.scheduling.hold_polls_for,
        ) {
            (Some(own), Some(server)) => own.min(server),
            (Some(own), None) => own,
            (None, Some(server)) => server,
            (None, None) => return None,
        };
        Some(UTCDateTime::from_timestamp(from.saturating_add(
            i64::try_from(retention).unwrap_or(i64::MAX),
        )))
    }
}

pub(crate) fn is_organizer(poll: &Poll, account_id: Option<u32>) -> bool {
    account_id.is_some_and(|account_id| {
        let account_id = Id::from(account_id);
        poll.account_id == account_id || poll.co_host_ids.contains(&account_id)
    })
}

pub(crate) const COUNTED: (PollResponseStatus, PollResponseStatus) =
    (PollResponseStatus::Invited, PollResponseStatus::Declined);
pub(crate) const UNANSWERED: (PollResponseStatus, PollResponseStatus) =
    (PollResponseStatus::Invited, PollResponseStatus::Opened);
const _: () = assert!(
    COUNTED.0 as u16 == 0
        && PollResponseStatus::Pending as u16 == COUNTED.1 as u16 + 1
        && PollResponseStatus::Pending as usize + 1 == <PollResponseStatus as EnumImpl>::COUNT
        && UNANSWERED.0 as u16 == 0
        && UNANSWERED.1 as u16 == 1
);

fn response_status_key(poll_id: Id, status: PollResponseStatus) -> Vec<u8> {
    composite_u64(poll_id.id(), u64::from(status.to_id())).to_vec()
}

fn pending_responses(poll_id: Id) -> RegistryQuery {
    RegistryQuery::new(ObjectType::PollResponse).equal(
        Property::PollResponseStatusByPoll,
        response_status_key(poll_id, PollResponseStatus::Pending),
    )
}

fn responses_between(
    poll_id: Id,
    (first, last): (PollResponseStatus, PollResponseStatus),
) -> RegistryQuery {
    RegistryQuery::new(ObjectType::PollResponse)
        .greater_than_or_equal(
            Property::PollResponseStatusByPoll,
            response_status_key(poll_id, first),
        )
        .less_than_or_equal(
            Property::PollResponseStatusByPoll,
            response_status_key(poll_id, last),
        )
}

pub(crate) fn is_counted(status: PollResponseStatus) -> bool {
    status != PollResponseStatus::Pending
}

pub(crate) fn voted_status(response: &PollResponse) -> Option<PollResponseStatus> {
    if !response.votes.is_empty() {
        Some(
            if response
                .votes
                .values()
                .all(|vote| vote.answer == PollAnswer::No)
            {
                PollResponseStatus::Declined
            } else {
                PollResponseStatus::Responded
            },
        )
    } else if response.availability.is_some() {
        Some(PollResponseStatus::Responded)
    } else {
        None
    }
}

pub(crate) fn has_answered(status: PollResponseStatus) -> bool {
    matches!(
        status,
        PollResponseStatus::Responded | PollResponseStatus::Declined
    )
}

pub(crate) fn push_activity(
    poll: &mut Poll,
    action: PollActivityAction,
    account_id: Option<u32>,
    note: Option<String>,
    now: i64,
) {
    let entries = &mut poll.activity.inner_mut().inner;
    if entries.len() >= MAX_ACTIVITY {
        entries.drain(..=entries.len() - MAX_ACTIVITY);
    }
    poll.activity.push(PollActivity {
        at: UTCDateTime::from_timestamp(now),
        account_id: account_id.map(Id::from),
        action,
        note,
    });
}

pub(crate) fn set_status(poll: &mut Poll, status: PollStatus, now: i64) {
    poll.status = status;
    match status {
        PollStatus::Open => {
            poll.close_reason = None;
            poll.closed_at = None;
        }
        PollStatus::Closed | PollStatus::Scheduled | PollStatus::Cancelled => {
            if poll.closed_at.is_none() {
                poll.closed_at = Some(UTCDateTime::from_timestamp(now));
            }
        }
        PollStatus::Archived => {}
    }
}

pub(crate) fn option_span(time: &PollOptionTime) -> (i64, u64) {
    match time {
        PollOptionTime::Slot(slot) => (slot.start.timestamp(), slot.duration.as_secs()),
        PollOptionTime::AllDay(date) => (i64::from(date.date.days()) * 86_400, 86_400),
    }
}

pub(crate) fn option_start(time: &PollOptionTime, tz: Tz) -> i64 {
    match time {
        PollOptionTime::Slot(slot) => slot.start.timestamp(),
        PollOptionTime::AllDay(date) => local_timestamp(tz, date.date.days(), 0)
            .unwrap_or_else(|| i64::from(date.date.days()) * 86_400),
    }
}

pub(crate) fn last_option_start(poll: &Poll, tz: Tz, max_range: u64) -> Option<i64> {
    match &poll.kind {
        PollKind::Times(times) => times
            .options
            .values()
            .map(|option| option_start(&option.when, tz))
            .max(),
        PollKind::Grid(grid) => grid::GridLayout::new(grid, max_range)?.last_start(tz),
    }
}

pub(crate) fn meeting_end(poll: &Poll, tz: Tz) -> Option<i64> {
    let outcome = poll.outcome.as_ref()?;
    let start = outcome.start?.timestamp();
    let duration = outcome.duration?.as_secs();
    if finalize::is_all_day(poll, outcome) {
        let day = i32::try_from(start.div_euclid(86_400)).ok()?;
        let days = i32::try_from(duration / 86_400).ok()?;
        local_timestamp(tz, day.checked_add(days)?, 0)
    } else {
        Some(start.saturating_add(i64::try_from(duration).ok()?))
    }
}
