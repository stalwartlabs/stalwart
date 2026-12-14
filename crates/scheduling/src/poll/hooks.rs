/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::PollRefusal;
use super::{
    finalize::{apply_choice, final_choice},
    grid::GridLayout,
    has_answered, is_counted, meeting_end,
    notify::{PollMail, StatusNotice},
    push_activity, set_status,
    tasks::conflict,
    vote::deadline_passed,
    voted_status,
};
use crate::{
    Scheduler,
    api::{ApiError, ApiResult},
    codes::CodeTarget,
    objects::{Loaded, Saved},
};
use registry::{
    schema::{
        enums::{
            PollActivityAction, PollAutoFinalize, PollCloseReason, PollResponseSource,
            PollResponseStatus, PollStatus, TaskPollAction,
        },
        prelude::{ObjectInner, ObjectType, Property},
        structs::{Poll, PollFinal, PollKind, PollResponse},
    },
    types::{EnumImpl, datetime::UTCDateTime, id::ObjectId},
};
use store::{
    rand::{RngExt, rng},
    registry::{
        RegistryFilterValue, RegistryQuery,
        write::{RegistryWrite, RegistryWriteResult},
    },
    write::now,
};
use trc::AddContext;
use types::id::Id;

pub(crate) type PollCheck = Result<(), PollFault>;

#[derive(Debug, Clone, Copy)]
pub(crate) struct PollFault {
    pub(crate) property: Property,
    pub(crate) description: &'static str,
    pub(crate) refusal: Option<PollRefusal>,
}

impl PollFault {
    fn invalid(property: Property, description: &'static str) -> Self {
        Self {
            property,
            description,
            refusal: None,
        }
    }

    fn refused(property: Property, description: &'static str, refusal: PollRefusal) -> Self {
        Self {
            property,
            description,
            refusal: Some(refusal),
        }
    }
}

const SAVE_ATTEMPTS: usize = 3;
pub(crate) const INVITE_LIMIT: &str = "Too many invitations sent; try again later";
pub(crate) const FINALIZING: &str = "The poll is still being finalized";
const REOPEN_DEADLINE: &str = "Move the deadline forward to reopen the poll";

impl Scheduler<'_> {
    pub(crate) async fn prepare_poll_change(
        &self,
        previous: Option<(Id, &Poll)>,
        poll: &mut Poll,
        actor: Option<u32>,
        now: i64,
    ) -> trc::Result<PollCheck> {
        let limits = &self.core.groupware.scheduling.poll;
        match &poll.kind {
            PollKind::Times(times) if times.options.is_empty() => {
                return Ok(Err(PollFault::invalid(
                    Property::Kind,
                    "At least one option is required",
                )));
            }
            PollKind::Times(times) if times.options.len() > limits.max_options => {
                return Ok(Err(PollFault::invalid(Property::Kind, "Too many options")));
            }
            PollKind::Grid(grid) if GridLayout::new(grid, limits.max_grid_range).is_none() => {
                return Ok(Err(PollFault::invalid(
                    Property::Kind,
                    "The grid is empty, too large or not aligned to its cell duration",
                )));
            }
            _ => {}
        }
        if poll.auto_finalize == PollAutoFinalize::AtDeadline && poll.deadline.is_none() {
            return Ok(Err(PollFault::invalid(
                Property::Deadline,
                "Finalizing at the deadline needs a deadline",
            )));
        }
        let Some((poll_id, old)) = previous else {
            if poll.outcome.is_some() {
                return Ok(Err(PollFault::invalid(
                    Property::Outcome,
                    "New polls cannot be finalized",
                )));
            }
            if poll.status != PollStatus::Open {
                return Ok(Err(PollFault::invalid(
                    Property::Status,
                    "New polls must be open",
                )));
            }
            poll.option_revision = 0;
            if let PollKind::Times(times) = &mut poll.kind {
                for option in times.options.values_mut() {
                    option.revision = 0;
                }
            }
            poll.close_reason = None;
            poll.closed_at = None;
            poll.purge_at = None;
            poll.remind = false;
            push_activity(poll, PollActivityAction::Created, actor, None, now);
            return Ok(Ok(()));
        };

        bump_revisions(old, poll, actor, now);
        let finalizing = old.outcome.is_none() && poll.outcome.is_some();
        if finalizing {
            if !matches!(old.status, PollStatus::Open | PollStatus::Closed)
                || (poll.status != PollStatus::Scheduled && poll.status != old.status)
            {
                return Ok(Err(PollFault::invalid(
                    Property::Outcome,
                    "This poll cannot be finalized",
                )));
            }
            let tz = self.poll_tz(poll).await?;
            let choice = match poll
                .outcome
                .as_ref()
                .map(|outcome| final_choice(poll, outcome, tz, limits.max_grid_range))
            {
                Some(Ok(choice)) => choice,
                Some(Err(reason)) => return Ok(Err(PollFault::invalid(Property::Outcome, reason))),
                None => {
                    return Ok(Err(PollFault::invalid(
                        Property::Outcome,
                        "Missing outcome",
                    )));
                }
            };
            if choice.begins(tz) <= now {
                return Ok(Err(PollFault::refused(
                    Property::Outcome,
                    "The chosen time has passed",
                    PollRefusal::ChoicePassed,
                )));
            }
            if poll.outcome.as_ref().is_some_and(|outcome| {
                outcome.invitee_ids.len() > limits.max_participants
                    || outcome.optional_invitee_ids.len() > limits.max_participants
            }) {
                return Ok(Err(PollFault::invalid(
                    Property::Outcome,
                    "Too many invitees",
                )));
            }
            if let Some(outcome) = poll.outcome.as_ref() {
                let extra = &outcome.extra_invitees;
                let refinalize = was_finalized(old);
                let count = if refinalize {
                    final_recipients(outcome)
                } else {
                    extra.len()
                };
                if (count > 0 || refinalize)
                    && !self
                        .charge_invitations(
                            poll.account_id,
                            count,
                            extra.iter().map(String::as_str),
                        )
                        .await?
                {
                    return Ok(Err(PollFault::refused(
                        Property::Outcome,
                        INVITE_LIMIT,
                        PollRefusal::InviteLimit,
                    )));
                }
            }
            if let Some(outcome) = poll.outcome.as_mut() {
                apply_choice(outcome, choice, false, now);
            }
            poll.close_reason = None;
            set_status(poll, PollStatus::Scheduled, now);
            push_activity(poll, PollActivityAction::Finalized, actor, None, now);
            poll.purge_at = meeting_end(poll, tz).and_then(|end| self.poll_purge_at(poll, end));
        } else if old.status == PollStatus::Scheduled && poll.status == PollStatus::Open {
            if old
                .outcome
                .as_ref()
                .is_some_and(|outcome| outcome.event_uid.is_none())
            {
                return Ok(Err(PollFault::refused(
                    Property::Status,
                    FINALIZING,
                    PollRefusal::Finalizing,
                )));
            }
            if poll.outcome.is_some() && poll.outcome != old.outcome {
                return Ok(Err(PollFault::refused(
                    Property::Outcome,
                    "Reopening the poll clears the outcome",
                    PollRefusal::OutcomeChanged,
                )));
            }
            if deadline_passed(poll, u64::try_from(now).unwrap_or_default()) {
                return Ok(Err(PollFault::refused(
                    Property::Deadline,
                    REOPEN_DEADLINE,
                    PollRefusal::DeadlinePassed,
                )));
            }
            if !self
                .charge_invitations(
                    poll.account_id,
                    old.outcome.as_ref().map_or(0, final_recipients),
                    std::iter::empty(),
                )
                .await?
            {
                return Ok(Err(PollFault::refused(
                    Property::Status,
                    INVITE_LIMIT,
                    PollRefusal::InviteLimit,
                )));
            }
            poll.outcome = None;
            set_status(poll, PollStatus::Open, now);
            push_activity(poll, PollActivityAction::Reopened, actor, None, now);
            poll.purge_at = None;
        } else if poll.outcome != old.outcome {
            return Ok(Err(PollFault::invalid(
                Property::Outcome,
                "The outcome cannot change once the poll is finalized",
            )));
        } else if poll.status != old.status {
            let action = match (old.status, poll.status) {
                (PollStatus::Open, PollStatus::Closed) => {
                    poll.close_reason = Some(PollCloseReason::Manual);
                    PollActivityAction::Closed
                }
                (PollStatus::Closed, PollStatus::Open) => {
                    if deadline_passed(poll, u64::try_from(now).unwrap_or_default()) {
                        return Ok(Err(PollFault::refused(
                            Property::Deadline,
                            REOPEN_DEADLINE,
                            PollRefusal::DeadlinePassed,
                        )));
                    }
                    PollActivityAction::Reopened
                }
                (
                    PollStatus::Open | PollStatus::Closed | PollStatus::Scheduled,
                    PollStatus::Cancelled,
                ) => PollActivityAction::Cancelled,
                _ => {
                    return Ok(Err(PollFault::invalid(
                        Property::Status,
                        "Invalid poll status transition",
                    )));
                }
            };
            set_status(poll, poll.status, now);
            push_activity(poll, action, actor, None, now);
            poll.purge_at = match poll.status {
                PollStatus::Open => None,
                _ => self.poll_purge_at(poll, now),
            };
        } else {
            poll.close_reason = old.close_reason;
            poll.closed_at = old.closed_at;
            poll.purge_at = old.purge_at;
        }
        if poll.remind {
            if poll.status != PollStatus::Open {
                return Ok(Err(PollFault::refused(
                    Property::Remind,
                    "Only open polls send reminders",
                    PollRefusal::NotOpen,
                )));
            }
            poll.remind = false;
            match self.remind_participants(poll_id, poll, None).await? {
                Reminded::Sent(sent) => push_activity(
                    poll,
                    PollActivityAction::Reminded,
                    actor,
                    Some(sent.to_string()),
                    now,
                ),
                Reminded::Skipped(skip) => {
                    return Ok(Err(PollFault::refused(
                        Property::Remind,
                        skip.description(),
                        skip.refusal(),
                    )));
                }
            }
        }
        Ok(Ok(()))
    }

    pub(crate) async fn charge_invitations<'x>(
        &self,
        owner: Id,
        count: usize,
        emails: impl Iterator<Item = &'x str>,
    ) -> trc::Result<bool> {
        let charged = match self.guard_invitations(owner.document_id(), count).await {
            Ok(()) => true,
            Err(ApiError::Server(err)) => return Err(err),
            Err(_) => false,
        };
        if charged {
            for email in emails {
                match self.guard_address(email).await {
                    Ok(()) => {}
                    Err(ApiError::Server(err)) => return Err(err),
                    Err(_) => return Ok(false),
                }
            }
        }
        Ok(charged)
    }

    async fn charge_sent(&self, owner: Id, count: usize) {
        if count > 0
            && let Err(ApiError::Server(err)) =
                self.guard_invitations(owner.document_id(), count).await
        {
            trc::error!(err.caused_by(trc::location!()));
        }
    }

    pub(crate) async fn after_poll_create(&self, id: Id, poll: &Poll) {
        trc::event!(
            Scheduling(trc::SchedulingEvent::PollCreated),
            AccountId = poll.account_id.document_id(),
            Id = id.id(),
        );
        self.schedule_poll_tasks(id, None, poll).await;
    }

    pub(crate) async fn after_poll_update(&self, id: Id, old: &Poll, new: &Poll) {
        if old.status != new.status {
            if new.status != PollStatus::Scheduled {
                trc::event!(
                    Scheduling(trc::SchedulingEvent::PollChanged),
                    AccountId = new.account_id.document_id(),
                    Id = id.id(),
                    Details = new.status.as_str(),
                );
            }
            match new.status {
                PollStatus::Closed => {
                    if old.tentative_holds || new.tentative_holds {
                        self.schedule_hold_sync(id, new).await;
                    }
                    match new.close_reason {
                        Some(PollCloseReason::Manual) if new.status_message.is_some() => {
                            self.notify_closed_participants(id, new).await;
                        }
                        Some(PollCloseReason::Deadline | PollCloseReason::Past) => {
                            self.notify_organizers_closed(id, new).await;
                        }
                        _ => {}
                    }
                }
                PollStatus::Cancelled => {
                    if old.tentative_holds || new.tentative_holds {
                        self.schedule_hold_sync(id, new).await;
                    }
                    self.cancel_poll_effects(id, old, new).await;
                }
                PollStatus::Scheduled => {
                    self.finalize_saved(id, old).await;
                }
                PollStatus::Open if old.status == PollStatus::Scheduled => {
                    self.reopen_poll_effects(id, old, new).await;
                }
                PollStatus::Open | PollStatus::Archived => {}
            }
        }
        if new.status == PollStatus::Open {
            self.schedule_poll_tasks(id, Some(old), new).await;
            if (new.tentative_holds
                && (new.option_revision != old.option_revision
                    || old.status != new.status
                    || !old.tentative_holds))
                || (old.tentative_holds && !new.tentative_holds)
            {
                self.schedule_hold_sync(id, new).await;
            }
        }
    }

    async fn finalize_saved(&self, id: Id, old: &Poll) {
        if let Err(err) = self.finalize_saved_inner(id, old).await {
            trc::error!(err.id(id.id()).caused_by(trc::location!()));
        }
    }

    async fn finalize_saved_inner(&self, id: Id, old: &Poll) -> trc::Result<()> {
        let Some(poll) = self.load_fresh::<Poll>(id).await? else {
            return Ok(());
        };
        if poll.object.status != PollStatus::Scheduled
            || poll
                .object
                .outcome
                .as_ref()
                .is_none_or(|outcome| outcome.event_uid.is_some())
        {
            return Ok(());
        }
        let Some(mail) = self.poll_mail(&poll.object).await? else {
            return Box::pin(self.revert_finalize(poll, old)).await;
        };
        let responses = self.poll_responses(id).await?;
        let mut updated = poll.object.clone();
        let sent = match Box::pin(self.write_final_event(id, &mut updated, &responses, &mail)).await
        {
            Ok(Some(sent)) => {
                trc::event!(
                    Scheduling(trc::SchedulingEvent::PollFinalized),
                    AccountId = updated.account_id.document_id(),
                    Id = id.id(),
                );
                sent
            }
            Ok(None) => return Box::pin(self.revert_finalize(poll, old)).await,
            Err(err) => {
                trc::error!(err.id(id.id()).caused_by(trc::location!()));
                return Box::pin(self.revert_finalize(poll, old)).await;
            }
        };
        if was_finalized(old) {
            let precharged = updated
                .outcome
                .as_ref()
                .is_some_and(|outcome| !outcome.automatic);
            let count = if precharged {
                sent.notices
            } else {
                sent.requests + sent.notices
            };
            self.charge_sent(updated.account_id, count).await;
        }
        if old.tentative_holds || updated.tentative_holds {
            self.schedule_hold_sync(id, &updated).await;
        }
        if let Some(end) = meeting_end(&updated, mail.tz) {
            self.schedule_poll_task(id, &updated, TaskPollAction::Archive, end)
                .await;
        }
        Box::pin(self.save_final_refs(poll, updated, &responses, &mail)).await
    }

    async fn save_final_refs(
        &self,
        current: Loaded<Poll>,
        updated: Poll,
        responses: &[Loaded<PollResponse>],
        mail: &PollMail,
    ) -> trc::Result<()> {
        let id = current.id;
        let Some(refs) = updated.outcome.clone() else {
            return Ok(());
        };
        let mut attempt = (current, updated);
        for _ in 0..SAVE_ATTEMPTS {
            let (current, next) = attempt;
            match self.save(current, next).await {
                Ok(written) if matches!(written.saved, Saved::Done) => return Ok(()),
                Ok(_) => {}
                Err(err) => {
                    if let Some(room) = &refs.conference {
                        self.discard_room(room).await;
                    }
                    return Err(err);
                }
            }
            let Some(fresh) = self.load_fresh::<Poll>(id).await? else {
                if let Some(room) = &refs.conference {
                    self.discard_room(room).await;
                }
                return Ok(());
            };
            let mut next = fresh.object.clone();
            match next.outcome.as_mut() {
                Some(outcome)
                    if next.status == PollStatus::Scheduled
                        && outcome.finalized_at == refs.finalized_at =>
                {
                    outcome.calendar_id = refs.calendar_id;
                    outcome.event_id = refs.event_id;
                    outcome.event_uid = refs.event_uid.clone();
                    outcome.conference = refs.conference.clone();
                }
                _ => {
                    let notice = match next.status {
                        PollStatus::Open => StatusNotice::Reopened,
                        _ => StatusNotice::Cancelled,
                    };
                    if let Some(room) = &refs.conference {
                        self.discard_room(room).await;
                    }
                    next.outcome = Some(refs);
                    self.cancel_final_event(
                        id,
                        &next,
                        responses,
                        mail,
                        notice,
                        next.status_message.as_deref(),
                    )
                    .await?;
                    return Ok(());
                }
            }
            attempt = (fresh, next);
        }
        if let Some(room) = &refs.conference {
            self.discard_room(room).await;
        }
        Err(conflict(id).details("Meeting event written but the poll could not record it"))
    }

    async fn revert_finalize(&self, current: Loaded<Poll>, old: &Poll) -> trc::Result<()> {
        trc::event!(
            Scheduling(trc::SchedulingEvent::RequestRefused),
            AccountId = current.object.account_id.document_id(),
            Id = current.id.id(),
            Details = "Poll finalize reverted because the meeting event could not be written",
        );
        let id = current.id;
        let finalized_at = current
            .object
            .outcome
            .as_ref()
            .and_then(|outcome| outcome.finalized_at);
        let now = now() as i64;
        let mut current = current;
        for _ in 0..SAVE_ATTEMPTS {
            let mut reverted = current.object.clone();
            reverted.outcome = None;
            reverted.status = old.status;
            reverted.close_reason = old.close_reason;
            reverted.closed_at = old.closed_at;
            reverted.purge_at = old.purge_at;
            if old.status == PollStatus::Open
                && deadline_passed(old, u64::try_from(now).unwrap_or_default())
            {
                set_status(&mut reverted, PollStatus::Closed, now);
                reverted.close_reason = Some(PollCloseReason::Deadline);
                reverted.purge_at = self.poll_purge_at(&reverted, now);
            }
            let written = self.save(current, reverted).await?;
            if let Saved::Done = written.saved {
                let reverted = written.new;
                if old.tentative_holds || reverted.tentative_holds {
                    self.schedule_hold_sync(id, &reverted).await;
                }
                match reverted.status {
                    PollStatus::Open => self.schedule_poll_tasks(id, None, &reverted).await,
                    PollStatus::Closed if old.status == PollStatus::Open => {
                        self.notify_organizers_closed(id, &reverted).await;
                    }
                    _ => {}
                }
                return Ok(());
            }
            match self.load_fresh::<Poll>(id).await? {
                Some(fresh)
                    if fresh.object.status == PollStatus::Scheduled
                        && fresh.object.outcome.as_ref().is_some_and(|outcome| {
                            outcome.finalized_at == finalized_at && outcome.event_uid.is_none()
                        }) =>
                {
                    current = fresh;
                }
                _ => return Ok(()),
            }
        }
        Err(conflict(id).details("Poll finalize could not be reverted"))
    }

    async fn notify_closed_participants(&self, id: Id, poll: &Poll) {
        let result = async {
            let Some(mail) = self.poll_mail(poll).await? else {
                return Ok(());
            };
            let responses = self.poll_responses(id).await?;
            self.notify_poll_status(id, poll, &mail, StatusNotice::Closed, &responses, &[])
                .await
                .map(|_| ())
        }
        .await;
        if let Err(err) = result {
            trc::error!(err.id(id.id()).caused_by(trc::location!()));
        }
    }

    async fn reopen_poll_effects(&self, id: Id, old: &Poll, new: &Poll) {
        let result = async {
            let Some(mail) = self.poll_mail(new).await? else {
                return Ok(());
            };
            let responses = self.poll_responses(id).await?;
            let notified = self
                .cancel_final_event(
                    id,
                    old,
                    &responses,
                    &mail,
                    StatusNotice::Reopened,
                    new.status_message.as_deref(),
                )
                .await?;
            let sent = self
                .notify_poll_status(
                    id,
                    new,
                    &mail,
                    StatusNotice::Reopened,
                    &responses,
                    &notified,
                )
                .await?;
            self.charge_sent(new.account_id, sent).await;
            trc::Result::Ok(())
        }
        .await;
        if let Err(err) = result {
            trc::error!(err.id(id.id()).caused_by(trc::location!()));
        }
    }

    async fn cancel_poll_effects(&self, id: Id, old: &Poll, new: &Poll) {
        let result = async {
            let Some(mail) = self.poll_mail(new).await? else {
                return Ok(());
            };
            let responses = self.poll_responses(id).await?;
            let notified = match old.status {
                PollStatus::Scheduled => {
                    self.cancel_final_event(
                        id,
                        new,
                        &responses,
                        &mail,
                        StatusNotice::Cancelled,
                        new.status_message.as_deref(),
                    )
                    .await?
                }
                _ => Vec::new(),
            };
            self.notify_poll_status(
                id,
                new,
                &mail,
                StatusNotice::Cancelled,
                &responses,
                &notified,
            )
            .await
            .map(|_| ())
        }
        .await;
        if let Err(err) = result {
            trc::error!(err.id(id.id()).caused_by(trc::location!()));
        }
    }

    pub(crate) async fn remind_participants(
        &self,
        poll_id: Id,
        poll: &Poll,
        mut only: Option<Vec<Id>>,
    ) -> trc::Result<Reminded> {
        if let Some(ids) = &mut only {
            ids.sort_unstable();
        }
        let Some(mail) = self.poll_mail(poll).await? else {
            return Ok(Reminded::Skipped(RemindSkip::NoMail));
        };
        let mut sent = 0;
        let mut too_soon = false;
        for response in self.poll_responses(poll_id).await? {
            if only
                .as_ref()
                .is_some_and(|ids| ids.binary_search(&response.id).is_err())
                || !response.object.wants_reminders
                || has_answered(response.object.status)
                || !is_counted(response.object.status)
            {
                continue;
            }
            if self.recently_contacted(response.id).await? {
                too_soon = true;
                continue;
            }
            if !self
                .send_poll_reminder(poll_id, poll, &mail, response.id, &response.object)
                .await?
            {
                continue;
            }
            sent += 1;
            let mut updated = response.object.clone();
            updated.reminders_sent = updated.reminders_sent.saturating_add(1);
            self.save(response, updated).await?;
        }
        Ok(match sent {
            0 if too_soon => Reminded::Skipped(RemindSkip::TooSoon),
            0 => Reminded::Skipped(RemindSkip::AllAnswered),
            sent => Reminded::Sent(sent),
        })
    }

    pub(crate) async fn delete_response(&self, id: Id) -> trc::Result<()> {
        let object_id = ObjectId::new(ObjectType::PollResponse, id);
        let Some(object) = self.registry().get(object_id).await? else {
            return Ok(());
        };
        if let ObjectInner::PollResponse(response) = &object.inner {
            self.drop_holds(response).await;
        }
        self.registry()
            .write(RegistryWrite::delete_object(object_id, &object))
            .await
            .caused_by(trc::location!())?;
        self.clear_code(CodeTarget::PollResponse(id)).await;
        Ok(())
    }

    pub(crate) async fn delete_poll_responses(&self, poll_id: Id) -> trc::Result<()> {
        for id in self.poll_response_ids(poll_id).await? {
            self.delete_response(id).await?;
        }
        Ok(())
    }

    pub(crate) async fn delete_poll(&self, poll_id: Id) -> ApiResult<()> {
        let object_id = ObjectId::new(ObjectType::Poll, poll_id);
        let Some(object) = self.registry().get(object_id).await? else {
            return Err(ApiError::NotAvailable);
        };
        if let ObjectInner::Poll(poll) = &object.inner
            && poll.status == PollStatus::Scheduled
        {
            return Err(ApiError::Closed {
                reason: None,
                status: Some(poll.status.as_str()),
            });
        }
        let deleted = matches!(
            self.registry()
                .write(RegistryWrite::Delete {
                    object_id,
                    object: Some(&object),
                    allowed_orphan_types: &[ObjectType::PollResponse],
                })
                .await
                .caused_by(trc::location!())?,
            RegistryWriteResult::Success(_)
        );
        if !deleted {
            return Err(ApiError::NotAvailable);
        }
        if let ObjectInner::Poll(poll) = &object.inner {
            trc::event!(
                Scheduling(trc::SchedulingEvent::PollChanged),
                AccountId = poll.account_id.document_id(),
                Id = poll_id.id(),
                Details = "deleted",
            );
        }
        self.delete_poll_responses(poll_id).await?;
        Ok(())
    }

    pub(crate) async fn prepare_response_create(
        &self,
        poll: &Poll,
        response: &mut PollResponse,
    ) -> trc::Result<ResponseCheck> {
        if response.email.is_none() && response.principal_id.is_none() {
            return Ok(ResponseCheck::Invalid(
                Property::Email,
                "An email address or an account is required",
            ));
        }
        if poll.status != PollStatus::Open {
            return Ok(ResponseCheck::Invalid(
                Property::PollId,
                "Participants can only be added to open polls",
            ));
        }
        if !self.can_invite(response.poll_id, 1).await?
            || !self
                .charge_invitations(poll.account_id, 1, response.email.as_deref().into_iter())
                .await?
        {
            return Ok(ResponseCheck::OverQuota);
        }
        response.source = PollResponseSource::Invited;
        response.generation = rng().random::<u64>() >> 1;
        response.held_events = Default::default();
        response.invited_at = None;
        response.opened_at = None;
        match voted_status(response) {
            Some(status) => {
                let now = UTCDateTime::now();
                response.status = status;
                response.responded_at = Some(now);
                response.updated_at = Some(now);
            }
            None => {
                response.status = PollResponseStatus::Invited;
                response.responded_at = None;
                response.updated_at = None;
            }
        }
        response.verified_at = None;
        response.reminders_sent = 0;
        response.url = None;
        Ok(ResponseCheck::Ok)
    }

    pub(crate) async fn find_response(
        &self,
        poll_id: Id,
        property: Property,
        value: impl Into<RegistryFilterValue>,
        except: Option<Id>,
    ) -> trc::Result<Option<Id>> {
        Ok(self
            .registry()
            .query::<Vec<Id>>(
                RegistryQuery::new(ObjectType::PollResponse)
                    .equal(property, value)
                    .equal(Property::PollId, poll_id.id()),
            )
            .await
            .caused_by(trc::location!())?
            .into_iter()
            .find(|id| Some(*id) != except))
    }

    pub(crate) async fn existing_invitee(
        &self,
        response: &PollResponse,
        except: Option<Id>,
    ) -> trc::Result<Option<(Property, Id)>> {
        if let Some(principal_id) = response.principal_id
            && let Some(id) = self
                .find_response(
                    response.poll_id,
                    Property::PrincipalId,
                    principal_id.id(),
                    except,
                )
                .await?
        {
            return Ok(Some((Property::PrincipalId, id)));
        }
        if let Some(email) = response.email.as_deref()
            && let Some(id) = self
                .find_response(response.poll_id, Property::Email, email, except)
                .await?
        {
            return Ok(Some((Property::Email, id)));
        }
        Ok(None)
    }

    pub(crate) async fn can_invite(&self, poll_id: Id, count: usize) -> trc::Result<bool> {
        let cap = self.core.groupware.scheduling.poll.max_invitations_per_poll;
        let ids = self.poll_response_ids(poll_id).await?;
        if ids.len().saturating_add(count) <= cap {
            return Ok(true);
        }
        let mut invited = count;
        for id in ids {
            if self
                .load::<PollResponse>(id)
                .await?
                .is_some_and(|response| response.object.source == PollResponseSource::Invited)
            {
                invited += 1;
                if invited > cap {
                    return Ok(false);
                }
            }
        }
        Ok(invited <= cap)
    }

    pub(crate) async fn after_response_create(&self, id: Id, response: &PollResponse) {
        let answered = is_answered(response.status);
        if response.source != PollResponseSource::Invited && !answered {
            return;
        }
        let result = async {
            let Some(poll) = self.load::<Poll>(response.poll_id).await? else {
                return Ok(());
            };
            if poll.object.status != PollStatus::Open {
                return Ok(());
            }
            if answered {
                self.consensus_after_answer(&poll).await;
            }
            if response.source != PollResponseSource::Invited {
                return Ok(());
            }
            let Some(mail) = self.poll_mail(&poll.object).await? else {
                return Ok(());
            };
            if self
                .send_poll_invitation(poll.id, &poll.object, &mail, id, response)
                .await?
            {
                self.mark_invited(id).await?;
            }
            trc::Result::Ok(())
        }
        .await;
        if let Err(err) = result {
            trc::error!(err.id(id.id()).caused_by(trc::location!()));
        }
    }

    pub(crate) async fn mark_invited(&self, id: Id) -> trc::Result<()> {
        let now = UTCDateTime::from_timestamp(now() as i64);
        for _ in 0..SAVE_ATTEMPTS {
            let Some(current) = self.load_fresh::<PollResponse>(id).await? else {
                return Ok(());
            };
            let mut updated = current.object.clone();
            updated.invited_at = Some(now);
            if let Saved::Done = self.save(current, updated).await?.saved {
                return Ok(());
            }
        }
        Ok(())
    }

    pub(crate) async fn after_response_update(&self, old: &PollResponse, new: &PollResponse) {
        let moved = old.principal_id != new.principal_id;
        if moved {
            self.drop_holds(old).await;
        }
        let sync_holds = !moved
            && (old.holds || new.holds || !old.held_events.is_empty())
            && (old.holds != new.holds || old.votes != new.votes || old.status != new.status);
        let answered = !is_answered(old.status) && is_answered(new.status);
        if !sync_holds && !answered {
            return;
        }
        match self.load::<Poll>(new.poll_id).await {
            Ok(Some(poll)) => {
                if sync_holds {
                    self.schedule_hold_sync(poll.id, &poll.object).await;
                }
                if answered {
                    self.consensus_after_answer(&poll).await;
                }
            }
            Ok(None) => {}
            Err(err) => {
                trc::error!(err.id(new.poll_id.id()).caused_by(trc::location!()));
            }
        }
    }

    async fn consensus_after_answer(&self, poll: &Loaded<Poll>) {
        if poll.object.status == PollStatus::Open
            && poll.object.auto_finalize == PollAutoFinalize::AllResponded
        {
            self.check_consensus(poll, now()).await;
        }
    }

    pub(crate) async fn after_response_destroy(&self, id: Id, response: &PollResponse) {
        self.drop_holds(response).await;
        self.clear_code(CodeTarget::PollResponse(id)).await;
        if let Err(err) = self.drop_response_comments(response.poll_id, id).await {
            trc::error!(err.id(id.id()).caused_by(trc::location!()));
        }
    }

    async fn drop_response_comments(&self, poll_id: Id, response_id: Id) -> trc::Result<()> {
        for _ in 0..SAVE_ATTEMPTS {
            let Some(poll) = self.load_fresh::<Poll>(poll_id).await? else {
                return Ok(());
            };
            if !poll
                .object
                .comments
                .values()
                .any(|comment| comment.response_id == Some(response_id))
            {
                return Ok(());
            }
            let mut updated = poll.object.clone();
            updated
                .comments
                .inner_mut()
                .inner
                .retain(|entry| entry.value.response_id != Some(response_id));
            if let Saved::Done = self.save(poll, updated).await?.saved {
                return Ok(());
            }
        }
        Err(conflict(poll_id))
    }
}

fn is_answered(status: PollResponseStatus) -> bool {
    matches!(
        status,
        PollResponseStatus::Responded | PollResponseStatus::Declined
    )
}

#[derive(Clone, Copy)]
pub(crate) enum Reminded {
    Sent(usize),
    Skipped(RemindSkip),
}

#[derive(Clone, Copy)]
pub(crate) enum RemindSkip {
    TooSoon,
    AllAnswered,
    NoMail,
}

impl RemindSkip {
    pub(crate) fn reason(self) -> Option<&'static str> {
        match self {
            RemindSkip::TooSoon => Some("tooSoon"),
            RemindSkip::AllAnswered => Some("allAnswered"),
            RemindSkip::NoMail => None,
        }
    }

    fn refusal(self) -> PollRefusal {
        match self {
            RemindSkip::TooSoon => PollRefusal::TooSoon,
            RemindSkip::AllAnswered => PollRefusal::AllAnswered,
            RemindSkip::NoMail => PollRefusal::NoMail,
        }
    }

    fn description(self) -> &'static str {
        match self {
            RemindSkip::TooSoon => {
                "Nobody needs a reminder: participants were invited or reminded less than an hour ago"
            }
            RemindSkip::AllAnswered => "Nobody needs a reminder: everyone has answered",
            RemindSkip::NoMail => "Poll emails cannot be sent for this domain",
        }
    }
}

pub(crate) enum ResponseCheck {
    Ok,
    Invalid(Property, &'static str),
    OverQuota,
}

fn was_finalized(poll: &Poll) -> bool {
    poll.activity
        .values()
        .any(|entry| entry.action == PollActivityAction::Finalized)
}

fn final_recipients(outcome: &PollFinal) -> usize {
    outcome
        .invitee_ids
        .len()
        .saturating_add(outcome.optional_invitee_ids.len())
        .saturating_add(outcome.extra_invitees.len())
}

fn bump_revisions(old: &Poll, poll: &mut Poll, actor: Option<u32>, now: i64) {
    let next = old.option_revision.saturating_add(1);
    let mut changes: Vec<(PollActivityAction, Option<String>)> = Vec::new();
    match (&old.kind, &mut poll.kind) {
        (PollKind::Times(previous), PollKind::Times(current)) => {
            for (key, option) in current.options.iter_mut() {
                match previous.options.get(key.as_str()) {
                    Some(before) if before.when == option.when => {
                        option.revision = before.revision;
                    }
                    Some(_) => {
                        option.revision = next;
                        changes.push((PollActivityAction::OptionChanged, Some(key.clone())));
                    }
                    None => {
                        option.revision = next;
                        changes.push((PollActivityAction::OptionAdded, Some(key.clone())));
                    }
                }
            }
            changes.extend(
                previous
                    .options
                    .keys()
                    .filter(|key| current.options.get(key.as_str()).is_none())
                    .map(|key| (PollActivityAction::OptionRemoved, Some(key.clone()))),
            );
        }
        (PollKind::Grid(previous), PollKind::Grid(current)) => {
            if previous != current {
                changes.push((PollActivityAction::OptionChanged, None));
            }
        }
        (_, current) => {
            if let PollKind::Times(times) = current {
                for option in times.options.values_mut() {
                    option.revision = next;
                }
            }
            changes.push((PollActivityAction::SettingsChanged, None));
        }
    }
    poll.option_revision = if changes.is_empty() {
        old.option_revision
    } else {
        next
    };
    for (action, note) in changes {
        push_activity(poll, action, actor, note, now);
    }
}
