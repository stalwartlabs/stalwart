/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::{
    UNANSWERED,
    finalize::{Choice, apply_choice, vote_answer},
    has_answered, is_counted, last_option_start, meeting_end,
    notify::notifies_each_vote,
    option_span, option_start, push_activity, set_status,
};
use crate::{
    Scheduler,
    objects::{Loaded, Saved},
    tasks::TaskOutcome,
};
use calcard::common::timezone::Tz;
use registry::{
    schema::{
        enums::{
            PollActivityAction, PollAnswer, PollAutoFinalize, PollCloseReason, PollResponseStatus,
            PollStatus, TaskPollAction,
        },
        structs::{
            Poll, PollFinal, PollKind, PollOptionTime, PollResponse, Task, TaskPollMessage,
            TaskStatus,
        },
    },
    types::{datetime::UTCDateTime, map::Map},
};
use store::write::{BatchBuilder, now};
use trc::AddContext;
use types::id::Id;

const EARLY_SLACK: i64 = 1;

impl Scheduler<'_> {
    pub(crate) async fn run_poll_task(&self, task: &TaskPollMessage) -> trc::Result<TaskOutcome> {
        if task.action == TaskPollAction::VoteNotice {
            return self.run_vote_notice(task.document_id).await;
        }
        let Some(poll) = self.load_fresh::<Poll>(task.document_id).await? else {
            return Ok(TaskOutcome::Obsolete("Poll no longer exists"));
        };
        let now = now() as i64;
        match task.action {
            TaskPollAction::Reminder => self.run_poll_reminder(poll, now).await,
            TaskPollAction::Digest => {
                let since = task
                    .status
                    .created_at()
                    .timestamp()
                    .saturating_sub(EARLY_SLACK);
                self.send_poll_digest(poll.id, &poll.object, since).await?;
                Ok(TaskOutcome::Done(Vec::new()))
            }
            TaskPollAction::Deadline => self.run_poll_deadline(poll, now).await,
            TaskPollAction::AutoClose => self.run_poll_auto_close(poll, now).await,
            TaskPollAction::Archive => self.run_poll_archive(poll, now).await,
            TaskPollAction::RemoveHolds => {
                if poll.object.status == PollStatus::Open && poll.object.tentative_holds {
                    self.reconcile_poll_holds(poll.id, &poll.object).await?;
                } else {
                    self.remove_poll_holds(poll.id).await?;
                }
                Ok(TaskOutcome::Done(Vec::new()))
            }
            TaskPollAction::PendingVoteExpiry => self.expire_pending_votes(&poll, now).await,
            TaskPollAction::VoteNotice => {
                Ok(TaskOutcome::Obsolete("Vote notices target a response"))
            }
        }
    }

    async fn run_vote_notice(&self, response_id: Id) -> trc::Result<TaskOutcome> {
        let Some(response) = self.load::<PollResponse>(response_id).await? else {
            return Ok(TaskOutcome::Obsolete("Response no longer exists"));
        };
        if !has_answered(response.object.status) {
            return Ok(TaskOutcome::Obsolete("Response is no longer answered"));
        }
        let Some(poll) = self.load_fresh::<Poll>(response.object.poll_id).await? else {
            return Ok(TaskOutcome::Obsolete("Poll no longer exists"));
        };
        if !notifies_each_vote(&poll.object, &response.object) {
            return Ok(TaskOutcome::Obsolete("Poll no longer notifies each vote"));
        }
        self.send_vote_notice(poll.id, &poll.object, &response.object)
            .await?;
        Ok(TaskOutcome::Done(Vec::new()))
    }

    async fn run_poll_reminder(&self, poll: Loaded<Poll>, now: i64) -> trc::Result<TaskOutcome> {
        let object = &poll.object;
        let (PollStatus::Open, Some(deadline), Some(before)) =
            (object.status, object.deadline, object.reminder_before)
        else {
            return Ok(TaskOutcome::Obsolete("Poll has no pending reminder"));
        };
        let deadline = deadline.timestamp();
        if deadline <= now {
            return Ok(TaskOutcome::Obsolete("Poll deadline passed"));
        }
        let due = deadline.saturating_sub(i64::try_from(before.as_secs()).unwrap_or(i64::MAX));
        if due > now + EARLY_SLACK {
            return Ok(TaskOutcome::Done(vec![poll_task(
                TaskPollAction::Reminder,
                poll.id,
                object,
                due,
            )]));
        }
        self.remind_participants(poll.id, object, None).await?;
        Ok(TaskOutcome::Done(Vec::new()))
    }

    async fn run_poll_deadline(&self, poll: Loaded<Poll>, now: i64) -> trc::Result<TaskOutcome> {
        if poll.object.status != PollStatus::Open {
            return Ok(TaskOutcome::Obsolete("Poll is not open"));
        }
        let responses = self.poll_responses(poll.id).await?;
        let tz = self.poll_tz(&poll.object).await?;
        if poll.object.auto_finalize == PollAutoFinalize::AllResponded
            && all_answered(&responses)
            && let Some(key) = consensus_option(&poll.object, &responses, now, tz)
        {
            Box::pin(self.auto_finalize(poll, &responses, key, PollCloseReason::Consensus, now))
                .await?;
            return Ok(TaskOutcome::Done(Vec::new()));
        }
        let Some(deadline) = poll.object.deadline.map(|deadline| deadline.timestamp()) else {
            return Ok(TaskOutcome::Done(Vec::new()));
        };
        if deadline > now + EARLY_SLACK {
            return Ok(TaskOutcome::Done(vec![poll_task(
                TaskPollAction::Deadline,
                poll.id,
                &poll.object,
                deadline,
            )]));
        }
        if poll.object.auto_finalize == PollAutoFinalize::AtDeadline
            && let Some(key) = best_option(&poll.object, &responses, now, tz)
        {
            Box::pin(self.auto_finalize(poll, &responses, key, PollCloseReason::Deadline, now))
                .await?;
        } else {
            Box::pin(self.auto_close(poll, PollCloseReason::Deadline, now)).await?;
        }
        Ok(TaskOutcome::Done(Vec::new()))
    }

    async fn run_poll_auto_close(&self, poll: Loaded<Poll>, now: i64) -> trc::Result<TaskOutcome> {
        if poll.object.status != PollStatus::Open || !poll.object.auto_close_past {
            return Ok(TaskOutcome::Obsolete("Poll is not open"));
        }
        let tz = self.poll_tz(&poll.object).await?;
        let Some(last) = last_option_start(
            &poll.object,
            tz,
            self.core.groupware.scheduling.poll.max_grid_range,
        ) else {
            return Ok(TaskOutcome::Obsolete("Poll has no options"));
        };
        if last > now + EARLY_SLACK {
            return Ok(TaskOutcome::Done(vec![poll_task(
                TaskPollAction::AutoClose,
                poll.id,
                &poll.object,
                last,
            )]));
        }
        Box::pin(self.auto_close(poll, PollCloseReason::Past, now)).await?;
        Ok(TaskOutcome::Done(Vec::new()))
    }

    async fn run_poll_archive(&self, poll: Loaded<Poll>, now: i64) -> trc::Result<TaskOutcome> {
        if poll.object.status != PollStatus::Scheduled {
            return Ok(TaskOutcome::Obsolete("Poll is not scheduled"));
        }
        let tz = self.poll_tz(&poll.object).await?;
        let Some(end) = meeting_end(&poll.object, tz) else {
            return Ok(TaskOutcome::Obsolete("Poll has no meeting time"));
        };
        if end > now + EARLY_SLACK {
            return Ok(TaskOutcome::Done(vec![poll_task(
                TaskPollAction::Archive,
                poll.id,
                &poll.object,
                end,
            )]));
        }
        let mut updated = poll.object.clone();
        updated.status = PollStatus::Archived;
        let id = poll.id;
        match self.save(poll, updated).await?.saved {
            Saved::Done => Ok(TaskOutcome::Done(Vec::new())),
            Saved::Conflict => Err(conflict(id)),
        }
    }

    async fn auto_close(
        &self,
        poll: Loaded<Poll>,
        reason: PollCloseReason,
        now: i64,
    ) -> trc::Result<()> {
        let id = poll.id;
        let mut updated = poll.object.clone();
        set_status(&mut updated, PollStatus::Closed, now);
        updated.close_reason = Some(reason);
        push_activity(&mut updated, PollActivityAction::Closed, None, None, now);
        updated.purge_at = self.poll_purge_at(&updated, now);
        let written = self.save(poll, updated).await?;
        match written.saved {
            Saved::Done => {
                self.after_poll_update(id, &written.old, &written.new).await;
                Ok(())
            }
            Saved::Conflict => Err(conflict(id)),
        }
    }

    async fn auto_finalize(
        &self,
        poll: Loaded<Poll>,
        responses: &[Loaded<PollResponse>],
        key: String,
        reason: PollCloseReason,
        now: i64,
    ) -> trc::Result<()> {
        let id = poll.id;
        let mut updated = poll.object.clone();
        let mut outcome = PollFinal {
            option: Some(key),
            preset_rsvp: true,
            notify_others: true,
            ..Default::default()
        };
        let Some(choice) = times_choice(&updated, &outcome) else {
            return Box::pin(self.auto_close(poll, reason, now)).await;
        };
        outcome.invitee_ids = Map::new(
            responses
                .iter()
                .filter(|response| {
                    is_counted(response.object.status)
                        && matches!(
                            vote_answer(&updated, &outcome, &response.object, None, choice),
                            Some(PollAnswer::Yes | PollAnswer::IfNeedBe)
                        )
                })
                .map(|response| response.id)
                .collect(),
        );
        apply_choice(&mut outcome, choice, true, now);
        updated.outcome = Some(outcome);
        set_status(&mut updated, PollStatus::Scheduled, now);
        updated.close_reason = Some(reason);
        push_activity(&mut updated, PollActivityAction::Finalized, None, None, now);
        let tz = self.poll_tz(&updated).await?;
        updated.purge_at =
            meeting_end(&updated, tz).and_then(|end| self.poll_purge_at(&updated, end));
        let written = self.save(poll, updated).await?;
        match written.saved {
            Saved::Done => {
                self.after_poll_update(id, &written.old, &written.new).await;
                Ok(())
            }
            Saved::Conflict => Err(conflict(id)),
        }
    }

    async fn remove_poll_holds(&self, poll_id: Id) -> trc::Result<()> {
        for response in self.poll_responses(poll_id).await? {
            if response.object.held_events.is_empty() {
                continue;
            }
            self.drop_holds(&response.object).await;
            let mut updated = response.object.clone();
            updated.held_events = Default::default();
            self.save(response, updated).await?;
        }
        Ok(())
    }

    async fn expire_pending_votes(
        &self,
        poll: &Loaded<Poll>,
        now: i64,
    ) -> trc::Result<TaskOutcome> {
        let expiry = i64::try_from(self.core.groupware.scheduling.poll.pending_vote_expiry)
            .unwrap_or(i64::MAX);
        let mut next: Option<i64> = None;
        let mut waiting = Vec::new();
        for response in self.pending_responses(poll.id).await? {
            let due = pending_since(&response.object).saturating_add(expiry);
            if due <= now {
                self.delete_response(response.id).await?;
            } else {
                next = Some(next.map_or(due, |next| next.min(due)));
                waiting.push(response.id);
            }
        }
        waiting.sort_unstable();
        if self
            .pending_response_ids(poll.id)
            .await?
            .iter()
            .any(|id| waiting.binary_search(id).is_err())
        {
            let latest = now.saturating_add(expiry);
            next = Some(next.map_or(latest, |next| next.min(latest)));
        }
        Ok(TaskOutcome::Done(
            next.map(|due| {
                poll_task(
                    TaskPollAction::PendingVoteExpiry,
                    poll.id,
                    &poll.object,
                    due,
                )
            })
            .into_iter()
            .collect(),
        ))
    }

    async fn pending_responses(&self, poll_id: Id) -> trc::Result<Vec<Loaded<PollResponse>>> {
        let ids = self.pending_response_ids(poll_id).await?;
        let mut pending = Vec::with_capacity(ids.len());
        for id in ids {
            if let Some(response) = self.load::<PollResponse>(id).await?
                && response.object.poll_id == poll_id
                && response.object.status == PollResponseStatus::Pending
            {
                pending.push(response);
            }
        }
        Ok(pending)
    }

    pub(crate) async fn ensure_pending_expiry(
        &self,
        poll: &Loaded<Poll>,
        now: u64,
    ) -> trc::Result<()> {
        if self.pending_response_count(poll.id).await? == 1 {
            self.schedule_pending_expiry(poll, now).await
        } else {
            Ok(())
        }
    }

    async fn schedule_pending_expiry(&self, poll: &Loaded<Poll>, now: u64) -> trc::Result<()> {
        let expiry = self.core.groupware.scheduling.poll.pending_vote_expiry;
        let mut batch = BatchBuilder::new();
        batch.schedule_task(poll_task(
            TaskPollAction::PendingVoteExpiry,
            poll.id,
            &poll.object,
            i64::try_from(now.saturating_add(expiry)).unwrap_or(i64::MAX),
        ));
        self.commit_batch(batch)
            .await
            .map(|_| ())
            .caused_by(trc::location!())
    }

    pub(crate) async fn check_consensus(&self, poll: &Loaded<Poll>, now: u64) {
        let result = async {
            if self.response_count(poll.id, UNANSWERED).await? > 0 {
                return Ok(());
            }
            self.schedule_poll_task(poll.id, &poll.object, TaskPollAction::Deadline, now as i64)
                .await;
            trc::Result::Ok(())
        }
        .await;
        if let Err(err) = result {
            trc::error!(err.id(poll.id.id()).caused_by(trc::location!()));
        }
    }

    pub(crate) async fn schedule_poll_tasks(&self, id: Id, old: Option<&Poll>, poll: &Poll) {
        if poll.status != PollStatus::Open {
            return;
        }
        let reopened = old.is_none_or(|old| old.status != poll.status);
        let mut batch = BatchBuilder::new();
        let mut scheduled = false;
        if let Some(deadline) = poll.deadline
            && (reopened
                || old.is_some_and(|old| {
                    old.deadline != poll.deadline || old.auto_finalize != poll.auto_finalize
                }))
        {
            batch.schedule_task(poll_task(
                TaskPollAction::Deadline,
                id,
                poll,
                deadline.timestamp(),
            ));
            scheduled = true;
        }
        if let (Some(deadline), Some(before)) = (poll.deadline, poll.reminder_before)
            && (reopened
                || old.is_some_and(|old| {
                    old.deadline != poll.deadline || old.reminder_before != poll.reminder_before
                }))
        {
            let due = deadline
                .timestamp()
                .saturating_sub(i64::try_from(before.as_secs()).unwrap_or(i64::MAX));
            if due > now() as i64 {
                batch.schedule_task(poll_task(TaskPollAction::Reminder, id, poll, due));
                scheduled = true;
            }
        }
        if poll.auto_close_past
            && (reopened
                || old.is_some_and(|old| {
                    !old.auto_close_past || old.option_revision != poll.option_revision
                }))
        {
            match self.poll_tz(poll).await {
                Ok(tz) => {
                    if let Some(last) = last_option_start(
                        poll,
                        tz,
                        self.core.groupware.scheduling.poll.max_grid_range,
                    ) {
                        batch.schedule_task(poll_task(TaskPollAction::AutoClose, id, poll, last));
                        scheduled = true;
                    }
                }
                Err(err) => {
                    trc::error!(err.id(id.id()).caused_by(trc::location!()));
                }
            }
        }
        if scheduled && let Err(err) = self.commit_batch(batch).await {
            trc::error!(err.id(id.id()).caused_by(trc::location!()));
        }
    }

    pub(crate) async fn schedule_poll_task(
        &self,
        id: Id,
        poll: &Poll,
        action: TaskPollAction,
        at: i64,
    ) {
        let mut batch = BatchBuilder::new();
        batch.schedule_task(poll_task(action, id, poll, at));
        if let Err(err) = self.commit_batch(batch).await {
            trc::error!(err.id(id.id()).caused_by(trc::location!()));
        }
    }

    pub(crate) async fn schedule_hold_sync(&self, id: Id, poll: &Poll) {
        self.schedule_poll_task(id, poll, TaskPollAction::RemoveHolds, now() as i64)
            .await;
    }
}

pub(crate) fn conflict(id: Id) -> trc::Error {
    trc::EventType::Registry(trc::RegistryEvent::WriteError)
        .into_err()
        .id(id.id())
        .details("Poll changed while the task ran")
        .caused_by(trc::location!())
}

fn poll_task(action: TaskPollAction, id: Id, poll: &Poll, at: i64) -> Task {
    Task::PollMessage(TaskPollMessage {
        action,
        account_id: poll.account_id,
        document_id: id,
        status: TaskStatus::at(at),
    })
}

fn pending_since(response: &PollResponse) -> i64 {
    response
        .updated_at
        .unwrap_or(UTCDateTime::from_timestamp(0))
        .timestamp()
}

fn all_answered(responses: &[Loaded<PollResponse>]) -> bool {
    let mut any = false;
    for response in responses
        .iter()
        .filter(|response| is_counted(response.object.status))
    {
        if !has_answered(response.object.status) {
            return false;
        }
        any = true;
    }
    any
}

fn times_choice(poll: &Poll, outcome: &PollFinal) -> Option<Choice> {
    let PollKind::Times(times) = &poll.kind else {
        return None;
    };
    let option = times.options.get(outcome.option.as_deref()?)?;
    let (start, duration) = option_span(&option.when);
    Some(Choice {
        start,
        duration,
        all_day: matches!(option.when, PollOptionTime::AllDay(_)),
    })
}

fn current_answer(poll: &Poll, response: &PollResponse, key: &str) -> Option<PollAnswer> {
    let PollKind::Times(times) = &poll.kind else {
        return None;
    };
    let option = times.options.get(key)?;
    response
        .votes
        .get(key)
        .filter(|vote| vote.revision == option.revision)
        .map(|vote| vote.answer)
}

fn future_options(poll: &Poll, now: i64, tz: Tz) -> impl Iterator<Item = (&String, i64)> {
    let options = match &poll.kind {
        PollKind::Times(times) => Some(times.options.iter()),
        PollKind::Grid(_) => None,
    };
    options
        .into_iter()
        .flatten()
        .filter(move |(_, option)| option_start(&option.when, tz) > now)
        .map(|(key, option)| (key, option_span(&option.when).0))
}

fn consensus_option(
    poll: &Poll,
    responses: &[Loaded<PollResponse>],
    now: i64,
    tz: Tz,
) -> Option<String> {
    let required: Vec<&PollResponse> = responses
        .iter()
        .map(|response| &response.object)
        .filter(|response| {
            response.required && is_counted(response.status) && has_answered(response.status)
        })
        .collect();
    if required.is_empty() {
        return None;
    }
    future_options(poll, now, tz)
        .filter(|(key, _)| {
            required
                .iter()
                .all(|response| current_answer(poll, response, key) == Some(PollAnswer::Yes))
        })
        .min_by_key(|(_, start)| *start)
        .map(|(key, _)| key.clone())
}

fn best_option(
    poll: &Poll,
    responses: &[Loaded<PollResponse>],
    now: i64,
    tz: Tz,
) -> Option<String> {
    let answered: Vec<&PollResponse> = responses
        .iter()
        .map(|response| &response.object)
        .filter(|response| is_counted(response.status) && has_answered(response.status))
        .collect();
    future_options(poll, now, tz)
        .filter_map(|(key, start)| {
            let mut yes = 0usize;
            let mut maybe = 0usize;
            for response in &answered {
                match current_answer(poll, response, key) {
                    Some(PollAnswer::Yes) => yes += 1,
                    Some(PollAnswer::IfNeedBe) => maybe += 1,
                    _ if response.required => return None,
                    _ => {}
                }
            }
            (yes > 0).then_some((key, start, yes, maybe))
        })
        .max_by(|a, b| a.2.cmp(&b.2).then(a.3.cmp(&b.3)).then(b.1.cmp(&a.1)))
        .map(|(key, ..)| key.clone())
}

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../../stalwart-tests/unit/scheduling/src/poll/tasks/tests.rs"]
mod tests;
