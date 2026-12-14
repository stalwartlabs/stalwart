/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::PollRefusal;
use super::{
    LIMIT_MESSAGE,
    finalize::MAX_EXTRA_INVITEES,
    hooks::{PollFault, Reminded},
    is_organizer,
    notify::PollMail,
    push_activity,
    view::PollPage,
    vote::deadline_passed,
};
use crate::{
    Scheduler,
    api::{ApiError, ApiResult, Ctx, SignIn},
    booking::{Empty, page::LIMIT_EMAIL},
    objects::{Loaded, Saved, Written},
};
use registry::{
    schema::{
        enums::{PollActivityAction, PollResponseSource, PollResponseStatus, PollStatus},
        prelude::Property,
        structs::{Poll, PollFinal, PollResponse},
    },
    types::{EnumImpl, datetime::UTCDateTime, duration::Duration, map::Map},
};
use serde::{Deserialize, Serialize};
use store::rand::{RngExt, rng};
use types::id::Id;
use utils::sanitize_envelope_address;

const INVITE_RETRY_AFTER: u64 = 3600;

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct OrganizerRequest {
    pub path: String,
    pub action: String,
    #[serde(default)]
    pub option: Option<String>,
    #[serde(default)]
    pub start: Option<i64>,
    #[serde(default)]
    pub duration: Option<u64>,
    #[serde(default)]
    pub invitees: Option<Vec<String>>,
    #[serde(default)]
    pub optional_invitees: Option<Vec<String>>,
    #[serde(default)]
    pub extra_invitees: Option<Vec<String>>,
    #[serde(default)]
    pub preset_rsvp: Option<bool>,
    #[serde(default)]
    pub notify_others: Option<bool>,
    #[serde(default)]
    pub message: Option<String>,
    #[serde(default)]
    pub calendar_id: Option<String>,
    #[serde(default)]
    pub response_ids: Option<Vec<String>>,
    #[serde(default)]
    pub response_id: Option<String>,
    #[serde(default)]
    pub emails: Option<Vec<String>>,
}

#[derive(Serialize)]
#[serde(untagged)]
pub(crate) enum OrganizerResponse {
    Page(Box<OrganizerPage>),
    Deleted(Empty),
}

#[derive(Serialize)]
pub(crate) struct OrganizerPage {
    #[serde(flatten)]
    page: PollPage,
    #[serde(skip_serializing_if = "Option::is_none")]
    reminded: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    reason: Option<&'static str>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    invited: Vec<InviteOutcome>,
}

#[derive(Serialize)]
pub(crate) struct InviteOutcome {
    email: String,
    status: InviteStatus,
}

#[derive(Clone, Copy, Serialize)]
#[serde(rename_all = "camelCase")]
enum InviteStatus {
    Sent,
    NotSent,
    AlreadyInvited,
    Duplicate,
}

#[derive(Default)]
struct ActionReport {
    reminded: Option<Reminded>,
    invited: Vec<InviteOutcome>,
}

#[derive(Clone, Copy)]
enum Action {
    Finalize,
    Close,
    Reopen,
    Cancel,
    Delete,
    Remind,
    RemoveResponse,
    Invite,
}

impl Scheduler<'_> {
    pub(crate) async fn poll_organizer_response(
        &self,
        ctx: &Ctx<'_>,
        request: OrganizerRequest,
    ) -> ApiResult<OrganizerResponse> {
        let action = hashify::map!(
            request.action.as_bytes(),
            Action,
            "finalize" => Action::Finalize,
            "close" => Action::Close,
            "reopen" => Action::Reopen,
            "cancel" => Action::Cancel,
            "delete" => Action::Delete,
            "remind" => Action::Remind,
            "removeResponse" => Action::RemoveResponse,
            "invite" => Action::Invite,
        )
        .copied()
        .ok_or_else(|| ApiError::invalid("action", "unknown"))?;
        self.guard_write_ip(ctx).await?;
        let Some(account_id) = self.signed_in_account(ctx, SignIn::Required).await? else {
            return Err(ApiError::SignInRequired {
                audience: "signedIn",
            });
        };
        let poll = self.resolve_poll_path(ctx, &request.path).await?;
        if !is_organizer(&poll.object, Some(account_id)) {
            return Err(ApiError::Forbidden);
        }
        if matches!(action, Action::Delete) {
            if poll.object.account_id.document_id() != account_id {
                return Err(ApiError::Forbidden);
            }
            let lease = self.poll_lease(poll.id).await?;
            let result = self.delete_poll(poll.id).await;
            lease.release().await;
            return result.map(|()| OrganizerResponse::Deleted(Empty {}));
        }
        let lease = self.poll_lease(poll.id).await?;
        let mut report = ActionReport::default();
        let result = self
            .organizer_locked(ctx, poll.id, account_id, action, request, &mut report)
            .await;
        lease.release().await;
        let changed = result?;
        if let Some((old, new)) = &changed {
            self.after_poll_update(poll.id, old, new).await;
        }
        let poll = self
            .load_fresh::<Poll>(poll.id)
            .await?
            .ok_or(ApiError::NotAvailable)?;
        let responses = self.counted_poll_responses(poll.id).await?;
        let me = self.find_me(&poll, &responses, None, Some(account_id));
        self.poll_page(ctx, poll, responses, me, Some(account_id))
            .await
            .map(|page| {
                let (reminded, reason) = match report.reminded {
                    Some(Reminded::Sent(sent)) => (Some(sent), None),
                    Some(Reminded::Skipped(skip)) => (Some(0), skip.reason()),
                    None => (None, None),
                };
                OrganizerResponse::Page(Box::new(OrganizerPage {
                    page,
                    reminded,
                    reason,
                    invited: report.invited,
                }))
            })
    }

    async fn organizer_locked(
        &self,
        ctx: &Ctx<'_>,
        poll_id: Id,
        account_id: u32,
        action: Action,
        request: OrganizerRequest,
        report: &mut ActionReport,
    ) -> ApiResult<Option<(Poll, Poll)>> {
        let poll = self
            .load_fresh::<Poll>(poll_id)
            .await?
            .ok_or(ApiError::NotAvailable)?;
        let now = ctx.now as i64;
        let mut updated = poll.object.clone();
        match action {
            Action::Close | Action::Cancel => {
                updated.status = match action {
                    Action::Close => PollStatus::Closed,
                    _ => PollStatus::Cancelled,
                };
                if updated.status == poll.object.status {
                    return Err(closed(&poll.object));
                }
                updated.status_message = message(request.message.as_deref())?;
            }
            Action::Reopen => {
                if !matches!(
                    poll.object.status,
                    PollStatus::Closed | PollStatus::Scheduled
                ) {
                    return Err(closed(&poll.object));
                }
                if deadline_passed(&poll.object, ctx.now) {
                    return Err(ApiError::Closed {
                        reason: Some("deadline"),
                        status: Some(poll.object.status.as_str()),
                    });
                }
                updated.status = PollStatus::Open;
                updated.status_message = message(request.message.as_deref())?;
            }
            Action::Finalize => {
                updated.outcome = Some(self.final_request(&poll.object, request)?);
                updated.status_message = None;
            }
            Action::Remind => {
                if poll.object.status != PollStatus::Open {
                    return Err(closed(&poll.object));
                }
                let only = match request.response_ids {
                    Some(ids)
                        if ids.len() > self.core.groupware.scheduling.poll.max_participants =>
                    {
                        return Err(ApiError::invalid("responseIds", "tooMany"));
                    }
                    Some(ids) => Some(parse_ids(&ids, "responseIds")?),
                    None => None,
                };
                let outcome = self
                    .remind_participants(poll_id, &poll.object, only)
                    .await?;
                report.reminded = Some(outcome);
                let Reminded::Sent(sent) = outcome else {
                    return Ok(None);
                };
                push_activity(
                    &mut updated,
                    PollActivityAction::Reminded,
                    Some(account_id),
                    Some(sent.to_string()),
                    now,
                );
                return self.save_organizer(poll, updated, false).await;
            }
            Action::RemoveResponse => {
                if !matches!(poll.object.status, PollStatus::Open | PollStatus::Closed) {
                    return Err(closed(&poll.object));
                }
                let response_id = request
                    .response_id
                    .as_deref()
                    .and_then(|id| id.parse::<Id>().ok())
                    .ok_or_else(|| ApiError::invalid("responseId", "format"))?;
                let response = self
                    .load::<PollResponse>(response_id)
                    .await?
                    .filter(|response| response.object.poll_id == poll_id)
                    .ok_or(ApiError::NotAvailable)?;
                self.delete_response(response.id).await?;
                updated
                    .comments
                    .inner_mut()
                    .inner
                    .retain(|entry| entry.value.response_id != Some(response.id));
                push_activity(
                    &mut updated,
                    PollActivityAction::ResponseDeleted,
                    Some(account_id),
                    response.object.name,
                    now,
                );
                return match self.save_organizer(poll, updated, false).await {
                    Err(ApiError::RateLimited { .. }) => Ok(None),
                    result => result,
                };
            }
            Action::Invite => {
                report.invited = self
                    .invite_emails(&poll, account_id, request.emails.unwrap_or_default())
                    .await?;
                let invited = report
                    .invited
                    .iter()
                    .filter(|outcome| {
                        matches!(outcome.status, InviteStatus::Sent | InviteStatus::NotSent)
                    })
                    .count();
                if invited == 0 {
                    return Ok(None);
                }
                push_activity(
                    &mut updated,
                    PollActivityAction::Invited,
                    Some(account_id),
                    Some(invited.to_string()),
                    now,
                );
                return self.save_organizer(poll, updated, false).await;
            }
            Action::Delete => return Ok(None),
        }
        match self
            .prepare_poll_change(
                Some((poll_id, &poll.object)),
                &mut updated,
                Some(account_id),
                now,
            )
            .await?
        {
            Ok(()) => self.save_organizer(poll, updated, true).await,
            Err(PollFault {
                refusal: Some(PollRefusal::Finalizing),
                ..
            }) => Err(ApiError::RateLimited { retry_after: 1 }),
            Err(PollFault {
                refusal: Some(PollRefusal::InviteLimit),
                ..
            }) => Err(ApiError::RateLimited {
                retry_after: INVITE_RETRY_AFTER,
            }),
            Err(PollFault {
                property: Property::Status,
                ..
            }) => Err(closed(&poll.object)),
            Err(PollFault {
                refusal: Some(PollRefusal::ChoicePassed),
                ..
            }) => Err(ApiError::Taken(None)),
            Err(PollFault {
                property: Property::Outcome,
                ..
            }) => Err(ApiError::invalid("option", "notAllowed")),
            Err(_) => Err(ApiError::invalid("action", "notAllowed")),
        }
    }

    async fn save_organizer(
        &self,
        poll: Loaded<Poll>,
        updated: Poll,
        changed: bool,
    ) -> ApiResult<Option<(Poll, Poll)>> {
        let Written {
            saved: Saved::Done,
            old,
            new,
        } = self.save(poll, updated).await?
        else {
            return Err(ApiError::RateLimited { retry_after: 1 });
        };
        Ok(changed.then_some((old, new)))
    }

    fn final_request(&self, poll: &Poll, request: OrganizerRequest) -> ApiResult<PollFinal> {
        if !matches!(poll.status, PollStatus::Open | PollStatus::Closed) {
            return Err(closed(poll));
        }
        let max_ids = self.core.groupware.scheduling.poll.max_participants;
        let invitees = request.invitees.unwrap_or_default();
        if invitees.len() > max_ids {
            return Err(ApiError::invalid("invitees", "tooMany"));
        }
        let optional = request.optional_invitees.unwrap_or_default();
        if optional.len() > max_ids {
            return Err(ApiError::invalid("optionalInvitees", "tooMany"));
        }
        let invitee_ids = parse_ids(&invitees, "invitees")?;
        let optional_ids = parse_ids(&optional, "optionalInvitees")?;
        let extra = request.extra_invitees.unwrap_or_default();
        if extra.len() > MAX_EXTRA_INVITEES {
            return Err(ApiError::invalid("extraInvitees", "tooMany"));
        }
        let mut extra_invitees = Vec::with_capacity(extra.len());
        for email in &extra {
            let email =
                valid_email(email).ok_or_else(|| ApiError::invalid("extraInvitees", "format"))?;
            if !extra_invitees.contains(&email) {
                extra_invitees.push(email);
            }
        }
        let calendar_id = match request.calendar_id.as_deref() {
            Some(id) => Some(
                id.parse::<Id>()
                    .map_err(|_| ApiError::invalid("calendarId", "format"))?,
            ),
            None => None,
        };
        Ok(PollFinal {
            option: request.option,
            start: request.start.map(UTCDateTime::from_timestamp),
            duration: request
                .duration
                .map(|duration| Duration::from_millis(duration.saturating_mul(1000))),
            calendar_id,
            invitee_ids: Map::new(invitee_ids),
            extra_invitees: Map::new(extra_invitees),
            optional_invitee_ids: Map::new(optional_ids),
            preset_rsvp: request.preset_rsvp.unwrap_or(true),
            notify_others: request.notify_others.unwrap_or(true),
            message: message(request.message.as_deref())?,
            ..Default::default()
        })
    }

    async fn invite_emails(
        &self,
        poll: &Loaded<Poll>,
        account_id: u32,
        emails: Vec<String>,
    ) -> ApiResult<Vec<InviteOutcome>> {
        if poll.object.status != PollStatus::Open {
            return Err(closed(&poll.object));
        }
        let limits = &self.core.groupware.scheduling.poll;
        if emails.is_empty() {
            return Err(ApiError::invalid("emails", "required"));
        }
        if emails.len() > limits.max_invitations_per_poll {
            return Err(ApiError::invalid("emails", "tooMany"));
        }
        let owner = poll.object.account_id.document_id();
        let accounts = [owner, account_id];
        let accounts = if owner == account_id {
            &accounts[..1]
        } else {
            &accounts[..]
        };
        for &account in accounts {
            if !self.may_invite(account).await? {
                return Err(ApiError::Forbidden);
            }
        }
        let mut outcomes: Vec<(String, Option<InviteStatus>)> = Vec::with_capacity(emails.len());
        let mut pending = 0;
        for email in &emails {
            let address =
                valid_email(email).ok_or_else(|| ApiError::invalid("emails", "format"))?;
            let status = if outcomes.iter().any(|(seen, _)| *seen == address) {
                Some(InviteStatus::Duplicate)
            } else if self
                .find_response(poll.id, Property::Email, address.as_str(), None)
                .await?
                .is_some()
            {
                Some(InviteStatus::AlreadyInvited)
            } else {
                pending += 1;
                None
            };
            outcomes.push((address, status));
        }
        if pending > 0 {
            if !self.can_invite(poll.id, pending).await? {
                return Err(ApiError::invalid("emails", "tooMany"));
            }
            self.guard_invitations(owner, pending).await?;
            for (address, _) in outcomes.iter().filter(|(_, status)| status.is_none()) {
                self.guard_address(address).await?;
            }
            let Some(mail) = self.poll_mail(&poll.object).await? else {
                return Err(ApiError::NotAvailable);
            };
            for (email, status) in outcomes.iter_mut().filter(|(_, status)| status.is_none()) {
                *status = Some(self.invite_one(poll, &mail, email.clone()).await?);
            }
        }
        Ok(outcomes
            .into_iter()
            .filter_map(|(email, status)| status.map(|status| InviteOutcome { email, status }))
            .collect())
    }

    async fn invite_one(
        &self,
        poll: &Loaded<Poll>,
        mail: &PollMail,
        email: String,
    ) -> trc::Result<InviteStatus> {
        let response = PollResponse {
            account_id: poll.object.account_id,
            poll_id: poll.id,
            source: PollResponseSource::Invited,
            email: Some(email),
            required: true,
            status: PollResponseStatus::Invited,
            follow_votes: false,
            wants_reminders: true,
            wants_final: true,
            generation: rng().random::<u64>() >> 1,
            ..Default::default()
        };
        let (id, response) = self.insert(response).await?;
        if self
            .send_poll_invitation(poll.id, &poll.object, mail, id, &response)
            .await?
        {
            self.mark_invited(id).await?;
            Ok(InviteStatus::Sent)
        } else {
            Ok(InviteStatus::NotSent)
        }
    }
}

fn message(text: Option<&str>) -> ApiResult<Option<String>> {
    match text.map(str::trim).filter(|text| !text.is_empty()) {
        Some(text) if text.len() > LIMIT_MESSAGE => Err(ApiError::invalid("message", "tooLong")),
        Some(text) => Ok(Some(text.to_string())),
        None => Ok(None),
    }
}

fn valid_email(email: &str) -> Option<String> {
    let email = email.trim();
    if email.len() <= LIMIT_EMAIL {
        sanitize_envelope_address(email)
    } else {
        None
    }
}

fn parse_ids(ids: &[String], field: &str) -> ApiResult<Vec<Id>> {
    ids.iter()
        .map(|id| {
            id.parse::<Id>()
                .map_err(|_| ApiError::invalid(field, "format"))
        })
        .collect()
}

fn closed(poll: &Poll) -> ApiError {
    ApiError::Closed {
        reason: None,
        status: Some(poll.status.as_str()),
    }
}
