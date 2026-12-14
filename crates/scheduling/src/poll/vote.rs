/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::{
    grid::{Availability, GridLayout},
    has_answered, is_counted, is_organizer, voted_status,
};
use crate::{
    Scheduler,
    api::{ApiError, ApiResult, Ctx, FieldError, PowSolution, SignIn},
    booking::{
        Empty,
        book::invalid,
        page::{LIMIT_EMAIL, LIMIT_NAME},
    },
    codes::CodeTarget,
    objects::{Loaded, Saved, Written},
};
use common::{
    auth::link_token::{LinkToken, PowAction},
    i18n,
};
use registry::{
    schema::{
        enums::{
            Locale, PollAnswer, PollAutoFinalize, PollEditPolicy, PollEmailMode, PollParticipation,
            PollResponseSource, PollResponseStatus, PollStatus,
        },
        prelude::{ObjectType, Property},
        structs::{Poll, PollKind, PollResponse, PollVote},
    },
    types::{EnumImpl, datetime::UTCDateTime},
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use store::{
    rand::{RngExt, rng},
    registry::RegistryQuery,
};
use trc::AddContext;
use types::id::Id;
use utils::{map::vec_map::VecMap, sanitize_envelope_address};

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct VoteRequest {
    pub path: String,
    #[serde(default)]
    pub token: Option<String>,
    #[serde(default)]
    pub response_id: Option<String>,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub email: Option<String>,
    #[serde(default)]
    pub votes: Option<BTreeMap<String, String>>,
    #[serde(default)]
    pub availability: Option<String>,
    #[serde(default)]
    pub decline: Option<bool>,
    #[serde(default)]
    pub follow_votes: Option<bool>,
    #[serde(default)]
    pub wants_reminders: Option<bool>,
    #[serde(default)]
    pub wants_final: Option<bool>,
    #[serde(default)]
    pub holds: Option<bool>,
    #[serde(default)]
    pub locale: Option<String>,
    #[serde(default)]
    pub pow: Option<PowSolution>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct VerifyRequest {
    pub token: String,
    #[serde(default)]
    pub code: Option<String>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct ResendRequest {
    pub token: String,
    #[serde(default)]
    pub pow: Option<PowSolution>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct RecoverRequest {
    pub path: String,
    #[serde(default)]
    pub email: Option<String>,
    #[serde(default)]
    pub pow: Option<PowSolution>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct VoteResponse {
    response_id: Id,
    token: Option<String>,
    status: &'static str,
    verify: Option<VerifyView>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct VerifyView {
    token: String,
    expires: u64,
    email: String,
    held_until: u64,
}

pub(crate) struct VoteDone {
    pub poll: Loaded<Poll>,
    pub response_id: Id,
    pub response: PollResponse,
    pub effect: VoteEffect,
}

pub(crate) enum VoteEffect {
    Code(SentCode),
    Counted {
        first: bool,
        staged: Option<SentCode>,
        editing: Editing,
        previous_update: Option<UTCDateTime>,
    },
    Confirmed,
}

pub(crate) struct SentCode {
    code: String,
    expires: u64,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Editing {
    Own,
    Other,
}

#[derive(Clone, Copy)]
enum Fill<'x> {
    New(Option<&'x Identity>),
    Existing(Editing),
}

struct VoteInput {
    name: Option<String>,
    email: Option<String>,
    votes: VecMap<String, PollVote>,
    availability: Option<String>,
    declined: bool,
}

struct Identity {
    account_id: u32,
    name: String,
    addresses: Vec<String>,
}

impl Identity {
    fn owns(&self, email: &str) -> bool {
        self.addresses
            .iter()
            .any(|address| address.eq_ignore_ascii_case(email))
    }
}

impl Scheduler<'_> {
    pub(crate) async fn vote_locked(
        &self,
        ctx: &Ctx<'_>,
        poll_id: Id,
        request: VoteRequest,
    ) -> ApiResult<VoteDone> {
        let poll = self
            .load_fresh::<Poll>(poll_id)
            .await?
            .ok_or(ApiError::NotAvailable)?;
        ensure_open(&poll.object, ctx.now)?;
        let signed_in = match self.signed_in_account(ctx, SignIn::Required).await? {
            Some(account_id) => Some(self.identity(account_id).await?),
            None => None,
        };
        let account_id = signed_in.as_ref().map(|identity| identity.account_id);
        let organizer = is_organizer(&poll.object, account_id);

        let other = match request.response_id.as_deref().filter(|id| !id.is_empty()) {
            Some(id) => Some(id.parse::<Id>().map_err(|_| ApiError::NotAvailable)?),
            None => None,
        };
        let existing = match request.token.as_deref().filter(|token| !token.is_empty()) {
            Some(token) => Some(self.token_target(&poll, token, other).await?),
            None => {
                let own = match &signed_in {
                    Some(identity) => {
                        self.account_response(poll_id, identity.account_id, &identity.addresses)
                            .await?
                    }
                    None => None,
                };
                match other {
                    Some(other) if own.as_ref().is_none_or(|own| own.id != other) => {
                        if own.is_none()
                            && !organizer
                            && poll.object.participation == PollParticipation::InvitedOnly
                        {
                            return Err(ApiError::Forbidden);
                        }
                        Some(self.other_response(&poll, other).await?)
                    }
                    _ => own.map(|response| (response, Editing::Own)),
                }
            }
        };
        if poll.object.edit_policy == PollEditPolicy::None
            && existing
                .as_ref()
                .is_some_and(|(response, _)| has_answered(response.object.status))
        {
            return Err(ApiError::Forbidden);
        }
        let generic = existing.is_none()
            && poll.object.participation == PollParticipation::InvitedOnly
            && !organizer;
        let fill = match &existing {
            Some((_, editing)) => Fill::Existing(*editing),
            None => Fill::New(signed_in.as_ref()),
        };
        let input = validate_vote(
            &poll.object,
            &request,
            fill,
            generic,
            self.core.groupware.scheduling.poll.max_grid_range,
        )?;
        let owned = |email: &str| {
            signed_in
                .as_ref()
                .is_some_and(|identity| identity.owns(email))
        };
        let trusted = input.email.as_deref().is_some_and(owned);
        let now = UTCDateTime::from_timestamp(ctx.now as i64);
        let config = &self.core.groupware.scheduling.poll;
        let locale = parse_locale(request.locale.as_deref());
        let answered = if input.declined {
            PollResponseStatus::Declined
        } else {
            PollResponseStatus::Responded
        };

        let (response_id, response, effect) = match existing {
            Some((current, editing)) => {
                let mut updated = current.object.clone();
                let first = !has_answered(updated.status);
                let previous_update = updated.updated_at.filter(|_| !first);
                if let Some(name) = input.name {
                    updated.name = Some(name);
                }
                let mut staged = None;
                if editing == Editing::Own {
                    if let Some(email) = input.email
                        && updated
                            .email
                            .as_deref()
                            .is_none_or(|current| !current.eq_ignore_ascii_case(&email))
                        && updated
                            .pending_email
                            .as_deref()
                            .is_none_or(|staged| !staged.eq_ignore_ascii_case(&email))
                    {
                        self.guard_address(&email).await?;
                        if trusted {
                            updated.email = Some(email);
                            updated.pending_email = None;
                            updated.verified_at = Some(now);
                        } else {
                            self.guard_code_send(poll_id.id(), &email).await?;
                            updated.pending_email = Some(email);
                            staged = Some(
                                self.issue_poll_code(ctx, current.id, config.code_expiry)
                                    .await?,
                            );
                        }
                    }
                    if updated.principal_id.is_none() && updated.email.as_deref().is_some_and(owned)
                    {
                        updated.principal_id = account_id.map(Id::from);
                        updated.verified_at.get_or_insert(now);
                    }
                    apply_flags(&mut updated, &request, account_id);
                    if locale.is_some() {
                        updated.locale = locale;
                    }
                }
                updated.votes = input.votes;
                updated.availability = input.availability;
                updated.availability_revision = poll.object.option_revision;
                updated.status = answered;
                updated.responded_at.get_or_insert(now);
                updated.updated_at = Some(now);
                let created = if editing == Editing::Own
                    && (updated.holds || !updated.held_events.is_empty())
                {
                    self.sync_holds(poll.id, &poll.object, current.id, &mut updated)
                        .await
                } else {
                    Vec::new()
                };
                let id = current.id;
                let written = self.save(current, updated).await?;
                if let Saved::Conflict = written.saved {
                    self.drop_created_holds(&written.new, &created).await;
                    return Err(ApiError::RateLimited { retry_after: 1 });
                }
                (
                    id,
                    written.new,
                    VoteEffect::Counted {
                        first,
                        staged,
                        editing,
                        previous_update,
                    },
                )
            }
            None => {
                if generic && trusted {
                    return Err(ApiError::Forbidden);
                }
                let pending =
                    !trusted && input.email.is_some() && (generic || poll.object.verify_email);
                let taken = if pending {
                    self.pending_response_count(poll_id).await?
                } else {
                    self.counted_response_count(poll_id).await?
                };
                if taken >= self.participant_cap(&poll.object) {
                    return Err(ApiError::Full);
                }
                if let Some(email) = input.email.as_deref() {
                    self.guard_address(email).await?;
                    if pending {
                        self.guard_code_send(poll_id.id(), email).await?;
                    }
                }
                let mut response = PollResponse {
                    account_id: poll.object.account_id,
                    poll_id,
                    principal_id: account_id
                        .map(Id::from)
                        .filter(|_| trusted || input.email.is_none()),
                    source: if organizer {
                        PollResponseSource::Organizer
                    } else {
                        PollResponseSource::OpenLink
                    },
                    name: input.name,
                    email: input.email,
                    required: organizer,
                    status: if pending {
                        PollResponseStatus::Pending
                    } else {
                        answered
                    },
                    votes: input.votes,
                    availability: input.availability,
                    availability_revision: poll.object.option_revision,
                    locale,
                    responded_at: (!pending).then_some(now),
                    updated_at: Some(now),
                    verified_at: trusted.then_some(now),
                    generation: rng().random::<u64>() >> 1,
                    ..Default::default()
                };
                apply_flags(&mut response, &request, account_id);
                let id = Id::new(self.registry().assign_id());
                let created = if response.holds && poll.object.tentative_holds && !pending {
                    self.sync_holds(poll.id, &poll.object, id, &mut response)
                        .await
                } else {
                    Vec::new()
                };
                let principal_id = response.principal_id;
                let response = match self.insert_with_id(id, response).await {
                    Ok(response) => response,
                    Err(err) => {
                        self.drop_hold_list(principal_id, poll.id, created.iter())
                            .await;
                        return Err(err.into());
                    }
                };
                if pending && let Err(err) = self.ensure_pending_expiry(&poll, ctx.now).await {
                    if let Err(err) = self.delete_response(id).await {
                        trc::error!(err.id(id.id()).caused_by(trc::location!()));
                    }
                    return Err(err.into());
                }
                let effect = if pending {
                    VoteEffect::Code(self.issue_poll_code(ctx, id, config.code_expiry).await?)
                } else {
                    VoteEffect::Counted {
                        first: true,
                        staged: None,
                        editing: Editing::Own,
                        previous_update: None,
                    }
                };
                (id, response, effect)
            }
        };
        Ok(VoteDone {
            poll,
            response_id,
            response,
            effect,
        })
    }

    async fn issue_poll_code(
        &self,
        ctx: &Ctx<'_>,
        response_id: Id,
        expiry: u64,
    ) -> ApiResult<SentCode> {
        Ok(SentCode {
            code: self
                .issue_code(CodeTarget::PollResponse(response_id), expiry)
                .await?,
            expires: ctx.now.saturating_add(expiry),
        })
    }

    pub(crate) async fn verify_target(&self, ctx: &Ctx<'_>, token: &str) -> ApiResult<(Id, Id)> {
        let Some(LinkToken::PollVerify {
            response_id,
            expires,
        }) = LinkToken::decode(self.link_cipher()?, token)
        else {
            return Err(ApiError::NotAvailable);
        };
        if expires <= ctx.now {
            return Err(ApiError::Expired);
        }
        let response_id = Id::new(response_id);
        let response = self
            .load::<PollResponse>(response_id)
            .await?
            .filter(|response| awaits_code(&response.object))
            .ok_or(ApiError::NotAvailable)?;
        if !self.core.groupware.scheduling.poll.enable {
            return Err(ApiError::Disabled);
        }
        Ok((response_id, response.object.poll_id))
    }

    pub(crate) async fn poll_verify_locked(
        &self,
        ctx: &Ctx<'_>,
        response_id: Id,
        code: Option<&str>,
    ) -> ApiResult<VoteDone> {
        let pending = self
            .load_fresh::<PollResponse>(response_id)
            .await?
            .filter(|response| awaits_code(&response.object))
            .ok_or(ApiError::NotAvailable)?;
        let poll = self
            .load_fresh::<Poll>(pending.object.poll_id)
            .await?
            .ok_or(ApiError::NotAvailable)?;
        if !self.poll_runs(&poll.object).await? {
            return Err(ApiError::NotAvailable);
        }
        self.check_code(
            CodeTarget::PollResponse(response_id),
            code.unwrap_or_default(),
        )
        .await?;
        ensure_open(&poll.object, ctx.now)?;
        let now = UTCDateTime::from_timestamp(ctx.now as i64);

        if pending.object.status != PollResponseStatus::Pending {
            let mut confirmed = pending.object.clone();
            confirmed.email = confirmed.pending_email.take();
            confirmed.verified_at = Some(now);
            confirmed.updated_at = Some(now);
            let Written {
                saved: Saved::Done,
                new: confirmed,
                ..
            } = self.save(pending, confirmed).await?
            else {
                return Err(ApiError::RateLimited { retry_after: 1 });
            };
            self.clear_code(CodeTarget::PollResponse(response_id)).await;
            return Ok(VoteDone {
                poll,
                response_id,
                response: confirmed,
                effect: VoteEffect::Confirmed,
            });
        }

        let status = voted_status(&pending.object).unwrap_or(PollResponseStatus::Responded);
        let invitation = if poll.object.participation == PollParticipation::InvitedOnly
            && pending.object.source == PollResponseSource::OpenLink
        {
            let email = pending.object.email.as_deref().unwrap_or_default();
            match self
                .invitation_by_email(poll.id, email, Some(response_id))
                .await?
            {
                Some(invitation)
                    if poll.object.edit_policy != PollEditPolicy::None
                        || !has_answered(invitation.object.status) =>
                {
                    Some(invitation)
                }
                _ => {
                    self.discard_pending(pending).await;
                    self.clear_code(CodeTarget::PollResponse(response_id)).await;
                    return Err(ApiError::Forbidden);
                }
            }
        } else {
            None
        };
        if invitation.is_none()
            && self.counted_response_count(poll.id).await? >= self.participant_cap(&poll.object)
        {
            return Err(ApiError::Full);
        }

        let (target, done) = match invitation {
            Some(invitation) => {
                let mut merged = invitation.object.clone();
                let first = !has_answered(merged.status);
                let previous_update = merged.updated_at.filter(|_| !first);
                let source = &pending.object;
                if merged.name.is_none() {
                    merged.name = source.name.clone();
                }
                merged.votes = source.votes.clone();
                merged.availability = source.availability.clone();
                merged.availability_revision = source.availability_revision;
                merged.follow_votes = source.follow_votes;
                merged.wants_reminders = source.wants_reminders;
                merged.wants_final = source.wants_final;
                if source.locale.is_some() {
                    merged.locale = source.locale;
                }
                merged.status = status;
                merged.verified_at = Some(now);
                merged.updated_at = Some(now);
                merged.responded_at.get_or_insert(now);
                let id = invitation.id;
                let Written {
                    saved: Saved::Done,
                    new: merged,
                    ..
                } = self.save(invitation, merged).await?
                else {
                    return Err(ApiError::RateLimited { retry_after: 1 });
                };
                (Some(pending), (id, merged, first, previous_update))
            }
            None => {
                let mut verified = pending.object.clone();
                verified.status = status;
                verified.verified_at = Some(now);
                verified.updated_at = Some(now);
                verified.responded_at.get_or_insert(now);
                let Written {
                    saved: Saved::Done,
                    new: verified,
                    ..
                } = self.save(pending, verified).await?
                else {
                    return Err(ApiError::RateLimited { retry_after: 1 });
                };
                (None, (response_id, verified, true, None))
            }
        };
        if let Some(merged_from) = target {
            self.discard_pending(merged_from).await;
        }
        self.clear_code(CodeTarget::PollResponse(response_id)).await;
        let (response_id, response, first, previous_update) = done;
        Ok(VoteDone {
            poll,
            response_id,
            response,
            effect: VoteEffect::Counted {
                first,
                staged: None,
                editing: Editing::Own,
                previous_update,
            },
        })
    }

    pub(crate) async fn after_vote(
        &self,
        ctx: &Ctx<'_>,
        done: VoteDone,
    ) -> ApiResult<VoteResponse> {
        let VoteDone {
            poll,
            response_id,
            response,
            effect,
        } = done;
        let wants_mail = match &effect {
            VoteEffect::Code(_) | VoteEffect::Confirmed => true,
            VoteEffect::Counted { first, staged, .. } => {
                staged.is_some() || (*first && response.email.is_some())
            }
        };
        let mail = if wants_mail {
            self.poll_mail_or_log(poll.id, &poll.object).await
        } else {
            None
        };
        match effect {
            VoteEffect::Code(code) => {
                if let Some(mail) = &mail {
                    self.send_poll_code(&poll, mail, &response, &code.code)
                        .await;
                }
                Ok(VoteResponse {
                    response_id,
                    token: is_counted(response.status)
                        .then(|| self.edit_token(poll.id, response_id, response.generation))
                        .flatten(),
                    status: response.status.as_str(),
                    verify: Some(self.verify_view(ctx, response_id, &response, &code)?),
                })
            }
            VoteEffect::Counted {
                first,
                staged,
                editing,
                previous_update,
            } => {
                if let Some(mail) = &mail {
                    if let Some(staged) = &staged {
                        self.send_poll_code(&poll, mail, &response, &staged.code)
                            .await;
                    }
                    if first && response.email.is_some() {
                        self.send_poll_edit_link(&poll, mail, response_id, &response)
                            .await;
                    }
                }
                self.notify_vote(&poll, response_id, &response, previous_update, ctx.now)
                    .await;
                if poll.object.auto_finalize == PollAutoFinalize::AllResponded {
                    self.check_consensus(&poll, ctx.now).await;
                }
                Ok(VoteResponse {
                    response_id,
                    token: match editing {
                        Editing::Own => self.edit_token(poll.id, response_id, response.generation),
                        Editing::Other => None,
                    },
                    status: response.status.as_str(),
                    verify: staged
                        .map(|staged| self.verify_view(ctx, response_id, &response, &staged))
                        .transpose()?,
                })
            }
            VoteEffect::Confirmed => {
                if let Some(mail) = &mail {
                    self.send_poll_edit_link(&poll, mail, response_id, &response)
                        .await;
                }
                Ok(VoteResponse {
                    response_id,
                    token: self.edit_token(poll.id, response_id, response.generation),
                    status: response.status.as_str(),
                    verify: None,
                })
            }
        }
    }

    fn verify_view(
        &self,
        ctx: &Ctx<'_>,
        response_id: Id,
        response: &PollResponse,
        code: &SentCode,
    ) -> ApiResult<VerifyView> {
        let since = match response.status {
            PollResponseStatus::Pending => response.updated_at.map_or(ctx.now, |at| {
                u64::try_from(at.timestamp()).unwrap_or_default()
            }),
            _ => ctx.now,
        };
        let held_until =
            since.saturating_add(self.core.groupware.scheduling.poll.pending_vote_expiry);
        Ok(VerifyView {
            token: LinkToken::PollVerify {
                response_id: response_id.id(),
                expires: held_until,
            }
            .encode(self.link_cipher()?)
            .ok_or(ApiError::NotAvailable)?,
            expires: code.expires,
            email: code_address(response).unwrap_or_default().to_string(),
            held_until,
        })
    }

    pub(crate) async fn poll_resend_response(
        &self,
        ctx: &Ctx<'_>,
        request: ResendRequest,
    ) -> ApiResult<VoteResponse> {
        let (response_id, poll_id) = self.verify_target(ctx, &request.token).await?;
        self.guard_write(ctx, PowAction::Vote, poll_id.id(), request.pow.as_ref())
            .await?;
        let lease = self.poll_lease(poll_id).await?;
        let result = self.poll_resend_locked(ctx, response_id, poll_id).await;
        lease.release().await;
        self.after_vote(ctx, result?).await
    }

    async fn poll_resend_locked(
        &self,
        ctx: &Ctx<'_>,
        response_id: Id,
        poll_id: Id,
    ) -> ApiResult<VoteDone> {
        let response = self
            .load_fresh::<PollResponse>(response_id)
            .await?
            .filter(|response| awaits_code(&response.object))
            .ok_or(ApiError::NotAvailable)?;
        let poll = self
            .load_fresh::<Poll>(poll_id)
            .await?
            .ok_or(ApiError::NotAvailable)?;
        ensure_open(&poll.object, ctx.now)?;
        if !self.poll_runs(&poll.object).await? {
            return Err(ApiError::NotAvailable);
        }
        if let Some(email) = code_address(&response.object) {
            self.guard_address(email).await?;
            self.guard_code_send(poll_id.id(), email).await?;
        }
        let code = self
            .issue_poll_code(
                ctx,
                response_id,
                self.core.groupware.scheduling.poll.code_expiry,
            )
            .await?;
        Ok(VoteDone {
            poll,
            response_id,
            response: response.object,
            effect: VoteEffect::Code(code),
        })
    }

    pub(crate) async fn recover_response(
        &self,
        ctx: &Ctx<'_>,
        request: RecoverRequest,
    ) -> ApiResult<Empty> {
        let ip_count = self.guard_write_ip(ctx).await?;
        let poll = self.public_poll(ctx, &request.path).await?;
        self.guard_write_target(
            ctx,
            PowAction::Recover,
            poll.id.id(),
            request.pow.as_ref(),
            ip_count,
        )
        .await?;
        let Some(email) = request
            .email
            .as_deref()
            .map(str::trim)
            .filter(|email| email.len() <= LIMIT_EMAIL)
            .and_then(sanitize_envelope_address)
        else {
            return Err(ApiError::invalid("email", "format"));
        };
        self.guard_address(&email).await?;
        let ids = self
            .registry()
            .query::<Vec<Id>>(
                RegistryQuery::new(ObjectType::PollResponse)
                    .equal(Property::Email, email.as_str())
                    .equal(Property::PollId, poll.id.id()),
            )
            .await?;
        for id in ids {
            if let Some(response) = self.load::<PollResponse>(id).await?
                && response.object.poll_id == poll.id
                && is_counted(response.object.status)
            {
                if let Some(mail) = self.poll_mail_or_log(poll.id, &poll.object).await {
                    self.send_poll_edit_link(&poll, &mail, id, &response.object)
                        .await;
                }
                break;
            }
        }
        Ok(Empty {})
    }

    async fn identity(&self, account_id: u32) -> trc::Result<Identity> {
        Ok(Identity {
            account_id,
            name: self.account_display_name(account_id).await?,
            addresses: self.account_info(account_id).await?.addresses().to_vec(),
        })
    }

    async fn token_target(
        &self,
        poll: &Loaded<Poll>,
        token: &str,
        other: Option<Id>,
    ) -> ApiResult<(Loaded<PollResponse>, Editing)> {
        let Some(LinkToken::PollEdit(claim)) = LinkToken::decode(self.link_cipher()?, token) else {
            return Err(ApiError::NotAvailable);
        };
        if claim.poll_id != poll.id.id() {
            return Err(ApiError::NotAvailable);
        }
        let own = self
            .load_fresh::<PollResponse>(Id::new(claim.response_id))
            .await?
            .filter(|response| {
                response.object.poll_id == poll.id
                    && response.object.generation == claim.generation
                    && is_counted(response.object.status)
            })
            .ok_or(ApiError::NotAvailable)?;
        match other {
            Some(other) if other != own.id => self.other_response(poll, other).await,
            _ => Ok((own, Editing::Own)),
        }
    }

    async fn other_response(
        &self,
        poll: &Loaded<Poll>,
        id: Id,
    ) -> ApiResult<(Loaded<PollResponse>, Editing)> {
        if poll.object.edit_policy != PollEditPolicy::Any {
            return Err(ApiError::Forbidden);
        }
        self.load_fresh::<PollResponse>(id)
            .await?
            .filter(|response| {
                response.object.poll_id == poll.id && is_counted(response.object.status)
            })
            .map(|response| (response, Editing::Other))
            .ok_or(ApiError::NotAvailable)
    }

    pub(crate) async fn principal_response(
        &self,
        poll_id: Id,
        account_id: u32,
    ) -> trc::Result<Option<Loaded<PollResponse>>> {
        let ids = self
            .registry()
            .query::<Vec<Id>>(
                RegistryQuery::new(ObjectType::PollResponse)
                    .equal(Property::PrincipalId, account_id)
                    .equal(Property::PollId, poll_id.id()),
            )
            .await
            .caused_by(trc::location!())?;
        for id in ids {
            if let Some(response) = self.load_fresh::<PollResponse>(id).await?
                && response.object.poll_id == poll_id
                && is_counted(response.object.status)
            {
                return Ok(Some(response));
            }
        }
        Ok(None)
    }

    pub(crate) async fn account_response(
        &self,
        poll_id: Id,
        account_id: u32,
        addresses: &[String],
    ) -> trc::Result<Option<Loaded<PollResponse>>> {
        if let Some(response) = self.principal_response(poll_id, account_id).await? {
            return Ok(Some(response));
        }
        let account = Id::from(account_id);
        for address in addresses {
            if let Some(invitation) = self.invitation_by_email(poll_id, address, None).await?
                && invitation
                    .object
                    .principal_id
                    .is_none_or(|principal| principal == account)
            {
                return Ok(Some(invitation));
            }
        }
        Ok(None)
    }

    async fn invitation_by_email(
        &self,
        poll_id: Id,
        email: &str,
        exclude: Option<Id>,
    ) -> trc::Result<Option<Loaded<PollResponse>>> {
        let ids = self
            .registry()
            .query::<Vec<Id>>(
                RegistryQuery::new(ObjectType::PollResponse)
                    .equal(Property::Email, email.to_ascii_lowercase().as_str())
                    .equal(Property::PollId, poll_id.id()),
            )
            .await
            .caused_by(trc::location!())?;
        for id in ids.into_iter().filter(|id| Some(*id) != exclude) {
            if let Some(response) = self.load_fresh::<PollResponse>(id).await?
                && response.object.poll_id == poll_id
                && response.object.source == PollResponseSource::Invited
                && is_counted(response.object.status)
            {
                return Ok(Some(response));
            }
        }
        Ok(None)
    }

    pub(crate) async fn discard_pending(&self, pending: Loaded<PollResponse>) {
        if let Err(err) = self.delete_response(pending.id).await {
            trc::error!(err.caused_by(trc::location!()));
        }
    }
}

pub(crate) fn ensure_open(poll: &Poll, now: u64) -> ApiResult<()> {
    if poll.status != PollStatus::Open {
        Err(ApiError::Closed {
            reason: None,
            status: Some(poll.status.as_str()),
        })
    } else if deadline_passed(poll, now) {
        Err(ApiError::Closed {
            reason: Some("deadline"),
            status: Some(poll.status.as_str()),
        })
    } else {
        Ok(())
    }
}

pub(crate) fn deadline_passed(poll: &Poll, now: u64) -> bool {
    poll.deadline
        .is_some_and(|deadline| deadline.timestamp() <= i64::try_from(now).unwrap_or(i64::MAX))
}

fn awaits_code(response: &PollResponse) -> bool {
    response.status == PollResponseStatus::Pending || response.pending_email.is_some()
}

fn code_address(response: &PollResponse) -> Option<&str> {
    response
        .pending_email
        .as_deref()
        .or(response.email.as_deref())
}

fn apply_flags(response: &mut PollResponse, request: &VoteRequest, account_id: Option<u32>) {
    if let Some(value) = request.follow_votes {
        response.follow_votes = value;
    }
    if let Some(value) = request.wants_reminders {
        response.wants_reminders = value;
    }
    if let Some(value) = request.wants_final {
        response.wants_final = value;
    }
    if let Some(value) = request.holds
        && account_id.is_some_and(|account_id| response.principal_id == Some(Id::from(account_id)))
    {
        response.holds = value;
    }
}

pub(crate) fn parse_locale(tag: Option<&str>) -> Option<Locale> {
    let tag = tag?;
    Locale::parse(tag).or_else(|| Locale::parse(i18n::locale_or_default(tag).name))
}

fn validate_vote(
    poll: &Poll,
    request: &VoteRequest,
    fill: Fill<'_>,
    generic: bool,
    max_grid_range: u64,
) -> ApiResult<VoteInput> {
    let mut fields: Vec<FieldError> = Vec::new();

    let name = match request
        .name
        .as_deref()
        .map(str::trim)
        .filter(|name| !name.is_empty())
    {
        Some(name) if name.len() > LIMIT_NAME => {
            invalid(&mut fields, "name", "tooLong");
            None
        }
        Some(name) if name.chars().any(char::is_control) => {
            invalid(&mut fields, "name", "format");
            None
        }
        Some(name) => Some(name.to_string()),
        None => match fill {
            Fill::New(Some(identity)) => Some(identity.name.clone()),
            Fill::Existing(_) => None,
            Fill::New(None) => {
                invalid(&mut fields, "name", "required");
                None
            }
        },
    };

    let wants_email = !matches!(fill, Fill::Existing(Editing::Other))
        && (generic || poll.voter_email != PollEmailMode::Off);
    let email = match request
        .email
        .as_deref()
        .map(str::trim)
        .filter(|email| !email.is_empty() && wants_email)
    {
        Some(raw) if raw.len() > LIMIT_EMAIL => {
            invalid(&mut fields, "email", "tooLong");
            None
        }
        Some(raw) => match sanitize_envelope_address(raw) {
            Some(email) => Some(email),
            None => {
                invalid(&mut fields, "email", "format");
                None
            }
        },
        None => match fill {
            Fill::Existing(_) => None,
            Fill::New(Some(identity)) if wants_email && !identity.addresses.is_empty() => identity
                .addresses
                .first()
                .map(|address| address.to_ascii_lowercase()),
            Fill::New(_)
                if generic
                    || poll.voter_email == PollEmailMode::Required
                    || (poll.verify_email && poll.voter_email != PollEmailMode::Off) =>
            {
                invalid(&mut fields, "email", "required");
                None
            }
            _ => None,
        },
    };

    let declined = request.decline.unwrap_or(false);
    let mut votes = VecMap::new();
    let mut availability = None;
    match &poll.kind {
        PollKind::Times(times) => {
            if request.availability.is_some() {
                invalid(&mut fields, "availability", "notAllowed");
            }
            let mut yes = 0u64;
            if declined {
                votes.extend(times.options.iter().map(|(key, option)| {
                    (
                        key.clone(),
                        PollVote {
                            answer: PollAnswer::No,
                            revision: option.revision,
                        },
                    )
                }));
            } else if let Some(answers) = &request.votes {
                if answers.len() > times.options.len() {
                    invalid(&mut fields, "votes", "tooMany");
                    return Err(ApiError::Invalid { fields });
                }
                for (key, value) in answers {
                    let Some(option) = times.options.get(key.as_str()) else {
                        invalid(
                            &mut fields,
                            &format!("votes.{}", truncate_key(key)),
                            "unknown",
                        );
                        continue;
                    };
                    let Some(answer) = PollAnswer::parse(value) else {
                        invalid(
                            &mut fields,
                            &format!("votes.{}", truncate_key(key)),
                            "format",
                        );
                        continue;
                    };
                    if answer == PollAnswer::IfNeedBe && !poll.allow_if_need_be {
                        invalid(
                            &mut fields,
                            &format!("votes.{}", truncate_key(key)),
                            "notAllowed",
                        );
                        continue;
                    }
                    if answer == PollAnswer::Yes {
                        yes += 1;
                    }
                    votes.append(
                        key.clone(),
                        PollVote {
                            answer,
                            revision: option.revision,
                        },
                    );
                }
            }
            if poll.max_votes_per_voter.is_some_and(|max| yes > max) {
                invalid(&mut fields, "votes", "tooMany");
            }
        }
        PollKind::Grid(grid) => {
            if request
                .votes
                .as_ref()
                .is_some_and(|votes| !votes.is_empty())
            {
                invalid(&mut fields, "votes", "notAllowed");
            }
            if !declined && let Some(encoded) = request.availability.as_deref() {
                match GridLayout::new(grid, max_grid_range)
                    .and_then(|layout| Availability::decode(&layout, encoded))
                {
                    Some(decoded) if !decoded.is_blank() => {
                        availability = Some(encoded.to_string());
                    }
                    Some(_) => {}
                    None => invalid(&mut fields, "availability", "format"),
                }
            }
        }
    }

    if fields.is_empty() {
        Ok(VoteInput {
            name,
            email,
            votes,
            availability,
            declined,
        })
    } else {
        Err(ApiError::Invalid { fields })
    }
}

fn truncate_key(key: &str) -> &str {
    key.get(..key.floor_char_boundary(64)).unwrap_or(key)
}
