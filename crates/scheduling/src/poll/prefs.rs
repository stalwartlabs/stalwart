/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::is_counted;
use crate::{
    Scheduler,
    api::{ApiError, ApiResult, Ctx},
    objects::{Loaded, Saved, Written},
};
use common::{auth::link_token::LinkToken, brand::public::LocalizedBrand};
use registry::{
    schema::{
        prelude::{ObjectType, Property},
        structs::{Poll, PollResponse, PublicOptOut},
    },
    types::datetime::UTCDateTime,
};
use serde::{Deserialize, Serialize};
use trc::AddContext;
use types::id::Id;

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct PrefsRequest {
    pub token: String,
    #[serde(default)]
    pub follow_votes: Option<bool>,
    #[serde(default)]
    pub wants_reminders: Option<bool>,
    #[serde(default)]
    pub wants_final: Option<bool>,
    #[serde(default)]
    pub mute: Option<bool>,
    #[serde(default)]
    pub unsubscribe_all: Option<bool>,
    #[serde(default)]
    pub lang: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct PrefsResponse {
    title: String,
    follow_votes: bool,
    wants_reminders: bool,
    wants_final: bool,
    unsubscribed: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    brand: Option<LocalizedBrand>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum PrefsAccess {
    EditLink,
    MailedLink,
}

impl Scheduler<'_> {
    pub(crate) async fn poll_prefs_response(
        &self,
        ctx: &Ctx<'_>,
        request: PrefsRequest,
    ) -> ApiResult<PrefsResponse> {
        let (claim, access) = match LinkToken::decode(self.link_cipher()?, &request.token) {
            Some(LinkToken::PollEdit(claim)) => (claim, PrefsAccess::EditLink),
            Some(LinkToken::PollPrefs(claim)) => (claim, PrefsAccess::MailedLink),
            _ => return Err(ApiError::NotAvailable),
        };
        if !self.core.groupware.scheduling.poll.enable {
            return Err(ApiError::Disabled);
        }
        self.guard_write_ip(ctx).await?;
        let poll_id = Id::new(claim.poll_id);
        let lease = self.poll_lease(poll_id).await?;
        let result = self
            .prefs_locked(
                ctx,
                poll_id,
                Id::new(claim.response_id),
                claim.generation,
                access,
                &request,
            )
            .await;
        lease.release().await;
        let (mut response, owner_id) = result?;
        response.brand = self.account_brand(owner_id, request.lang).await?;
        Ok(response)
    }

    async fn prefs_locked(
        &self,
        ctx: &Ctx<'_>,
        poll_id: Id,
        response_id: Id,
        generation: u64,
        access: PrefsAccess,
        request: &PrefsRequest,
    ) -> ApiResult<(PrefsResponse, u32)> {
        let response = self
            .load_fresh::<PollResponse>(response_id)
            .await?
            .filter(|response| {
                response.object.poll_id == poll_id
                    && response.object.generation == generation
                    && is_counted(response.object.status)
            })
            .ok_or(ApiError::NotAvailable)?;
        let title = self
            .load::<Poll>(poll_id)
            .await?
            .ok_or(ApiError::NotAvailable)?
            .object
            .title;
        let mut updated = response.object.clone();
        if request.mute == Some(true) {
            updated.follow_votes = false;
            updated.wants_reminders = false;
            updated.wants_final = false;
        }
        if let Some(value) = request.follow_votes {
            updated.follow_votes = value;
        }
        if let Some(value) = request.wants_reminders {
            updated.wants_reminders = value;
        }
        if let Some(value) = request.wants_final {
            updated.wants_final = value;
        }
        let mailed = access == PrefsAccess::MailedLink;
        if !mailed && request.unsubscribe_all.is_some() {
            return Err(ApiError::Forbidden);
        }
        let email = if mailed {
            self.response_address(&response.object).await?
        } else {
            None
        };
        let response = if updated != response.object {
            let id = response.id;
            let Written {
                saved: Saved::Done,
                new,
                ..
            } = self.save(response, updated).await?
            else {
                return Err(ApiError::RateLimited { retry_after: 1 });
            };
            Loaded {
                id,
                revision: 0,
                object: new,
            }
        } else {
            response
        };
        let unsubscribed = match (email, request.unsubscribe_all) {
            (Some(email), Some(value)) => {
                self.set_poll_opt_out(&email, value, ctx.now).await?;
                value
            }
            (Some(email), None) => self.poll_opted_out(&email).await?,
            (None, _) => false,
        };
        Ok((
            PrefsResponse {
                title,
                follow_votes: response.object.follow_votes,
                wants_reminders: response.object.wants_reminders,
                wants_final: response.object.wants_final,
                unsubscribed,
                brand: None,
            },
            response.object.account_id.document_id(),
        ))
    }

    async fn set_poll_opt_out(&self, email: &str, value: bool, now: u64) -> trc::Result<()> {
        let email = email.to_ascii_lowercase();
        let existing = self
            .registry()
            .primary_key(
                ObjectType::PublicOptOut.into(),
                Property::Email,
                email.as_bytes().to_vec(),
            )
            .await
            .caused_by(trc::location!())?;
        match existing {
            Some(id) => {
                if let Some(current) = self.load::<PublicOptOut>(id.id()).await?
                    && current.object.polls != value
                {
                    let mut updated = current.object.clone();
                    updated.polls = value;
                    self.save(current, updated).await?;
                }
            }
            None if value => {
                self.insert(PublicOptOut {
                    email,
                    polls: true,
                    bookings: false,
                    created_at: UTCDateTime::from_timestamp(now as i64),
                })
                .await?;
            }
            None => {}
        }
        Ok(())
    }
}
