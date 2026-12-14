/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::{
    LIMIT_COMMENT, has_answered, is_organizer,
    view::{CommentRow, comment_rows},
    vote::ensure_open,
};
use crate::{
    Scheduler,
    api::{ApiError, ApiResult, Ctx, PowSolution, SignIn},
    objects::{Loaded, Saved, Written},
};
use common::auth::link_token::{LinkToken, PowAction};
use registry::{
    schema::structs::{Poll, PollComment, PollResponse},
    types::{EnumImpl, datetime::UTCDateTime},
};
use serde::{Deserialize, Serialize};
use types::id::Id;

const MAX_STORED_COMMENTS: usize = 50;

#[derive(Debug, Deserialize)]
pub(crate) struct CommentRequest {
    pub path: String,
    #[serde(default)]
    pub token: Option<String>,
    #[serde(default)]
    pub text: Option<String>,
    #[serde(default)]
    pub pow: Option<PowSolution>,
}

#[derive(Serialize)]
pub(crate) struct CommentResponse {
    comments: Vec<CommentRow>,
}

struct Author {
    name: String,
    response_id: Option<Id>,
    account_id: Option<Id>,
}

impl Scheduler<'_> {
    pub(crate) async fn poll_comment_response(
        &self,
        ctx: &Ctx<'_>,
        request: CommentRequest,
    ) -> ApiResult<CommentResponse> {
        let ip_count = self.guard_write_ip(ctx).await?;
        let poll = self.public_poll(ctx, &request.path).await?;
        self.guard_write_target(
            ctx,
            PowAction::Comment,
            poll.id.id(),
            request.pow.as_ref(),
            ip_count,
        )
        .await?;
        let lease = self.poll_lease(poll.id).await?;
        let result = self.comment_locked(ctx, poll.id, &request).await;
        lease.release().await;
        let (poll, author) = result?;
        let text = poll
            .object
            .comments
            .values()
            .last()
            .map_or("", |comment| comment.text.as_str());
        self.notify_comment(&poll, &author, text, ctx.now).await;
        Ok(CommentResponse {
            comments: comment_rows(&poll.object),
        })
    }

    async fn comment_locked(
        &self,
        ctx: &Ctx<'_>,
        poll_id: Id,
        request: &CommentRequest,
    ) -> ApiResult<(Loaded<Poll>, String)> {
        let poll = self
            .load_fresh::<Poll>(poll_id)
            .await?
            .ok_or(ApiError::NotAvailable)?;
        if !poll.object.allow_comments {
            return Err(ApiError::Closed {
                reason: None,
                status: Some(poll.object.status.as_str()),
            });
        }
        ensure_open(&poll.object, ctx.now)?;
        let text = request
            .text
            .as_deref()
            .map(str::trim)
            .filter(|text| !text.is_empty())
            .ok_or_else(|| ApiError::invalid("text", "required"))?;
        if text.len() > LIMIT_COMMENT {
            return Err(ApiError::invalid("text", "tooLong"));
        }
        let author = self.comment_author(ctx, &poll, request).await?;
        let mut updated = poll.object.clone();
        let cap = self
            .core
            .groupware
            .scheduling
            .poll
            .max_comments
            .clamp(1, MAX_STORED_COMMENTS);
        let entries = &mut updated.comments.inner_mut().inner;
        if entries.len() >= cap {
            entries.drain(..=entries.len() - cap);
        }
        updated.comments.push(PollComment {
            response_id: author.response_id,
            author_account_id: author.account_id,
            author: author.name.clone(),
            text: text.to_string(),
            created_at: UTCDateTime::from_timestamp(ctx.now as i64),
        });
        let Written {
            saved: Saved::Done,
            new,
            ..
        } = self.save(poll, updated).await?
        else {
            return Err(ApiError::RateLimited { retry_after: 1 });
        };
        Ok((
            Loaded {
                id: poll_id,
                revision: 0,
                object: new,
            },
            author.name,
        ))
    }

    async fn comment_author(
        &self,
        ctx: &Ctx<'_>,
        poll: &Loaded<Poll>,
        request: &CommentRequest,
    ) -> ApiResult<Author> {
        if let Some(token) = request.token.as_deref().filter(|token| !token.is_empty()) {
            let Some(LinkToken::PollEdit(claim)) = LinkToken::decode(self.link_cipher()?, token)
            else {
                return Err(ApiError::NotAvailable);
            };
            let response = self
                .load::<PollResponse>(Id::new(claim.response_id))
                .await?
                .filter(|response| {
                    claim.poll_id == poll.id.id()
                        && response.object.poll_id == poll.id
                        && response.object.generation == claim.generation
                })
                .ok_or(ApiError::NotAvailable)?;
            if has_answered(response.object.status) {
                return Ok(Author {
                    name: response.object.name.clone().unwrap_or_default(),
                    response_id: Some(response.id),
                    account_id: response.object.principal_id,
                });
            }
        }
        let Some(account_id) = self.signed_in_account(ctx, SignIn::Required).await? else {
            return Err(ApiError::Forbidden);
        };
        let addresses = self.account_info(account_id).await?;
        if let Some(response) = self
            .account_response(poll.id, account_id, addresses.addresses())
            .await?
            .filter(|response| has_answered(response.object.status))
        {
            return Ok(Author {
                name: response.object.name.clone().unwrap_or_default(),
                response_id: Some(response.id),
                account_id: Some(Id::from(account_id)),
            });
        }
        if is_organizer(&poll.object, Some(account_id)) {
            return Ok(Author {
                name: self.account_display_name(account_id).await?,
                response_id: None,
                account_id: Some(Id::from(account_id)),
            });
        }
        Err(ApiError::Forbidden)
    }
}
