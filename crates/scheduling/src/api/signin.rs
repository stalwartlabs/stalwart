/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::{ApiError, ApiResult, Ctx};
use crate::{Scheduler, booking::page::LIMIT_EMAIL};
use common::auth::oauth::{
    client::issuer_for,
    pages::{ExchangeError, PagesClientId, PagesSignIn},
};
use serde::{Deserialize, Serialize};
use std::{borrow::Cow, ops::RangeInclusive};

const MAX_CODE_LEN: usize = 2048;
const VERIFIER_LEN: RangeInclusive<usize> = 43..=128;

#[derive(Debug, Deserialize)]
pub(crate) struct DiscoverRequest {
    email: String,
}

#[derive(Debug, Serialize)]
#[serde(tag = "provider", rename_all = "camelCase")]
pub(crate) enum DiscoverReply<'x> {
    Local {
        issuer: Cow<'x, str>,
    },
    #[serde(rename_all = "camelCase")]
    External {
        issuer: &'x str,
        authorization_endpoint: &'x str,
        scope: &'x str,
        resource: Option<String>,
    },
}

#[derive(Debug, Deserialize)]
pub(crate) struct TokenRequest {
    email: String,
    code: String,
    verifier: String,
    #[serde(default)]
    iss: Option<String>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct TokenReply {
    access_token: String,
    expires_in: Option<u64>,
}

impl Scheduler<'_> {
    pub(crate) async fn signin_discover(
        &self,
        ctx: &Ctx<'_>,
        request: DiscoverRequest,
    ) -> ApiResult<DiscoverReply<'_>> {
        self.guard_read(ctx).await?;
        match self.pages_sign_in(email_domain(&request.email)?).await? {
            PagesSignIn::Local => Ok(DiscoverReply::Local {
                issuer: issuer_for(&self.core.network.http.url_https, ctx.origin()),
            }),
            PagesSignIn::External(external) => Ok(DiscoverReply::External {
                issuer: external.issuer(),
                authorization_endpoint: external.authorization_endpoint(),
                scope: external.scope(),
                resource: PagesClientId::from_origin(ctx.origin())
                    .and_then(|client| self.pages_resource(client)),
            }),
            PagesSignIn::Unsupported => Err(ApiError::NotAvailable),
        }
    }

    pub(crate) async fn signin_token(
        &self,
        ctx: &Ctx<'_>,
        request: TokenRequest,
    ) -> ApiResult<TokenReply> {
        self.guard_write_ip(ctx).await?;
        if request.code.is_empty() || request.code.len() > MAX_CODE_LEN {
            return Err(ApiError::invalid("code", "format"));
        } else if !is_code_verifier(&request.verifier) {
            return Err(ApiError::invalid("verifier", "format"));
        }
        let domain = email_domain(&request.email)?;
        let Some(client) = PagesClientId::from_origin(ctx.origin()) else {
            return Err(ApiError::NotAvailable);
        };
        if !self.is_pages_host(client.authority).await? {
            return Err(ApiError::NotAvailable);
        }
        let PagesSignIn::External(external) = self.pages_sign_in(domain).await? else {
            return Err(ApiError::NotAvailable);
        };
        if !external.accepts_issuer(request.iss.as_deref()) {
            return Err(ApiError::invalid("iss", "notAllowed"));
        }
        let resource = self.pages_resource(client);
        let exchange = match external
            .exchange(
                client,
                resource.as_deref(),
                &request.code,
                &request.verifier,
            )
            .await
        {
            Ok(exchange) => exchange,
            Err(ExchangeError::Rejected) => return Err(ApiError::Expired),
            Err(ExchangeError::Unavailable(err)) => return Err(ApiError::Server(err)),
        };
        if self
            .is_pages_identity_token(external, client, &exchange.access_token)
            .await
        {
            Ok(TokenReply {
                access_token: exchange.access_token,
                expires_in: exchange.expires_in,
            })
        } else {
            Err(ApiError::NotAvailable)
        }
    }
}

fn email_domain(email: &str) -> ApiResult<&str> {
    let email = email.trim();
    email
        .rsplit_once('@')
        .filter(|(local, domain)| {
            email.len() <= LIMIT_EMAIL && !local.is_empty() && !domain.is_empty()
        })
        .map(|(_, domain)| domain)
        .ok_or_else(|| ApiError::invalid("email", "format"))
}

fn is_code_verifier(verifier: &str) -> bool {
    VERIFIER_LEN.contains(&verifier.len())
        && verifier
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~'))
}
