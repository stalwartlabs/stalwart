/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use common::{
    Server, gateway::discovery::wkd::local_part_hash, storage::encryption::openpgp_key_for,
};
use http_proto::HttpResponse;
use hyper::{
    StatusCode,
    header::{HOST, HeaderMap, HeaderValue},
};
use percent_encoding::percent_decode_str;
use registry::schema::{prelude::ObjectType, structs::PublicKey};
use std::{borrow::Cow, future::Future};
use store::{registry::RegistryQuery, write::now};
use trc::AddContext;
use types::id::Id;

const CACHE_CONTROL: &str = "public, max-age=3600";

#[derive(Debug, PartialEq, Eq)]
pub enum WebKeyRequest<'x> {
    Policy {
        domain: Cow<'x, str>,
    },
    Key {
        domain: Cow<'x, str>,
        local_part: Cow<'x, str>,
    },
}

pub trait WebKeyDirectory: Sync + Send {
    fn handle_web_key_request(
        &self,
        request: Option<WebKeyRequest<'_>>,
    ) -> impl Future<Output = trc::Result<HttpResponse>> + Send;

    fn has_web_key_directory(&self, domain: &str)
    -> impl Future<Output = trc::Result<bool>> + Send;

    fn published_openpgp_key(
        &self,
        local_part: &str,
        domain: &str,
    ) -> impl Future<Output = trc::Result<Option<Vec<u8>>>> + Send;
}

impl WebKeyDirectory for Server {
    async fn handle_web_key_request(
        &self,
        request: Option<WebKeyRequest<'_>>,
    ) -> trc::Result<HttpResponse> {
        let (content_type, body) = match request {
            Some(WebKeyRequest::Policy { domain })
                if self.has_web_key_directory(&domain).await? =>
            {
                ("text/plain", Some(Vec::new()))
            }
            Some(WebKeyRequest::Key { domain, local_part })
                if self.has_web_key_directory(&domain).await? =>
            {
                (
                    "application/octet-stream",
                    self.published_openpgp_key(&local_part, &domain).await?,
                )
            }
            _ => ("", None),
        };

        Ok(match body {
            Some(body) => HttpResponse::new(StatusCode::OK)
                .with_content_type(content_type)
                .with_cache_control(CACHE_CONTROL)
                .with_binary_body(body),
            None => HttpResponse::new(StatusCode::NOT_FOUND).with_no_cache(),
        }
        .with_sandbox_policy()
        .with_cors_unrestricted())
    }

    async fn has_web_key_directory(&self, domain: &str) -> trc::Result<bool> {
        Ok(self
            .domain(domain)
            .await?
            .is_some_and(|domain| domain.has_web_key_directory()))
    }

    async fn published_openpgp_key(
        &self,
        local_part: &str,
        domain: &str,
    ) -> trc::Result<Option<Vec<u8>>> {
        let address = format!("{local_part}@{domain}");
        let Some(account_id) = self.account_id_from_email(&address, false).await? else {
            return Ok(None);
        };

        let mut key_ids = self
            .registry()
            .query::<Vec<Id>>(RegistryQuery::new(ObjectType::PublicKey).with_account(account_id))
            .await
            .caused_by(trc::location!())?;
        key_ids.sort_unstable();

        let now = now();
        for key_id in key_ids.into_iter().rev() {
            if let Some(key) = self
                .registry()
                .object::<PublicKey>(key_id)
                .await
                .caused_by(trc::location!())?
                && key.publish
                && key
                    .expires_at
                    .is_none_or(|expires_at| expires_at.timestamp() > now as i64)
                && key
                    .email_addresses
                    .iter()
                    .any(|candidate| candidate.eq_ignore_ascii_case(&address))
                && let Some(key) = openpgp_key_for(&key.key, &address, now)
            {
                return Ok(Some(key));
            }
        }

        Ok(None)
    }
}

impl<'x> WebKeyRequest<'x> {
    pub fn parse(
        mut path: impl Iterator<Item = &'x str>,
        query: Option<&'x str>,
        headers: &'x HeaderMap<HeaderValue>,
    ) -> Option<Self> {
        match (path.next()?, path.next(), path.next(), path.next()) {
            ("policy", None, _, _) => Some(WebKeyRequest::Policy {
                domain: host_domain(headers)?.into(),
            }),
            ("hu", Some(hash), None, _) => Self::key(host_domain(headers)?.into(), hash, query?),
            (domain, Some("policy"), None, _) => Some(WebKeyRequest::Policy {
                domain: percent_decode(domain)?,
            }),
            (domain, Some("hu"), Some(hash), None) => {
                Self::key(percent_decode(domain)?, hash, query?)
            }
            _ => None,
        }
    }

    fn key(domain: Cow<'x, str>, hash: &str, query: &'x str) -> Option<Self> {
        let local_part = query
            .split('&')
            .find_map(|param| param.strip_prefix("l="))
            .and_then(percent_decode)
            .filter(|value| !value.is_empty())?;
        let matches_hash = local_part_hash(&local_part) == hash
            || (!local_part.is_ascii() && local_part_hash(&local_part.to_lowercase()) == hash);

        matches_hash.then_some(WebKeyRequest::Key { domain, local_part })
    }
}

fn percent_decode(value: &str) -> Option<Cow<'_, str>> {
    percent_decode_str(value).decode_utf8().ok()
}

fn host_domain(headers: &HeaderMap<HeaderValue>) -> Option<&str> {
    let host = headers.get(HOST)?.to_str().ok()?;
    Some(host.rsplit_once(':').map_or(host, |(host, _)| host))
}

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../stalwart-tests/unit/http/src/web_key/tests.rs"]
mod tests;
