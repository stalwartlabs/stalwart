/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::http::{Auth, Body, CallError, call, call_json, path_segment, provider_client};
use registry::schema::structs::{VideoMiroTalkPresenter, VideoProviderMiroTalk};
use reqwest::Method;
use serde::{Deserialize, Serialize};
use std::{borrow::Cow, sync::Arc};
use utils::outbound::{OutboundClient, TrustedDestinations};

const API_KEY_HEADER: &str = "authorization";
const MIN_TOKEN_MINUTES: i64 = 60;

pub(super) struct MiroTalkApi<'x> {
    mirotalk: &'x VideoProviderMiroTalk,
    client: OutboundClient,
}

#[derive(Serialize)]
struct JoinRequest<'x> {
    room: &'x str,
    #[serde(skip_serializing_if = "Option::is_none")]
    name: Option<&'x str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    token: Option<PresenterToken<'x>>,
}

#[derive(Serialize)]
struct PresenterToken<'x> {
    username: &'x str,
    password: &'x str,
    presenter: bool,
    expire: String,
}

#[derive(Deserialize)]
struct JoinResponse {
    join: String,
}

impl<'x> MiroTalkApi<'x> {
    pub(super) fn new(
        mirotalk: &'x VideoProviderMiroTalk,
        tenant_owned: bool,
        trusted: &Arc<TrustedDestinations>,
    ) -> Self {
        MiroTalkApi {
            mirotalk,
            client: provider_client(&mirotalk.base_url, tenant_owned, trusted),
        }
    }

    pub(super) fn room_url(mirotalk: &VideoProviderMiroTalk, room: &str) -> String {
        format!("{}/join/{room}", mirotalk.base_url.trim_end_matches('/'))
    }

    pub(super) async fn join(
        &self,
        room: &str,
        name: Option<&str>,
        host: bool,
        valid_for: i64,
    ) -> Result<String, CallError> {
        let key = self.api_key().await?;
        let password = match (&self.mirotalk.presenter, host) {
            (VideoMiroTalkPresenter::HostUser(user), true) => Some((
                user.username.as_str(),
                user.password.secret().await.map_err(CallError::Secret)?,
            )),
            _ => None,
        };
        let body = Body::json(&JoinRequest {
            room,
            name,
            token: password
                .as_ref()
                .map(|(username, password)| PresenterToken {
                    username,
                    password,
                    presenter: true,
                    expire: format!("{}m", (valid_for / 60).max(MIN_TOKEN_MINUTES)),
                }),
        })?;
        let response: JoinResponse = call_json(
            &self.client,
            Method::POST,
            &format!("{}/api/v1/join", self.base_url()),
            Auth::Header(API_KEY_HEADER, &key),
            body,
        )
        .await?;
        Ok(response.join)
    }

    pub(super) async fn end(&self, room: &str) -> Result<(), CallError> {
        let key = self.api_key().await?;
        match call(
            &self.client,
            Method::DELETE,
            &format!("{}/api/v1/meeting/{}", self.base_url(), path_segment(room)),
            Auth::Header(API_KEY_HEADER, &key),
            Body::Empty,
        )
        .await
        {
            Ok(_) => Ok(()),
            Err(err) if err.is_not_found() => Ok(()),
            Err(err) => Err(err),
        }
    }

    async fn api_key(&self) -> Result<Cow<'x, str>, CallError> {
        let provider: &'x _ = self.mirotalk;
        provider.api_key.secret().await.map_err(CallError::Secret)
    }

    fn base_url(&self) -> &str {
        self.mirotalk.base_url.trim_end_matches('/')
    }
}
