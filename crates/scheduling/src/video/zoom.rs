/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::{
    RoomSchedule,
    http::{Auth, Body, CallError, call, call_json, path_segment, provider_client},
    truncate_chars,
};
use common::cache::video::VideoTokens;
use registry::{
    schema::{enums::VideoZoomGuestEntry, structs::VideoProviderZoom},
    types::datetime::UTCDateTime,
};
use reqwest::Method;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::{
    sync::Arc,
    time::{Duration, Instant},
};
use types::id::Id;
use utils::outbound::{OutboundClient, TrustedDestinations};

const TOKEN_SKEW: Duration = Duration::from_secs(60);
const DEFAULT_TOKEN_LIFETIME: u64 = 3600;
const MAX_TOKEN_LIFETIME: u64 = 3600;
const MAX_TOPIC_CHARS: usize = 200;
const MAX_DURATION_MINUTES: i64 = 1440;
const SCHEDULED_MEETING: u8 = 2;
const MEETING_IN_PROGRESS: i64 = 3002;
const END_MEETING: &[u8] = br#"{"action":"end"}"#;

pub(super) struct ZoomApi<'x> {
    zoom: &'x VideoProviderZoom,
    provider_id: Id,
    revision: u64,
    tokens: &'x VideoTokens,
    tenant_owned: bool,
    trusted: &'x Arc<TrustedDestinations>,
    api_client: OutboundClient,
}

pub(super) struct ZoomMeeting {
    pub id: String,
    pub join_url: String,
    pub password: Option<String>,
}

#[derive(Deserialize)]
struct TokenResponse {
    access_token: String,
    expires_in: Option<u64>,
}

#[derive(Serialize)]
struct CreateMeeting<'x> {
    topic: &'x str,
    #[serde(rename = "type")]
    kind: u8,
    start_time: UTCDateTime,
    duration: i64,
    settings: MeetingSettings,
}

#[derive(Serialize)]
struct MeetingSettings {
    join_before_host: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    jbh_time: Option<u8>,
    waiting_room: bool,
}

#[derive(Deserialize)]
struct CreatedMeeting {
    id: u64,
    join_url: String,
    password: Option<String>,
}

#[derive(Deserialize)]
struct MeetingStart {
    start_url: String,
}

impl<'x> ZoomApi<'x> {
    pub(super) fn new(
        zoom: &'x VideoProviderZoom,
        provider_id: Id,
        revision: u64,
        tokens: &'x VideoTokens,
        tenant_owned: bool,
        trusted: &'x Arc<TrustedDestinations>,
    ) -> Self {
        ZoomApi {
            zoom,
            provider_id,
            revision,
            tokens,
            tenant_owned,
            trusted,
            api_client: provider_client(&zoom.api_url, tenant_owned, trusted),
        }
    }

    pub(super) async fn create(
        &self,
        host: &str,
        schedule: &RoomSchedule<'_>,
    ) -> Result<ZoomMeeting, CallError> {
        let (join_before_host, jbh_time, waiting_room) = match self.zoom.guest_entry {
            VideoZoomGuestEntry::AfterHost => (false, None, false),
            VideoZoomGuestEntry::BeforeHost => (true, Some(0), false),
            VideoZoomGuestEntry::WaitingRoom => (false, None, true),
        };
        let body = serde_json::to_vec(&CreateMeeting {
            topic: truncate_chars(schedule.title, MAX_TOPIC_CHARS),
            kind: SCHEDULED_MEETING,
            start_time: UTCDateTime::from_timestamp(schedule.start),
            duration: schedule
                .end
                .saturating_sub(schedule.start)
                .saturating_add(59)
                .div_euclid(60)
                .clamp(1, MAX_DURATION_MINUTES),
            settings: MeetingSettings {
                join_before_host,
                jbh_time,
                waiting_room,
            },
        })
        .map_err(|_| CallError::Decode)?;
        let url = format!("{}/users/{}/meetings", self.api_url(), path_segment(host));
        let meeting: CreatedMeeting = parse(&self.send(Method::POST, &url, Some(&body)).await?)?;
        Ok(ZoomMeeting {
            id: meeting.id.to_string(),
            join_url: meeting.join_url,
            password: meeting.password.filter(|password| !password.is_empty()),
        })
    }

    pub(super) async fn start_url(&self, meeting_id: &str) -> Result<String, CallError> {
        let url = format!("{}/meetings/{}", self.api_url(), path_segment(meeting_id));
        parse::<MeetingStart>(&self.send(Method::GET, &url, None).await?)
            .map(|meeting| meeting.start_url)
    }

    pub(super) async fn delete(&self, meeting_id: &str) -> Result<(), CallError> {
        let url = format!(
            "{}/meetings/{}?schedule_for_reminder=false",
            self.api_url(),
            path_segment(meeting_id)
        );
        match self.send(Method::DELETE, &url, None).await {
            Err(CallError::Status {
                status: 400,
                code: Some(MEETING_IN_PROGRESS),
            }) => {
                let status = format!(
                    "{}/meetings/{}/status",
                    self.api_url(),
                    path_segment(meeting_id)
                );
                self.send(Method::PUT, &status, Some(END_MEETING)).await?;
                deleted(self.send(Method::DELETE, &url, None).await)
            }
            result => deleted(result),
        }
    }

    fn api_url(&self) -> &str {
        self.zoom.api_url.trim_end_matches('/')
    }

    async fn send(
        &self,
        method: Method,
        url: &str,
        body: Option<&[u8]>,
    ) -> Result<Vec<u8>, CallError> {
        let token = self.token().await?;
        match call(
            &self.api_client,
            method.clone(),
            url,
            Auth::Bearer(&token),
            request_body(body),
        )
        .await
        {
            Err(CallError::Status { status: 401, .. }) => {
                self.tokens.evict(self.provider_id.id(), &token);
                let token = self.token().await?;
                call(
                    &self.api_client,
                    method,
                    url,
                    Auth::Bearer(&token),
                    request_body(body),
                )
                .await
            }
            result => result,
        }
    }

    async fn token(&self) -> Result<Arc<str>, CallError> {
        if let Some(token) = self
            .tokens
            .get(self.provider_id.id(), self.revision, Instant::now())
        {
            return Ok(token);
        }
        let secret = self
            .zoom
            .client_secret
            .secret()
            .await
            .map_err(CallError::Secret)?;
        let form = form_urlencoded::Serializer::new(String::new())
            .append_pair("grant_type", "account_credentials")
            .append_pair("account_id", &self.zoom.zoom_account_id)
            .finish();
        let response: TokenResponse = call_json(
            &provider_client(&self.zoom.token_url, self.tenant_owned, self.trusted),
            Method::POST,
            &self.zoom.token_url,
            Auth::Basic {
                user: &self.zoom.client_id,
                secret: &secret,
            },
            Body::Form(form),
        )
        .await?;
        let lifetime = Duration::from_secs(
            response
                .expires_in
                .unwrap_or(DEFAULT_TOKEN_LIFETIME)
                .min(MAX_TOKEN_LIFETIME),
        );
        let token: Arc<str> = response.access_token.into();
        let now = Instant::now();
        self.tokens.insert(
            self.provider_id.id(),
            self.revision,
            token.clone(),
            now + lifetime.saturating_sub(TOKEN_SKEW),
            now,
        );
        Ok(token)
    }
}

fn parse<T: DeserializeOwned>(body: &[u8]) -> Result<T, CallError> {
    serde_json::from_slice(body).map_err(|_| CallError::Decode)
}

fn deleted(result: Result<Vec<u8>, CallError>) -> Result<(), CallError> {
    match result {
        Ok(_) => Ok(()),
        Err(err) if err.is_not_found() => Ok(()),
        Err(err) => Err(err),
    }
}

fn request_body(body: Option<&[u8]>) -> Body {
    body.map_or(Body::Empty, |body| Body::Json(body.to_vec()))
}
