/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::{
    RoomSchedule,
    http::{Auth, Body, CallError, call, call_json, path_segment, provider_client},
    truncate_utf16,
};
use registry::schema::structs::VideoProviderOpenVidu;
use reqwest::Method;
use serde::{Deserialize, Serialize};
use std::{borrow::Cow, sync::Arc};
use utils::outbound::{OutboundClient, TrustedDestinations};

const API_KEY_HEADER: &str = "x-api-key";
const MAX_ROOM_NAME_UNITS: usize = 50;
const MIN_DELETION_DELAY: i64 = 3600 + 300;

pub(super) struct OpenViduApi<'x> {
    openvidu: &'x VideoProviderOpenVidu,
    client: OutboundClient,
}

pub(super) struct OpenViduRoom {
    pub id: String,
    pub speaker_url: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct CreateRoom<'x> {
    room_name: &'x str,
    auto_deletion_date: i64,
    auto_deletion_policy: DeletionPolicy,
    config: RoomConfig,
    access: RoomAccess,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct DeletionPolicy {
    with_meeting: &'static str,
    with_recordings: &'static str,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct RoomConfig {
    #[serde(skip_serializing_if = "Option::is_none")]
    max_participants: Option<u64>,
    recording: Enabled,
}

#[derive(Serialize)]
struct RoomAccess {
    anonymous: AnonymousAccess,
    #[serde(skip_serializing_if = "Option::is_none")]
    lock: Option<Enabled>,
}

#[derive(Serialize)]
struct AnonymousAccess {
    moderator: Enabled,
    speaker: Enabled,
    recording: Enabled,
}

#[derive(Serialize)]
struct Enabled {
    enabled: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Room {
    room_id: String,
    access: Access,
}

#[derive(Deserialize)]
struct Access {
    anonymous: AnonymousUrls,
}

#[derive(Deserialize)]
struct AnonymousUrls {
    moderator: AccessUrl,
    speaker: AccessUrl,
}

#[derive(Deserialize)]
struct AccessUrl {
    url: String,
}

impl<'x> OpenViduApi<'x> {
    pub(super) fn new(
        openvidu: &'x VideoProviderOpenVidu,
        tenant_owned: bool,
        trusted: &Arc<TrustedDestinations>,
    ) -> Self {
        OpenViduApi {
            openvidu,
            client: provider_client(&openvidu.api_url, tenant_owned, trusted),
        }
    }

    pub(super) async fn create(
        &self,
        schedule: &RoomSchedule<'_>,
        now: i64,
    ) -> Result<OpenViduRoom, CallError> {
        let recording = self.openvidu.allow_recording;
        let delete_at = schedule
            .end
            .saturating_add(super::JOIN_GRACE)
            .max(now.saturating_add(MIN_DELETION_DELAY));
        let body = Body::json(&CreateRoom {
            room_name: truncate_utf16(schedule.title, MAX_ROOM_NAME_UNITS),
            auto_deletion_date: delete_at.saturating_mul(1000),
            auto_deletion_policy: DeletionPolicy {
                with_meeting: "when_meeting_ends",
                with_recordings: "close",
            },
            config: RoomConfig {
                max_participants: self.openvidu.max_participants,
                recording: Enabled { enabled: recording },
            },
            access: RoomAccess {
                anonymous: AnonymousAccess {
                    moderator: Enabled { enabled: true },
                    speaker: Enabled { enabled: true },
                    recording: Enabled { enabled: recording },
                },
                lock: self.openvidu.lock_room.then_some(Enabled { enabled: true }),
            },
        })?;
        let room: Room = self
            .call_json(Method::POST, &self.rooms_url(), body)
            .await?;
        if !is_room_id(&room.room_id) {
            return Err(CallError::Decode);
        }
        Ok(OpenViduRoom {
            speaker_url: absolute(room.access.anonymous.speaker.url)?,
            id: room.room_id,
        })
    }

    pub(super) async fn moderator_url(&self, room_id: &str) -> Result<String, CallError> {
        let room: Room = self
            .call_json(Method::GET, &self.room_url(room_id), Body::Empty)
            .await?;
        absolute(room.access.anonymous.moderator.url)
    }

    pub(super) async fn delete(&self, room_id: &str) -> Result<(), CallError> {
        let url = format!(
            "{}?withMeeting=force&withRecordings=close",
            self.room_url(room_id)
        );
        let key = self.api_key().await?;
        match call(
            &self.client,
            Method::DELETE,
            &url,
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

    async fn call_json<T: serde::de::DeserializeOwned>(
        &self,
        method: Method,
        url: &str,
        body: Body,
    ) -> Result<T, CallError> {
        let key = self.api_key().await?;
        call_json(
            &self.client,
            method,
            url,
            Auth::Header(API_KEY_HEADER, &key),
            body,
        )
        .await
    }

    async fn api_key(&self) -> Result<Cow<'x, str>, CallError> {
        let provider: &'x _ = self.openvidu;
        provider.api_key.secret().await.map_err(CallError::Secret)
    }

    fn rooms_url(&self) -> String {
        format!(
            "{}/api/v1/rooms",
            self.openvidu.api_url.trim_end_matches('/')
        )
    }

    fn room_url(&self, room_id: &str) -> String {
        format!(
            "{}/api/v1/rooms/{}",
            self.openvidu.api_url.trim_end_matches('/'),
            path_segment(room_id)
        )
    }
}

fn absolute(url: String) -> Result<String, CallError> {
    if url.starts_with("https://") || url.starts_with("http://") {
        Ok(url)
    } else {
        Err(CallError::Decode)
    }
}

fn is_room_id(id: &str) -> bool {
    !id.is_empty()
        && id
            .bytes()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, b'-' | b'_'))
}
