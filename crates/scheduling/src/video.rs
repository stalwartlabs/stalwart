/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

mod galene;
mod http;
mod mirotalk;
mod openvidu;
mod zoom;

use crate::{Scheduler, objects::Loaded};
use common::{
    Server,
    auth::link_token::{LinkToken, VideoClaim, VideoSource},
};
use galene::GaleneJoin;
use groupware::calendar::working_hours::WorkingHoursHandler;
use http::{CallError, provider_client, with_deadline, with_query};
use jsonwebtoken::{Algorithm, EncodingKey, Header};
use mirotalk::MiroTalkApi;
use openvidu::OpenViduApi;
use percent_encoding::{NON_ALPHANUMERIC, utf8_percent_encode};
use registry::schema::{
    enums::{BookingStatus, PollStatus, VideoChecksumAlgorithm, VideoGuestPolicy},
    structs::{
        Booking, BookingLocation, BookingPage, ConferenceRoom, ConferenceSetting, Poll,
        VideoJitsiAuth, VideoProvider, VideoProviderBigBlueButton, VideoProviderMiroTalk,
        VideoProviderOpenVidu, VideoProviderZoom,
    },
};
use reqwest::Method;
use serde::Serialize;
use sha1::Sha1;
use sha2::{Digest, Sha256, Sha384, Sha512};
use std::{borrow::Cow, sync::Arc, time::Duration};
use store::rand::{RngExt, rng};
use types::id::Id;
use utils::{
    HexEncode, HttpLimitResponse,
    outbound::{OutboundClient, TrustedDestinations},
};
use zoom::ZoomApi;

const JOIN_GRACE: i64 = 86_400;
const BBB_MAX_RESPONSE: usize = 64 * 1024;
const ROOM_ALPHABET: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789";
const PARTICIPANT_NAME: &str = "participant-name";

pub(crate) struct RoomSchedule<'x> {
    pub title: &'x str,
    pub start: i64,
    pub end: i64,
}

enum JoinSource {
    Booking(Booking),
    Poll(Poll),
}

enum Meeting<'x> {
    Page(Option<Id>),
    Title(&'x str),
}

struct JoinView<'x> {
    active: bool,
    start: i64,
    end: i64,
    conference: Option<&'x ConferenceRoom>,
    host_account: u32,
    guest_name: Option<&'x str>,
    meeting: Meeting<'x>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Teardown {
    Cancel,
    Discard,
}

pub(crate) struct RoomTeardown {
    provider_id: Id,
    tenant_owned: bool,
    target: TeardownTarget,
}

enum TeardownTarget {
    Bbb {
        bbb: Box<VideoProviderBigBlueButton>,
        meeting_id: String,
    },
    Zoom {
        zoom: Box<VideoProviderZoom>,
        revision: u64,
        meeting_id: String,
    },
    OpenVidu {
        openvidu: Box<VideoProviderOpenVidu>,
        room_id: String,
    },
    MiroTalk {
        mirotalk: Box<VideoProviderMiroTalk>,
        room: String,
    },
}

impl JoinSource {
    fn view(&self, source: VideoSource) -> Option<JoinView<'_>> {
        match self {
            JoinSource::Booking(booking) => Some(JoinView {
                active: is_active(booking),
                start: booking.start.timestamp(),
                end: booking.end.timestamp(),
                conference: booking.conference.as_ref(),
                host_account: booking
                    .event_account_id
                    .unwrap_or(booking.account_id)
                    .document_id(),
                guest_name: matches!(source, VideoSource::Booking(_))
                    .then_some(booking.booker_name.as_str()),
                meeting: Meeting::Page(booking.page_id),
            }),
            JoinSource::Poll(poll) => {
                let outcome = poll.outcome.as_ref()?;
                let start = outcome.start?.timestamp();
                Some(JoinView {
                    active: matches!(poll.status, PollStatus::Scheduled | PollStatus::Archived),
                    start,
                    end: start.saturating_add(
                        i64::try_from(outcome.duration?.as_secs()).unwrap_or(i64::MAX),
                    ),
                    conference: outcome.conference.as_ref(),
                    host_account: poll.account_id.document_id(),
                    guest_name: None,
                    meeting: Meeting::Title(poll.title.as_str()),
                })
            }
        }
    }
}

impl RoomTeardown {
    fn from_provider(
        provider: Loaded<VideoProvider>,
        room: &ConferenceRoom,
        reason: Teardown,
    ) -> Option<Self> {
        let room_id = room.room_id.as_deref()?;
        let external_id = room.external_id.as_deref();
        let cancel = reason == Teardown::Cancel;
        let common = provider_common(&provider.object);
        if cancel && !common.enable {
            return None;
        }
        let tenant_owned = common.tenant_id.is_some();
        let target = match provider.object {
            VideoProvider::BigBlueButton(bbb) if cancel && bbb.end_on_cancel => {
                TeardownTarget::Bbb {
                    bbb: Box::new(bbb),
                    meeting_id: external_id.unwrap_or(room_id).to_string(),
                }
            }
            VideoProvider::Zoom(zoom) if !cancel || zoom.delete_on_cancel => TeardownTarget::Zoom {
                zoom: Box::new(zoom),
                revision: provider.revision,
                meeting_id: external_id?.to_string(),
            },
            VideoProvider::OpenVidu(openvidu) if !cancel || openvidu.delete_on_cancel => {
                TeardownTarget::OpenVidu {
                    openvidu: Box::new(openvidu),
                    room_id: external_id?.to_string(),
                }
            }
            VideoProvider::MiroTalk(mirotalk) if cancel && mirotalk.end_on_cancel => {
                TeardownTarget::MiroTalk {
                    mirotalk: Box::new(mirotalk),
                    room: room_id.to_string(),
                }
            }
            _ => return None,
        };
        Some(RoomTeardown {
            provider_id: provider.id,
            tenant_owned,
            target,
        })
    }

    pub(crate) fn spawn(self, server: &Server) {
        let server = server.clone();
        tokio::spawn(async move {
            self.run(&server).await;
        });
    }

    async fn run(self, server: &Server) {
        let RoomTeardown {
            provider_id,
            tenant_owned,
            target,
        } = self;
        let trusted = &server.core.network.tenant_trusted_destinations;
        let result = match target {
            TeardownTarget::Bbb { bbb, meeting_id } => {
                match bbb_secret(&bbb, provider_id).await {
                    Ok(secret) => {
                        let query = form_urlencoded::Serializer::new(String::new())
                            .append_pair("meetingID", &meeting_id)
                            .finish();
                        let url = bbb_url(&bbb, &secret, "end", &query);
                        bbb_call(&bbb_client(&bbb, tenant_owned, trusted), &url).await;
                    }
                    Err(err) => {
                        trc::error!(err.caused_by(trc::location!()));
                    }
                }
                Ok(())
            }
            TeardownTarget::Zoom {
                zoom,
                revision,
                meeting_id,
            } => ZoomApi::new(
                &zoom,
                provider_id,
                revision,
                &server.inner.data.video_tokens,
                tenant_owned,
                trusted,
            )
            .delete(&meeting_id)
            .await
            .map_err(|err| (err, "Zoom meeting delete failed")),
            TeardownTarget::OpenVidu { openvidu, room_id } => {
                OpenViduApi::new(&openvidu, tenant_owned, trusted)
                    .delete(&room_id)
                    .await
                    .map_err(|err| (err, "OpenVidu room delete failed"))
            }
            TeardownTarget::MiroTalk { mirotalk, room } => {
                MiroTalkApi::new(&mirotalk, tenant_owned, trusted)
                    .end(&room)
                    .await
                    .map_err(|err| (err, "MiroTalk meeting end failed"))
            }
        };
        if let Err((err, details)) = result {
            err.report(provider_id, details);
        }
    }
}

struct ProviderCommon<'x> {
    enable: bool,
    tenant_id: Option<Id>,
    room_prefix: Option<&'x str>,
    room_name_length: u64,
}

#[derive(Serialize)]
struct JitsiClaims<'x> {
    iss: &'x str,
    aud: &'x str,
    sub: &'x str,
    room: String,
    iat: i64,
    nbf: i64,
    exp: i64,
    context: JitsiContext<'x>,
}

#[derive(Serialize)]
struct JitsiContext<'x> {
    user: JitsiUser<'x>,
}

#[derive(Serialize)]
struct JitsiUser<'x> {
    #[serde(skip_serializing_if = "Option::is_none")]
    name: Option<&'x str>,
    moderator: bool,
}

impl Scheduler<'_> {
    pub(crate) async fn assign_room(
        &self,
        setting: &ConferenceSetting,
        account_id: u32,
        base_url: &str,
        source: VideoSource,
        schedule: &RoomSchedule<'_>,
    ) -> trc::Result<Option<ConferenceRoom>> {
        let provider = match setting {
            ConferenceSetting::Link(link) => {
                return Ok(Some(ConferenceRoom {
                    url: Some(link.url.clone()),
                    join_url: Some(link.url.clone()),
                    host_url: Some(link.url.clone()),
                    ..Default::default()
                }));
            }
            ConferenceSetting::Provider(provider) => {
                let tenant_id = self.account_tenant(account_id).await?;
                match self
                    .usable_provider(provider.provider_id, tenant_id)
                    .await?
                {
                    Some(provider) => provider,
                    None => return Ok(None),
                }
            }
            ConferenceSetting::Default => match self.default_provider(account_id).await? {
                Some(provider) => provider,
                None => return Ok(None),
            },
        };
        let Some(cipher) = self.core.groupware.scheduling.link_cipher.as_ref() else {
            return Ok(None);
        };
        let video_url = |host| {
            LinkToken::Video(VideoClaim { source, host })
                .encode(cipher)
                .map(|token| format!("{base_url}/video/{token}"))
        };
        let provider_id = provider.id;
        let common = provider_common(&provider.object);
        let tenant_owned = common.tenant_id.is_some();
        let room = room_name(common.room_prefix, common.room_name_length);
        let trusted = &self.core.network.tenant_trusted_destinations;
        let (url, external_id, passcode) = match &provider.object {
            VideoProvider::Jitsi(jitsi) => (Some(jitsi_url(&jitsi.base_url, &room)), None, None),
            VideoProvider::UrlTemplate(template) => {
                (Some(template.template.replace("{room}", &room)), None, None)
            }
            VideoProvider::BigBlueButton(_) => (None, Some(room.clone()), None),
            VideoProvider::Galene(galene) => (Some(galene::room_url(galene, &room)), None, None),
            VideoProvider::MiroTalk(mirotalk) => {
                (Some(MiroTalkApi::room_url(mirotalk, &room)), None, None)
            }
            VideoProvider::Zoom(zoom) => {
                let host = match zoom.host_user.as_deref().filter(|host| !host.is_empty()) {
                    Some(host) => Cow::Borrowed(host),
                    None => match self.account_info(account_id).await?.addresses().first() {
                        Some(address) => Cow::Owned(address.clone()),
                        None => {
                            CallError::Secret("Host account has no email address".to_string())
                                .report(provider_id, "Zoom meeting create failed");
                            return Ok(None);
                        }
                    },
                };
                match with_deadline(
                    ZoomApi::new(
                        zoom,
                        provider_id,
                        provider.revision,
                        &self.inner.data.video_tokens,
                        tenant_owned,
                        trusted,
                    )
                    .create(&host, schedule),
                )
                .await
                {
                    Ok(meeting) => (Some(meeting.join_url), Some(meeting.id), meeting.password),
                    Err(err) => {
                        err.report(provider_id, "Zoom meeting create failed");
                        return Ok(None);
                    }
                }
            }
            VideoProvider::OpenVidu(openvidu) => {
                match with_deadline(
                    OpenViduApi::new(openvidu, tenant_owned, trusted)
                        .create(schedule, store::write::now() as i64),
                )
                .await
                {
                    Ok(created) => (Some(created.speaker_url), Some(created.id), None),
                    Err(err) => {
                        err.report(provider_id, "OpenVidu room create failed");
                        return Ok(None);
                    }
                }
            }
        };
        Ok(Some(ConferenceRoom {
            provider_id: Some(provider_id),
            room_id: Some(room),
            url,
            join_url: video_url(false),
            host_url: video_url(true),
            external_id,
            passcode,
        }))
    }

    async fn meeting_title(&self, meeting: &Meeting<'_>) -> trc::Result<Option<String>> {
        Ok(match meeting {
            Meeting::Page(Some(page_id)) => self
                .load::<BookingPage>(*page_id)
                .await?
                .map(|page| page.object.name),
            Meeting::Page(None) => None,
            Meeting::Title(title) => Some(title.to_string()),
        })
    }

    pub(crate) async fn video_redirect(
        &self,
        token: &str,
        now: i64,
    ) -> trc::Result<Option<String>> {
        let Some(LinkToken::Video(claim)) = self
            .core
            .groupware
            .scheduling
            .link_cipher
            .as_ref()
            .and_then(|cipher| LinkToken::decode(cipher, token))
        else {
            return Ok(None);
        };
        let source = match claim.source {
            VideoSource::Booking(id) => match self.load::<Booking>(Id::from(id)).await? {
                Some(booking) => JoinSource::Booking(booking.object),
                None => return Ok(None),
            },
            VideoSource::Session { page_id, start } => {
                let Some(booking) = self
                    .find_session_booking(
                        Id::from(page_id),
                        i64::try_from(start).unwrap_or_default(),
                        None,
                        now,
                        |booking| is_active(booking) && booking.conference.is_some(),
                    )
                    .await?
                else {
                    return Ok(None);
                };
                JoinSource::Booking(booking.object)
            }
            VideoSource::Poll(id) => match self.load::<Poll>(Id::from(id)).await? {
                Some(poll) => JoinSource::Poll(poll.object),
                None => return Ok(None),
            },
        };
        let Some(view) = source.view(claim.source) else {
            return Ok(None);
        };
        if !view.active || now > view.end.saturating_add(JOIN_GRACE) {
            return Ok(None);
        }
        let Some(ConferenceRoom {
            provider_id: Some(provider_id),
            room_id: Some(room),
            url: room_url,
            external_id,
            ..
        }) = view.conference
        else {
            return Ok(None);
        };
        let Some(provider) = self.load::<VideoProvider>(*provider_id).await? else {
            return Ok(None);
        };
        let revision = provider.revision;
        let provider = provider.object;
        let common = provider_common(&provider);
        if !common.enable {
            return Ok(None);
        }
        let tenant_owned = common.tenant_id.is_some();
        let trusted = &self.core.network.tenant_trusted_destinations;
        let host_name = if claim.host {
            Some(self.account_display_name(view.host_account).await?)
        } else {
            None
        };
        let name = host_name.as_deref().or(view.guest_name);
        match &provider {
            VideoProvider::UrlTemplate(template) => {
                Ok(Some(template.template.replace("{room}", room)))
            }
            VideoProvider::Jitsi(jitsi) => {
                let mut url = jitsi_url(&jitsi.base_url, room);
                let title = self.meeting_title(&view.meeting).await?;
                let VideoJitsiAuth::Token(auth) = &jitsi.auth else {
                    jitsi_subject(&mut url, title.as_deref(), claim.host);
                    return Ok(Some(url));
                };
                let secret = auth.app_secret.secret().await.map_err(|err| {
                    trc::EventType::Registry(trc::RegistryEvent::ReadError)
                        .into_err()
                        .id(provider_id.id())
                        .reason(err)
                        .caused_by(trc::location!())
                })?;
                let claims = JitsiClaims {
                    iss: &auth.app_id,
                    aud: &auth.audience,
                    sub: &auth.subject,
                    room: room.to_lowercase(),
                    iat: now,
                    nbf: view.start.saturating_sub(secs(auth.valid_before.0)),
                    exp: token_expiry(now, view.end, secs(auth.valid_after.0)),
                    context: JitsiContext {
                        user: JitsiUser {
                            name,
                            moderator: claim.host,
                        },
                    },
                };
                let jwt = sign_jwt(
                    *provider_id,
                    &Header::new(Algorithm::HS256),
                    &claims,
                    EncodingKey::from_secret(secret.as_bytes()),
                )?;
                url.push_str("?jwt=");
                url.push_str(&jwt);
                jitsi_subject(&mut url, title.as_deref(), claim.host);
                Ok(Some(url))
            }
            VideoProvider::Galene(galene) => {
                let room_url = galene::room_url(galene, room);
                galene::join_url(
                    galene,
                    *provider_id,
                    GaleneJoin {
                        room_url: &room_url,
                        name,
                        host: claim.host,
                        start: view.start,
                        end: view.end,
                        now,
                    },
                )
                .await
                .map(Some)
            }
            VideoProvider::MiroTalk(mirotalk) => {
                match MiroTalkApi::new(mirotalk, tenant_owned, trusted)
                    .join(
                        room,
                        name,
                        claim.host,
                        view.end.saturating_add(JOIN_GRACE).saturating_sub(now),
                    )
                    .await
                {
                    Ok(url) => Ok(Some(url)),
                    Err(err) => {
                        err.report(*provider_id, "MiroTalk join failed");
                        Ok(None)
                    }
                }
            }
            VideoProvider::Zoom(zoom) => {
                if !claim.host {
                    return Ok(room_url.clone());
                }
                let Some(meeting_id) = external_id.as_deref() else {
                    return Ok(None);
                };
                match ZoomApi::new(
                    zoom,
                    *provider_id,
                    revision,
                    &self.inner.data.video_tokens,
                    tenant_owned,
                    trusted,
                )
                .start_url(meeting_id)
                .await
                {
                    Ok(url) => Ok(Some(url)),
                    Err(err) => {
                        err.report(*provider_id, "Zoom start link failed");
                        Ok(None)
                    }
                }
            }
            VideoProvider::OpenVidu(openvidu) => {
                let url = if claim.host {
                    let Some(room_id) = external_id.as_deref() else {
                        return Ok(None);
                    };
                    match OpenViduApi::new(openvidu, tenant_owned, trusted)
                        .moderator_url(room_id)
                        .await
                    {
                        Ok(url) => url,
                        Err(err) => {
                            err.report(*provider_id, "OpenVidu moderator link failed");
                            return Ok(None);
                        }
                    }
                } else {
                    let Some(url) = room_url.clone() else {
                        return Ok(None);
                    };
                    url
                };
                Ok(Some(match name {
                    Some(name) => with_query(&url, PARTICIPANT_NAME, name),
                    None => url,
                }))
            }
            VideoProvider::BigBlueButton(bbb) => {
                let meeting_id = external_id.as_deref().unwrap_or(room);
                let page_name = self.meeting_title(&view.meeting).await?;
                let secret = bbb_secret(bbb, *provider_id).await?;
                let client = bbb_client(bbb, tenant_owned, trusted);
                let create = {
                    let mut query = form_urlencoded::Serializer::new(String::new());
                    query
                        .append_pair("name", page_name.as_deref().unwrap_or(meeting_id))
                        .append_pair("meetingID", meeting_id)
                        .append_pair("record", bool_str(bbb.allow_recording))
                        .append_pair("allowStartStopRecording", bool_str(bbb.allow_recording))
                        .append_pair("autoStartRecording", "false")
                        .append_pair("guestPolicy", guest_policy(bbb.guest_policy));
                    if let Some(max) = bbb.max_participants {
                        query.append_pair("maxParticipants", &max.to_string());
                    }
                    bbb_url(bbb, &secret, "create", &query.finish())
                };
                if !bbb_call(&client, &create).await {
                    trc::event!(
                        Scheduling(trc::SchedulingEvent::MessageFailed),
                        Id = provider_id.id(),
                        Details = "BigBlueButton create call failed",
                    );
                    return Ok(None);
                }
                let mut join = form_urlencoded::Serializer::new(String::new());
                join.append_pair("fullName", name.unwrap_or("Guest"))
                    .append_pair("meetingID", meeting_id)
                    .append_pair("role", if claim.host { "MODERATOR" } else { "VIEWER" });
                if !claim.host && bbb.guest_policy != VideoGuestPolicy::AlwaysAccept {
                    join.append_pair("guest", "true");
                }
                Ok(Some(bbb_url(bbb, &secret, "join", &join.finish())))
            }
        }
    }

    pub(crate) async fn end_room(&self, page_id: Id, booking: &Booking, booking_id: Id, now: i64) {
        if let Err(err) = self.end_room_inner(page_id, booking, booking_id, now).await {
            trc::error!(err.id(booking_id.id()).caused_by(trc::location!()));
        }
    }

    async fn end_room_inner(
        &self,
        page_id: Id,
        booking: &Booking,
        booking_id: Id,
        now: i64,
    ) -> trc::Result<()> {
        let Some(room) = &booking.conference else {
            return Ok(());
        };
        let Some(teardown) = self.room_teardown(room, Teardown::Cancel).await? else {
            return Ok(());
        };
        if self.is_session_room(room)
            && self
                .find_session_booking(
                    page_id,
                    booking.start.timestamp(),
                    Some(booking_id),
                    now,
                    |other| {
                        is_active(other)
                            && other
                                .conference
                                .as_ref()
                                .is_some_and(|other| other.room_id == room.room_id)
                    },
                )
                .await?
                .is_some()
        {
            return Ok(());
        }
        teardown.spawn(self.0);
        Ok(())
    }

    pub(crate) async fn end_poll_room(&self, room: &ConferenceRoom) {
        self.teardown_room(room, Teardown::Cancel).await;
    }

    pub(crate) async fn discard_room(&self, room: &ConferenceRoom) {
        self.teardown_room(room, Teardown::Discard).await;
    }

    pub(crate) async fn replaced_room(
        &self,
        room: &ConferenceRoom,
    ) -> trc::Result<Option<RoomTeardown>> {
        let Some(provider_id) = room.provider_id.filter(|_| room.external_id.is_some()) else {
            return Ok(None);
        };
        Ok(self
            .load::<VideoProvider>(provider_id)
            .await?
            .filter(|provider| is_timed(&provider.object))
            .and_then(|provider| RoomTeardown::from_provider(provider, room, Teardown::Discard)))
    }

    fn is_session_room(&self, room: &ConferenceRoom) -> bool {
        let Some(cipher) = self.core.groupware.scheduling.link_cipher.as_ref() else {
            return true;
        };
        room.join_url
            .as_deref()
            .and_then(|url| url.rsplit_once("/video/"))
            .and_then(|(_, token)| LinkToken::decode(cipher, token))
            .is_none_or(|token| {
                matches!(
                    token,
                    LinkToken::Video(VideoClaim {
                        source: VideoSource::Session { .. },
                        ..
                    })
                )
            })
    }

    async fn teardown_room(&self, room: &ConferenceRoom, reason: Teardown) {
        match self.room_teardown(room, reason).await {
            Ok(Some(teardown)) => teardown.spawn(self.0),
            Ok(None) => {}
            Err(err) => {
                trc::error!(err.caused_by(trc::location!()));
            }
        }
    }

    async fn room_teardown(
        &self,
        room: &ConferenceRoom,
        reason: Teardown,
    ) -> trc::Result<Option<RoomTeardown>> {
        let Some(provider_id) = room.provider_id else {
            return Ok(None);
        };
        Ok(self
            .load::<VideoProvider>(provider_id)
            .await?
            .and_then(|provider| RoomTeardown::from_provider(provider, room, reason)))
    }

    async fn default_provider(
        &self,
        account_id: u32,
    ) -> trc::Result<Option<Loaded<VideoProvider>>> {
        let tenant_id = self.account_tenant(account_id).await?;
        if let Some(id) = self
            .calendar_settings(account_id)
            .await?
            .settings
            .default_video_provider_id
            && let Some(provider) = self.usable_provider(id, tenant_id).await?
        {
            return Ok(Some(provider));
        }
        // SPDX-SnippetBegin
        // SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
        // SPDX-License-Identifier: LicenseRef-SEL
        #[cfg(feature = "enterprise")]
        if let Some(tenant_id) = tenant_id
            && let Some(tenant) = self
                .load::<registry::schema::structs::Tenant>(Id::from(tenant_id))
                .await?
            && let Some(id) = tenant.object.default_video_provider_id
            && let Some(provider) = self.usable_provider(id, Some(tenant_id)).await?
        {
            return Ok(Some(provider));
        }
        // SPDX-SnippetEnd
        match self.core.groupware.scheduling.default_video_provider_id {
            Some(id) => self.usable_provider(id, tenant_id).await,
            None => Ok(None),
        }
    }

    async fn usable_provider(
        &self,
        id: Id,
        tenant_id: Option<u32>,
    ) -> trc::Result<Option<Loaded<VideoProvider>>> {
        Ok(self.load::<VideoProvider>(id).await?.filter(|provider| {
            provider_common(&provider.object).enable && in_tenant(&provider.object, tenant_id)
        }))
    }

    pub(crate) async fn provider_usable(&self, id: Id, account_id: u32) -> trc::Result<bool> {
        let tenant_id = self.account_tenant(account_id).await?;
        self.usable_provider(id, tenant_id)
            .await
            .map(|provider| provider.is_some())
    }

    async fn account_tenant(&self, account_id: u32) -> trc::Result<Option<u32>> {
        // SPDX-SnippetBegin
        // SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
        // SPDX-License-Identifier: LicenseRef-SEL
        #[cfg(feature = "enterprise")]
        {
            Ok(self.account(account_id).await?.tenant_id())
        }
        // SPDX-SnippetEnd
        #[cfg(not(feature = "enterprise"))]
        {
            let _ = account_id;
            Ok(None)
        }
    }
}

fn is_active(booking: &Booking) -> bool {
    matches!(
        booking.status,
        BookingStatus::Confirmed | BookingStatus::RescheduleRequested
    )
}

pub async fn provider_usable(server: &Server, id: Id, account_id: u32) -> trc::Result<bool> {
    Scheduler(server).provider_usable(id, account_id).await
}

fn in_tenant(provider: &VideoProvider, tenant_id: Option<u32>) -> bool {
    provider_common(provider)
        .tenant_id
        .map(|member| member.document_id())
        == tenant_id
}

pub(crate) fn location_provider(location: &BookingLocation) -> Option<Id> {
    match location {
        BookingLocation::Video(video) => conference_provider(&video.conference),
        _ => None,
    }
}

pub(crate) fn conference_provider(setting: &ConferenceSetting) -> Option<Id> {
    match setting {
        ConferenceSetting::Provider(provider) => Some(provider.provider_id),
        _ => None,
    }
}

macro_rules! provider_common {
    ($provider:expr, $($variant:ident),+) => {
        match $provider {
            $(VideoProvider::$variant(p) => ProviderCommon {
                enable: p.enable,
                #[cfg(feature = "enterprise")]
                tenant_id: p.member_tenant_id,
                #[cfg(not(feature = "enterprise"))]
                tenant_id: None,
                room_prefix: p.room_prefix.as_deref(),
                room_name_length: p.room_name_length,
            },)+
        }
    };
}

fn provider_common(provider: &VideoProvider) -> ProviderCommon<'_> {
    provider_common!(
        provider,
        Jitsi,
        BigBlueButton,
        UrlTemplate,
        Zoom,
        OpenVidu,
        Galene,
        MiroTalk
    )
}

fn is_timed(provider: &VideoProvider) -> bool {
    match provider {
        VideoProvider::Zoom(_) | VideoProvider::OpenVidu(_) => true,
        VideoProvider::Jitsi(_)
        | VideoProvider::BigBlueButton(_)
        | VideoProvider::UrlTemplate(_)
        | VideoProvider::Galene(_)
        | VideoProvider::MiroTalk(_) => false,
    }
}

fn room_name(prefix: Option<&str>, length: u64) -> String {
    let prefix = prefix.unwrap_or_default();
    let length = length.clamp(12, 64) as usize;
    let mut rng = rng();
    let mut room = String::with_capacity(prefix.len() + length);
    room.extend(
        prefix
            .chars()
            .filter(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_')),
    );
    room.extend(
        (0..length).map(|_| char::from(ROOM_ALPHABET[rng.random_range(0..ROOM_ALPHABET.len())])),
    );
    room
}

fn truncate_utf16(value: &str, max: usize) -> &str {
    let mut units = 0;
    for (end, ch) in value.char_indices() {
        units += ch.len_utf16();
        if units > max {
            return value.get(..end).unwrap_or(value);
        }
    }
    value
}

fn truncate_chars(value: &str, max: usize) -> &str {
    value
        .char_indices()
        .nth(max)
        .and_then(|(end, _)| value.get(..end))
        .unwrap_or(value)
}

fn sign_jwt(
    provider_id: Id,
    header: &Header,
    claims: &impl Serialize,
    key: jsonwebtoken::errors::Result<EncodingKey>,
) -> trc::Result<String> {
    key.and_then(|key| jsonwebtoken::encode(header, claims, &key))
        .map_err(|err| {
            trc::StoreEvent::UnexpectedError
                .into_err()
                .id(provider_id.id())
                .reason(err)
                .caused_by(trc::location!())
        })
}

fn jitsi_url(base_url: &str, room: &str) -> String {
    format!("{}/{room}", base_url.trim_end_matches('/'))
}

fn jitsi_subject(url: &mut String, title: Option<&str>, host: bool) {
    let Some(title) = title.filter(|title| !title.is_empty()) else {
        return;
    };
    url.push_str(if host {
        "#config.subject="
    } else {
        "#config.localSubject="
    });
    url.extend(utf8_percent_encode(
        &serde_json::Value::from(title).to_string(),
        NON_ALPHANUMERIC,
    ));
}

fn secs(duration: Duration) -> i64 {
    i64::try_from(duration.as_secs()).unwrap_or(i64::MAX / 2)
}

fn token_expiry(now: i64, end: i64, valid_after: i64) -> i64 {
    end.saturating_add(valid_after).max(
        now.saturating_add(valid_after)
            .min(end.saturating_add(JOIN_GRACE)),
    )
}

fn bool_str(value: bool) -> &'static str {
    if value { "true" } else { "false" }
}

fn guest_policy(policy: VideoGuestPolicy) -> &'static str {
    match policy {
        VideoGuestPolicy::AlwaysAccept => "ALWAYS_ACCEPT",
        VideoGuestPolicy::AskModerator => "ASK_MODERATOR",
        VideoGuestPolicy::AlwaysDeny => "ALWAYS_DENY",
    }
}

async fn bbb_secret(bbb: &VideoProviderBigBlueButton, provider_id: Id) -> trc::Result<String> {
    bbb.shared_secret
        .secret()
        .await
        .map(Cow::into_owned)
        .map_err(|err| {
            trc::EventType::Registry(trc::RegistryEvent::ReadError)
                .into_err()
                .id(provider_id.id())
                .reason(err)
                .caused_by(trc::location!())
        })
}

fn bbb_url(bbb: &VideoProviderBigBlueButton, secret: &str, call: &str, query: &str) -> String {
    let input = [call.as_bytes(), query.as_bytes(), secret.as_bytes()];
    let checksum = match bbb.checksum_algorithm {
        VideoChecksumAlgorithm::Sha1 => digest::<Sha1>(&input),
        VideoChecksumAlgorithm::Sha256 => digest::<Sha256>(&input),
        VideoChecksumAlgorithm::Sha384 => digest::<Sha384>(&input),
        VideoChecksumAlgorithm::Sha512 => digest::<Sha512>(&input),
    };
    format!(
        "{}/{call}?{query}&checksum={checksum}",
        bbb.api_url.trim_end_matches('/')
    )
}

fn digest<D: Digest>(input: &[&[u8]]) -> String {
    let mut hasher = D::new();
    for part in input {
        hasher.update(part);
    }
    hasher.finalize().hex_encode()
}

fn bbb_client(
    bbb: &VideoProviderBigBlueButton,
    tenant_owned: bool,
    trusted: &Arc<TrustedDestinations>,
) -> OutboundClient {
    provider_client(&bbb.api_url, tenant_owned, trusted)
}

async fn bbb_call(client: &OutboundClient, url: &str) -> bool {
    let Ok(request) = client.request(Method::GET, url) else {
        return false;
    };
    let Ok(response) = request.send().await else {
        return false;
    };
    if !response.status().is_success() {
        return false;
    }
    match response.bytes_with_limit(BBB_MAX_RESPONSE).await {
        Ok(Some(body)) => body
            .windows(b"<returncode>SUCCESS</returncode>".len())
            .any(|window| window == b"<returncode>SUCCESS</returncode>"),
        _ => false,
    }
}

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../stalwart-tests/unit/scheduling/src/video/tests.rs"]
mod tests;
