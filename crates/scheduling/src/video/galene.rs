/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::{secs, sign_jwt, token_expiry};
use encodify::base64::URL_SAFE_NO_PAD;
use jsonwebtoken::{Algorithm, EncodingKey, Header};
use registry::schema::structs::{VideoGaleneKey, VideoProviderGalene};
use serde::Serialize;
use types::id::Id;

const HS256_KEY_LEN: usize = 32;
const GUEST_PERMISSIONS: &[&str] = &["present", "message"];
const HOST_PERMISSIONS: &[&str] = &["op", "present", "message", "caption", "token"];
const HOST_RECORD_PERMISSIONS: &[&str] =
    &["op", "present", "message", "caption", "token", "record"];

pub(super) struct GaleneJoin<'x> {
    pub room_url: &'x str,
    pub name: Option<&'x str>,
    pub host: bool,
    pub start: i64,
    pub end: i64,
    pub now: i64,
}

#[derive(Serialize)]
struct GaleneClaims<'x> {
    #[serde(skip_serializing_if = "Option::is_none")]
    sub: Option<&'x str>,
    aud: &'x str,
    permissions: &'static [&'static str],
    iat: i64,
    nbf: i64,
    exp: i64,
}

pub(super) fn room_url(galene: &VideoProviderGalene, room: &str) -> String {
    format!(
        "{}/group/{}/{room}/",
        galene.base_url.trim_end_matches('/'),
        galene.group.trim_matches('/')
    )
}

pub(super) async fn join_url(
    galene: &VideoProviderGalene,
    provider_id: Id,
    join: GaleneJoin<'_>,
) -> trc::Result<String> {
    let (header, key) = signing_key(galene, provider_id).await?;
    let permissions = match (join.host, galene.allow_recording) {
        (false, _) => GUEST_PERMISSIONS,
        (true, false) => HOST_PERMISSIONS,
        (true, true) => HOST_RECORD_PERMISSIONS,
    };
    let claims = GaleneClaims {
        sub: join.name,
        aud: join.room_url,
        permissions,
        iat: join.now,
        nbf: join.start.saturating_sub(secs(galene.valid_before.0)),
        exp: token_expiry(join.now, join.end, secs(galene.valid_after.0)),
    };
    let jwt = sign_jwt(provider_id, &header, &claims, key)?;
    Ok(format!("{}?token={jwt}", join.room_url))
}

async fn signing_key(
    galene: &VideoProviderGalene,
    provider_id: Id,
) -> trc::Result<(Header, jsonwebtoken::errors::Result<EncodingKey>)> {
    let (algorithm, key_id, key) = match &galene.key {
        VideoGaleneKey::Hs256(key) => {
            let secret = key
                .secret
                .secret()
                .await
                .map_err(|err| key_error(provider_id, err))?;
            let secret = URL_SAFE_NO_PAD
                .decode(secret.trim().as_bytes())
                .ok()
                .filter(|secret| secret.len() == HS256_KEY_LEN)
                .ok_or_else(|| {
                    key_error(
                        provider_id,
                        "Galène HS256 key must be 32 bytes in base64url",
                    )
                })?;
            (
                Algorithm::HS256,
                key.key_id.as_deref(),
                EncodingKey::from_secret(&secret),
            )
        }
        VideoGaleneKey::Es256(key) => {
            let pem = key
                .private_key_pem
                .secret()
                .await
                .map_err(|err| key_error(provider_id, err))?;
            (
                Algorithm::ES256,
                key.key_id.as_deref(),
                EncodingKey::from_ec_pem(pem.as_bytes()),
            )
        }
    };
    let mut header = Header::new(algorithm);
    header.kid = key_id.map(str::to_string);
    Ok((header, key))
}

fn key_error(provider_id: Id, reason: impl std::fmt::Display) -> trc::Error {
    trc::EventType::Registry(trc::RegistryEvent::ReadError)
        .into_err()
        .id(provider_id.id())
        .reason(reason)
        .caused_by(trc::location!())
}
