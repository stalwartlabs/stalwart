/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use common::{
    Server,
    auth::{
        link_token::{LinkToken, RsvpClaim},
        oauth::crypto::SymmetricEncrypt,
    },
};
use encodify::base64::URL_SAFE_NO_PAD;
use std::str::from_utf8;
use store::write::now;
use utils::codec::leb128::Leb128Reader;

const TOKEN_HEADER: &str = "sw1.";
const OAUTH_EPOCH: u64 = 946684800;
const LEGACY_RSVP_GRANT_ID: u8 = 5;

pub(crate) fn legacy_rsvp_url(
    server: &Server,
    token: &str,
    partstat: Option<&str>,
) -> Option<String> {
    let base_url = server.core.groupware.itip_http_rsvp_url.as_ref()?;
    let Some(token) = server
        .core
        .groupware
        .scheduling
        .link_cipher
        .as_ref()
        .and_then(|cipher| {
            LinkToken::Rsvp(open_legacy_rsvp_token(
                &server.core.oauth.token_cipher,
                token,
                now(),
            )?)
            .encode(cipher)
        })
    else {
        return Some(base_url.clone());
    };
    let partstat = partstat.and_then(|partstat| {
        hashify::map_ignore_case!(partstat.as_bytes(), &'static str,
            "ACCEPTED" => "ACCEPTED",
            "DECLINED" => "DECLINED",
            "TENTATIVE" => "TENTATIVE",
        )
        .copied()
    });
    Some(match partstat {
        Some(partstat) => format!("{base_url}#i={token}&m={partstat}"),
        None => format!("{base_url}#i={token}"),
    })
}

fn open_legacy_rsvp_token(cipher: &SymmetricEncrypt, token: &str, now: u64) -> Option<RsvpClaim> {
    let rest = token.strip_prefix(TOKEN_HEADER)?;
    let (body, footer) = rest.split_once('.').unwrap_or((rest, ""));
    let footer = URL_SAFE_NO_PAD.decode(footer.as_bytes()).ok()?;
    let body = URL_SAFE_NO_PAD.decode(body.as_bytes()).ok()?;
    let (nonce, ciphertext) = body.split_at_checked(SymmetricEncrypt::NONCE_LEN)?;
    let payload = cipher.decrypt_with_aad(ciphertext, nonce, &footer).ok()?;

    let mut bytes = payload.as_slice();
    let account_id: u32 = bytes.read_leb128()?;
    let [LEGACY_RSVP_GRANT_ID, rest @ ..] = bytes else {
        return None;
    };
    bytes = rest;
    let issued_at: u64 = bytes.read_leb128()?;
    let expiry: u64 = bytes.read_leb128()?;
    let _credential_version: u64 = bytes.read_leb128()?;
    let grant: u64 = bytes.read_leb128()?;
    if grant != 0 || issued_at.saturating_add(OAUTH_EPOCH) > now {
        return None;
    }
    let (attendee, document_id) = from_utf8(bytes).ok()?.rsplit_once(';')?;

    Some(RsvpClaim {
        account_id,
        document_id: document_id.parse().ok()?,
        attendee: attendee.to_string(),
        expires: expiry.saturating_add(OAUTH_EPOCH),
    })
}

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../stalwart-tests/unit/http/src/legacy_rsvp/tests.rs"]
mod tests;
