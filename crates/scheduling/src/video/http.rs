/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use reqwest::{Method, header::CONTENT_TYPE};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::{
    fmt::{Display, Write},
    sync::Arc,
    time::Duration,
};
use types::id::Id;
#[cfg(not(feature = "enterprise"))]
use utils::outbound::OutboundPolicy;
#[cfg(feature = "enterprise")]
use utils::outbound::OutboundTarget;
use utils::{
    HttpLimitResponse,
    http::http1_client_builder,
    outbound::{OutboundClient, Redirects, TrustedDestinations},
};

pub(super) const PROVIDER_TIMEOUT: Duration = Duration::from_secs(10);
const CREATE_DEADLINE: Duration = Duration::from_secs(20);
pub(super) const MAX_RESPONSE: usize = 64 * 1024;
const MAX_ERROR_BODY: usize = 4 * 1024;

pub(super) enum Auth<'x> {
    Basic { user: &'x str, secret: &'x str },
    Bearer(&'x str),
    Header(&'static str, &'x str),
}

pub(super) enum Body {
    Empty,
    Json(Vec<u8>),
    Form(String),
}

#[derive(Debug)]
pub(super) enum CallError {
    Secret(String),
    Transport(String),
    Status { status: u16, code: Option<i64> },
    Decode,
}

#[derive(Deserialize)]
struct ErrorBody {
    code: Option<i64>,
}

impl CallError {
    pub(super) fn is_not_found(&self) -> bool {
        matches!(self, CallError::Status { status: 404, .. })
    }

    pub(super) fn report(&self, provider_id: Id, details: &'static str) {
        match self {
            CallError::Status { status, code } => trc::event!(
                Scheduling(trc::SchedulingEvent::VideoProviderError),
                Id = provider_id.id(),
                Details = details,
                Code = *status,
                Reason = *code,
            ),
            CallError::Secret(reason) | CallError::Transport(reason) => trc::event!(
                Scheduling(trc::SchedulingEvent::VideoProviderError),
                Id = provider_id.id(),
                Details = details,
                Reason = reason.clone(),
            ),
            CallError::Decode => trc::event!(
                Scheduling(trc::SchedulingEvent::VideoProviderError),
                Id = provider_id.id(),
                Details = details,
                Reason = "Invalid response",
            ),
        }
    }
}

impl Body {
    pub(super) fn json(value: &impl Serialize) -> Result<Self, CallError> {
        serde_json::to_vec(value)
            .map(Body::Json)
            .map_err(|_| CallError::Decode)
    }
}

#[cfg_attr(not(feature = "enterprise"), allow(unused_variables))]
pub(super) fn provider_client(
    url: &str,
    tenant_owned: bool,
    trusted: &Arc<TrustedDestinations>,
) -> OutboundClient {
    #[cfg(stalwart_tests)]
    let allow_invalid_certs =
        url.starts_with("https://localhost") || url.starts_with("https://127.0.0.1");
    #[cfg(not(stalwart_tests))]
    let allow_invalid_certs = false;

    // SPDX-SnippetBegin
    // SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
    // SPDX-License-Identifier: LicenseRef-SEL
    #[cfg(feature = "enterprise")]
    let access = trusted.tenant_access(tenant_owned, OutboundTarget::Url(url));
    // SPDX-SnippetEnd
    #[cfg(not(feature = "enterprise"))]
    let access = OutboundPolicy::Trusted;

    OutboundClient::new(
        http1_client_builder(allow_invalid_certs).timeout(PROVIDER_TIMEOUT),
        access,
        Redirects::None,
    )
}

pub(super) async fn call(
    client: &OutboundClient,
    method: Method,
    url: &str,
    auth: Auth<'_>,
    body: Body,
) -> Result<Vec<u8>, CallError> {
    let request = client.request(method, url).map_err(transport)?;
    let request = match auth {
        Auth::Basic { user, secret } => request.basic_auth(user, Some(secret)),
        Auth::Bearer(token) => request.bearer_auth(token),
        Auth::Header(name, value) => request.header(name, value),
    };
    let request = match body {
        Body::Empty => request,
        Body::Json(body) => request.header(CONTENT_TYPE, "application/json").body(body),
        Body::Form(body) => request
            .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(body),
    };
    let response = request.send().await.map_err(transport)?;
    let status = response.status();
    if status.is_success() {
        return match response.bytes_with_limit(MAX_RESPONSE).await {
            Ok(Some(body)) => Ok(body),
            Ok(None) => Err(CallError::Decode),
            Err(err) => Err(transport(err)),
        };
    }
    let code = response
        .bytes_prefix(MAX_ERROR_BODY)
        .await
        .ok()
        .and_then(|body| serde_json::from_slice::<ErrorBody>(&body).ok())
        .and_then(|body| body.code);
    Err(CallError::Status {
        status: status.as_u16(),
        code,
    })
}

pub(super) async fn call_json<T: DeserializeOwned>(
    client: &OutboundClient,
    method: Method,
    url: &str,
    auth: Auth<'_>,
    body: Body,
) -> Result<T, CallError> {
    let body = call(client, method, url, auth, body).await?;
    serde_json::from_slice(&body).map_err(|_| CallError::Decode)
}

pub(super) fn with_query(url: &str, name: &str, value: &str) -> String {
    let mut query = form_urlencoded::Serializer::new(String::new());
    query.append_pair(name, value);
    let separator = if url.contains('?') { '&' } else { '?' };
    format!("{url}{separator}{}", query.finish())
}

pub(super) async fn with_deadline<T>(
    future: impl Future<Output = Result<T, CallError>>,
) -> Result<T, CallError> {
    tokio::time::timeout(CREATE_DEADLINE, future)
        .await
        .unwrap_or_else(|_| Err(CallError::Transport("Deadline exceeded".to_string())))
}

pub(super) fn path_segment(value: &str) -> String {
    let mut encoded = String::with_capacity(value.len());
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            encoded.push(char::from(byte));
        } else {
            let _ = write!(encoded, "%{byte:02X}");
        }
    }
    encoded
}

fn transport(err: impl Display) -> CallError {
    CallError::Transport(err.to_string())
}
