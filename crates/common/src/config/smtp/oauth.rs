/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::USER_AGENT;
use directory::Credentials;
use parking_lot::RwLock;
use registry::schema::structs::{MtaRelayAuth, MtaRelayAuthClient};
use reqwest::{
    Client, Url,
    header::{ACCEPT, CONTENT_TYPE},
    redirect::Policy,
};
use serde::Deserialize;
use std::{
    hash::{Hash, Hasher},
    mem,
    net::IpAddr,
    ptr,
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::sync::Mutex;
use utils::{HttpLimitResponse, http::http_client_builder};

const EXPIRY_SKEW: Duration = Duration::from_secs(60);
const DEFAULT_LIFETIME: u64 = 3600;
const MAX_LIFETIME: u64 = 86400;
const MIN_REFRESH_IN: Duration = Duration::from_secs(1);
const RETRY_AFTER_FAILURE: Duration = Duration::from_secs(30);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_RESPONSE_SIZE: usize = 64 * 1024;
const MAX_ERROR_SIZE: usize = 512;
const MAX_ERROR_CODE_LEN: usize = 64;

#[derive(Clone)]
pub enum RelayAuth {
    Static(Arc<Credentials>),
    OAuth(Arc<OAuthTokenSource>),
    Invalid(Arc<RelayAuthError>),
}

pub struct RelayAuthError {
    pub summary: Box<str>,
    pub details: Box<str>,
}

pub struct OAuthTokenSource {
    username: Option<String>,
    token_url: Url,
    form: Box<str>,
    refresh_token: Option<Box<str>>,
    client: Client,
    state: RwLock<TokenState>,
    rotated_refresh_token: Mutex<Option<Box<str>>>,
}

enum TokenState {
    Empty,
    Valid {
        credentials: Arc<Credentials>,
        issued_at: Instant,
        refresh_at: Instant,
        expires_at: Instant,
    },
    Failed {
        error: Arc<RelayAuthError>,
        retry_at: Instant,
    },
}

#[derive(Deserialize)]
struct TokenResponse {
    access_token: String,
    token_type: Option<String>,
    expires_in: Option<Lifetime>,
    refresh_token: Option<String>,
}

#[derive(Deserialize)]
struct ErrorResponse {
    error: String,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Lifetime {
    Seconds(u64),
    Text(String),
}

impl RelayAuth {
    pub async fn parse(auth: MtaRelayAuth) -> Result<Option<Self>, String> {
        match auth {
            MtaRelayAuth::None => Ok(None),
            MtaRelayAuth::Basic(auth) => {
                Ok(Some(RelayAuth::Static(Arc::new(Credentials::Basic {
                    secret: auth.secret.secret().await?.into_owned(),
                    username: auth.username,
                    mfa_token: None,
                }))))
            }
            MtaRelayAuth::OAuthToken(auth) => {
                Ok(Some(RelayAuth::Static(Arc::new(Credentials::Bearer {
                    token: auth.token.secret().await?.into_owned(),
                    username: auth.username,
                }))))
            }
            MtaRelayAuth::OAuthClient(auth) => OAuthTokenSource::parse(auth)
                .await
                .map(|source| Some(RelayAuth::OAuth(Arc::new(source)))),
        }
    }

    pub async fn credentials(&self) -> Result<Arc<Credentials>, Arc<RelayAuthError>> {
        match self {
            RelayAuth::Static(credentials) => Ok(credentials.clone()),
            RelayAuth::OAuth(source) => source.credentials().await,
            RelayAuth::Invalid(error) => Err(error.clone()),
        }
    }

    pub fn invalidate(&self, credentials: &Credentials) {
        if let RelayAuth::OAuth(source) = self {
            source.invalidate(credentials);
        }
    }

    pub fn invalid(details: String) -> Self {
        RelayAuth::Invalid(Arc::new(RelayAuthError::new(
            "Invalid relay authentication settings",
            details,
        )))
    }
}

impl RelayAuthError {
    fn new(summary: impl Into<Box<str>>, details: impl Into<Box<str>>) -> Self {
        RelayAuthError {
            summary: summary.into(),
            details: details.into(),
        }
    }
}

impl OAuthTokenSource {
    async fn parse(config: MtaRelayAuthClient) -> Result<Self, String> {
        let token_url = Url::parse(&config.token_url)
            .map_err(|err| format!("Invalid OAuth token URL {:?}: {err}", config.token_url))?;
        let is_loopback = token_url
            .host_str()
            .and_then(|host| host.trim_matches(['[', ']']).parse::<IpAddr>().ok())
            .is_some_and(|ip| ip.is_loopback());
        if token_url.scheme() != "https" && !(token_url.scheme() == "http" && is_loopback) {
            return Err(format!(
                "OAuth token URL {:?} must use https",
                config.token_url
            ));
        }
        let client_secret = config.client_secret.secret().await?;
        let refresh_token = config
            .refresh_token
            .secret()
            .await?
            .map(|token| token.into_owned().into_boxed_str());

        let mut form = form_urlencoded::Serializer::new(String::new());
        form.append_pair(
            "grant_type",
            if refresh_token.is_some() {
                "refresh_token"
            } else {
                "client_credentials"
            },
        );
        form.append_pair("client_id", &config.client_id);
        if let Some(secret) = &client_secret {
            form.append_pair("client_secret", secret);
        }
        if let Some(scope) = &config.scope {
            form.append_pair("scope", scope);
        }

        let client = http_client_builder(false)
            .user_agent(USER_AGENT)
            .timeout(REQUEST_TIMEOUT)
            .redirect(Policy::none())
            .pool_max_idle_per_host(0)
            .build()
            .map_err(|err| format!("Failed to build the OAuth HTTP client: {err}"))?;

        Ok(OAuthTokenSource {
            username: config.username,
            token_url,
            form: form.finish().into_boxed_str(),
            refresh_token,
            client,
            state: RwLock::new(TokenState::Empty),
            rotated_refresh_token: Mutex::new(None),
        })
    }

    pub async fn credentials(&self) -> Result<Arc<Credentials>, Arc<RelayAuthError>> {
        match self.cached(Instant::now()) {
            Some(result) => result,
            None => Box::pin(self.refresh()).await,
        }
    }

    async fn refresh(&self) -> Result<Arc<Credentials>, Arc<RelayAuthError>> {
        let mut rotated_refresh_token = self.rotated_refresh_token.lock().await;
        if let Some(result) = self.cached(Instant::now()) {
            return result;
        }

        let response = match self.request(rotated_refresh_token.as_deref()).await {
            Ok(response) => response,
            Err(error) => return self.refresh_failed(error),
        };
        if let Some(token) = response.refresh_token {
            *rotated_refresh_token = Some(token.into_boxed_str());
        }
        let lifetime = Duration::from_secs(
            response
                .expires_in
                .and_then(Lifetime::seconds)
                .unwrap_or(DEFAULT_LIFETIME)
                .min(MAX_LIFETIME),
        );
        let refresh_in = lifetime
            .checked_sub(EXPIRY_SKEW)
            .filter(|refresh_in| !refresh_in.is_zero())
            .unwrap_or(lifetime / 2)
            .max(MIN_REFRESH_IN);
        let credentials = Arc::new(Credentials::Bearer {
            username: self.username.clone(),
            token: response.access_token,
        });
        let now = Instant::now();
        *self.state.write() = TokenState::Valid {
            credentials: credentials.clone(),
            issued_at: now,
            refresh_at: now + refresh_in,
            expires_at: now + lifetime,
        };
        Ok(credentials)
    }

    fn refresh_failed(
        &self,
        error: RelayAuthError,
    ) -> Result<Arc<Credentials>, Arc<RelayAuthError>> {
        let now = Instant::now();
        let retry_at = now + RETRY_AFTER_FAILURE;
        let mut state = self.state.write();
        if let TokenState::Valid {
            credentials,
            refresh_at,
            expires_at,
            ..
        } = &mut *state
            && now < *expires_at
        {
            *refresh_at = retry_at.min(*expires_at);
            return Ok(credentials.clone());
        }
        let error = Arc::new(error);
        *state = TokenState::Failed {
            error: error.clone(),
            retry_at,
        };
        Err(error)
    }

    fn invalidate(&self, credentials: &Credentials) {
        if let TokenState::Valid {
            credentials: cached,
            issued_at,
            refresh_at,
            ..
        } = &mut *self.state.write()
            && ptr::eq(Arc::as_ptr(cached), credentials)
        {
            *refresh_at = (*refresh_at).min(*issued_at + RETRY_AFTER_FAILURE);
        }
    }

    fn cached(&self, now: Instant) -> Option<Result<Arc<Credentials>, Arc<RelayAuthError>>> {
        match &*self.state.read() {
            TokenState::Valid {
                credentials,
                refresh_at,
                ..
            } if now < *refresh_at => Some(Ok(credentials.clone())),
            TokenState::Failed { error, retry_at } if now < *retry_at => Some(Err(error.clone())),
            _ => None,
        }
    }

    async fn request(
        &self,
        rotated_refresh_token: Option<&str>,
    ) -> Result<TokenResponse, RelayAuthError> {
        let mut body = String::from(self.form.as_ref());
        if let Some(refresh_token) = self
            .refresh_token
            .as_deref()
            .map(|configured| rotated_refresh_token.unwrap_or(configured))
        {
            body.push_str("&refresh_token=");
            body.extend(form_urlencoded::byte_serialize(refresh_token.as_bytes()));
        }

        let response = self
            .client
            .post(self.token_url.clone())
            .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
            .header(ACCEPT, "application/json")
            .body(body)
            .send()
            .await
            .map_err(|err| RelayAuthError::new("OAuth token request failed", err.to_string()))?;

        let status = response.status();
        if !status.is_success() {
            let details = response
                .bytes_prefix(MAX_ERROR_SIZE)
                .await
                .unwrap_or_default();
            let summary = match serde_json::from_slice::<ErrorResponse>(&details) {
                Ok(error)
                    if error.error.len() <= MAX_ERROR_CODE_LEN
                        && error.error.bytes().all(|ch| ch.is_ascii_graphic()) =>
                {
                    format!(
                        "OAuth token endpoint returned HTTP {} ({})",
                        status.as_u16(),
                        error.error
                    )
                }
                _ => format!("OAuth token endpoint returned HTTP {}", status.as_u16()),
            };
            return Err(RelayAuthError::new(
                summary,
                String::from_utf8_lossy(&details),
            ));
        }

        let body = response
            .bytes_with_limit(MAX_RESPONSE_SIZE)
            .await
            .map_err(|err| RelayAuthError::new("OAuth token request failed", err.to_string()))?
            .ok_or_else(|| {
                RelayAuthError::new(
                    "Invalid OAuth token response",
                    format!("Response exceeds {MAX_RESPONSE_SIZE} bytes"),
                )
            })?;

        let response: TokenResponse = serde_json::from_slice(&body)
            .map_err(|err| RelayAuthError::new("Invalid OAuth token response", err.to_string()))?;
        match &response.token_type {
            Some(token_type) if !token_type.eq_ignore_ascii_case("bearer") => {
                Err(RelayAuthError::new(
                    "Invalid OAuth token response",
                    format!("Unsupported token type {token_type:?}"),
                ))
            }
            _ => Ok(response),
        }
    }
}

impl Lifetime {
    fn seconds(self) -> Option<u64> {
        match self {
            Lifetime::Seconds(seconds) => Some(seconds),
            Lifetime::Text(text) => text.trim().parse().ok(),
        }
    }
}

impl PartialEq for RelayAuth {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (RelayAuth::Static(a), RelayAuth::Static(b)) => a == b,
            (RelayAuth::OAuth(a), RelayAuth::OAuth(b)) => Arc::ptr_eq(a, b),
            (RelayAuth::Invalid(a), RelayAuth::Invalid(b)) => a.details == b.details,
            _ => false,
        }
    }
}

impl Eq for RelayAuth {}

impl Hash for RelayAuth {
    fn hash<H: Hasher>(&self, state: &mut H) {
        mem::discriminant(self).hash(state);
        match self {
            RelayAuth::Static(credentials) => credentials.hash(state),
            RelayAuth::OAuth(source) => Arc::as_ptr(source).hash(state),
            RelayAuth::Invalid(error) => error.details.hash(state),
        }
    }
}

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../../../stalwart-tests/unit/common/src/config/smtp/oauth/tests.rs"]
mod tests;
