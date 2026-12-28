/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

// SPDX-SnippetBegin
// SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
// SPDX-License-Identifier: LicenseRef-SEL
#[cfg(feature = "enterprise")]
pub mod telemetry;
// SPDX-SnippetEnd
pub mod diagnose;

use crate::{
    api::diagnose::{DeliveryStage, DeliveryTarget, spawn_delivery_diagnose},
    auth::{
        authenticate::{Authenticator, HttpAuthenticated, HttpHeaders},
        oauth::{auth::OAuthApiHandler, request_origin},
        permissions::AccountApiHandler,
    },
};
use common::{
    Server,
    auth::{AccessToken, oauth::GrantType},
    manager::application::Resource,
};
use http_body_util::{StreamBody, combinators::BoxBody};
use http_proto::{
    HttpRequest, HttpResponse, HttpSessionData, ToHttpResponse,
    request::{decode_path_element, fetch_body},
};
use hyper::{
    Method, StatusCode,
    header::{self, CONTENT_ENCODING},
};
use jmap::api::{ToJmapHttpResponse, ToRequestError};
use jmap_proto::error::request::RequestError;
use registry::schema::enums::Permission;
use scheduling::api::{ApiRequest, SchedulingApi, rate_limited_reply};
use std::time::Duration;
use utils::url_params::UrlParams;

const MAX_ANONYMOUS_BODY_SIZE: usize = 64 * 1024;

pub trait ManagementApi: Sync + Send {
    fn handle_api_request(
        &self,
        req: &mut HttpRequest,
        session: &HttpSessionData,
    ) -> impl Future<Output = trc::Result<HttpResponse>> + Send;

    fn management_access_token(
        &self,
        req: &HttpRequest,
        session: &HttpSessionData,
    ) -> impl Future<Output = trc::Result<AccessToken>> + Send;
}

impl ManagementApi for Server {
    #[allow(unused_variables)]
    async fn handle_api_request(
        &self,
        req: &mut HttpRequest,
        session: &HttpSessionData,
    ) -> trc::Result<HttpResponse> {
        let is_post = req.method() == Method::POST;
        let path = req.uri().path().split('/').skip(2).collect::<Vec<_>>();

        match path.first().copied().unwrap_or_default() {
            "auth" if is_post => {
                let is_json = req
                    .headers()
                    .get(header::CONTENT_TYPE)
                    .and_then(|value| value.to_str().ok())
                    .is_some_and(|value| {
                        value
                            .split_once(';')
                            .map_or(value, |(media_type, _)| media_type)
                            .trim()
                            .eq_ignore_ascii_case("application/json")
                    });
                if !is_json || req.is_cross_origin() {
                    return Err(trc::ResourceEvent::BadParameters
                        .into_err()
                        .details("Cross-origin or non-JSON sign-in requests are not accepted."));
                }
                self.is_http_anonymous_request_allowed(session.remote_ip)
                    .await?;
                let body = fetch_body(req, MAX_ANONYMOUS_BODY_SIZE, session.session_id)
                    .await
                    .ok_or_else(|| trc::LimitEvent::SizeRequest.into_err())?;
                self.handle_login_request(session, request_origin(req, session), body)
                    .await
            }
            "auth" if path.get(1).copied() == Some("client") => {
                self.is_http_anonymous_request_allowed(session.remote_ip)
                    .await?;
                self.handle_client_info_request(
                    session,
                    request_origin(req, session),
                    req.uri().query().unwrap_or_default(),
                )
                .await
            }
            "booking" | "poll" | "pow" | "rsvp" | "signin" if is_post => {
                if let Err(err) = self
                    .is_http_anonymous_request_allowed(session.remote_ip)
                    .await
                {
                    if !err.matches(trc::EventType::Limit(trc::LimitEvent::TooManyRequests)) {
                        return Err(err);
                    }
                    let reply =
                        rate_limited_reply(err.value_as_uint(trc::Key::Expires).unwrap_or(1));
                    trc::error!(err.span_id(session.session_id));
                    return Ok(HttpResponse::new(StatusCode::TOO_MANY_REQUESTS)
                        .with_no_store()
                        .with_content_type("application/json; charset=utf-8")
                        .with_text_body(reply.body));
                }
                let body = fetch_body(req, MAX_ANONYMOUS_BODY_SIZE, session.session_id)
                    .await
                    .ok_or_else(|| trc::LimitEvent::SizeRequest.into_err())?;
                let endpoint = req.uri().path().strip_prefix("/api/").unwrap_or_default();
                let bearer = req
                    .headers()
                    .get(header::AUTHORIZATION)
                    .and_then(|value| value.to_str().ok())
                    .and_then(|value| value.strip_prefix("Bearer "))
                    .map(str::trim);
                let origin = request_origin(req, session);
                let reply = Box::pin(self.handle_scheduling_api(ApiRequest {
                    endpoint,
                    body: &body,
                    remote_ip: session.remote_ip,
                    host: origin.authority,
                    is_tls: origin.is_tls,
                    bearer,
                }))
                .await;
                Ok(
                    HttpResponse::new(StatusCode::from_u16(reply.status).unwrap_or(StatusCode::OK))
                        .with_no_store()
                        .with_content_type("application/json; charset=utf-8")
                        .with_text_body(reply.body),
                )
            }
            "discover" => {
                if let Some(email) = path.get(1).copied() {
                    self.is_http_anonymous_request_allowed(session.remote_ip)
                        .await?;
                    self.handle_discover_request(
                        session,
                        request_origin(req, session),
                        decode_path_element(email).as_ref(),
                    )
                    .await
                } else {
                    Err(trc::ResourceEvent::NotFound.into_err())
                }
            }
            "account" => {
                // Authenticate request
                let HttpAuthenticated {
                    in_flight: _in_flight,
                    access_token,
                    ..
                } = self.authenticate_headers(req, session).await?;
                self.handle_account_request(&access_token).await
            }
            "schema" => {
                // Authenticate request
                let HttpAuthenticated {
                    in_flight: _in_flight,
                    access_token,
                    ..
                } = self.authenticate_headers(req, session).await?;
                // SPDX-SnippetBegin
                // SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
                // SPDX-License-Identifier: LicenseRef-SEL
                #[cfg(feature = "enterprise")]
                static SCHEMA_JSON: &[u8] =
                    include_bytes!("../../../../resources/schema/schema.json.gz");
                #[cfg(feature = "enterprise")]
                const SCHEMA_HASH: &str =
                    include_str!("../../../../resources/schema/schema.json.sha256");
                // SPDX-SnippetEnd

                #[cfg(not(feature = "enterprise"))]
                static SCHEMA_JSON: &[u8] =
                    include_bytes!("../../../../resources/schema/schema_oss.json.gz");
                #[cfg(not(feature = "enterprise"))]
                const SCHEMA_HASH: &str =
                    include_str!("../../../../resources/schema/schema_oss.json.sha256");

                if path.get(1).is_some_and(|hash| hash == &SCHEMA_HASH) {
                    Ok(Resource::new("application/json", SCHEMA_JSON)
                        .into_http_response()
                        .with_immutable_cache()
                        .with_header(CONTENT_ENCODING, "gzip"))
                } else {
                    Ok(HttpResponse::redirect(format!("/api/schema/{SCHEMA_HASH}")))
                }
            }
            "token" => {
                let access_token = self.management_access_token(req, session).await?;
                let account_id = access_token.account_id();
                match path.get(1).copied() {
                    // SPDX-SnippetBegin
                    // SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
                    // SPDX-License-Identifier: LicenseRef-SEL
                    #[cfg(feature = "enterprise")]
                    Some("tracing") if self.core.is_enterprise_edition() => {
                        // Validate the access token
                        access_token.enforce_permission(Permission::LiveTracing)?;

                        // Issue a live telemetry token valid for 60 seconds
                        Ok(HttpResponse::new(StatusCode::OK)
                            .with_no_cache()
                            .with_text_body(
                                self.encode_access_token(
                                    GrantType::LiveTracing,
                                    account_id,
                                    self.account(account_id).await?.name(),
                                    60,
                                    None,
                                    None,
                                )
                                .await?,
                            ))
                    }
                    #[cfg(feature = "enterprise")]
                    Some("metrics") if self.core.is_enterprise_edition() => {
                        // Validate the access token
                        access_token.enforce_permission(Permission::LiveMetrics)?;

                        // Issue a live telemetry token valid for 60 seconds
                        Ok(HttpResponse::new(StatusCode::OK)
                            .with_no_cache()
                            .with_text_body(
                                self.encode_access_token(
                                    GrantType::LiveMetrics,
                                    account_id,
                                    self.account(account_id).await?.name(),
                                    60,
                                    None,
                                    None,
                                )
                                .await?,
                            ))
                    }
                    // SPDX-SnippetEnd
                    Some("delivery") => {
                        // Validate the access token
                        access_token.enforce_permission(Permission::LiveDeliveryTest)?;

                        // Issue a live telemetry token valid for 60 seconds
                        Ok(HttpResponse::new(StatusCode::OK)
                            .with_no_cache()
                            .with_text_body(
                                self.encode_access_token(
                                    GrantType::LiveDelivery,
                                    account_id,
                                    self.account(account_id).await?.name(),
                                    60,
                                    None,
                                    None,
                                )
                                .await?,
                            ))
                    }
                    Some("tracing") | Some("metrics") => {
                        Err(trc::ResourceEvent::NotFound
                            .ctx(trc::Key::Details, "Enterprise feature"))
                    }
                    _ => Err(trc::ResourceEvent::NotFound.into_err()),
                }
            }
            "live" => {
                let access_token = self.management_access_token(req, session).await?;
                let params = UrlParams::new(req.uri().query());
                let account_id = access_token.account_id();

                match (
                    path.get(1).copied().unwrap_or_default(),
                    path.get(2).copied(),
                    req.method(),
                ) {
                    ("delivery", Some(target), &Method::GET) => {
                        // Validate the access token
                        access_token.enforce_permission(Permission::LiveDeliveryTest)?;

                        let timeout = Duration::from_secs(
                            params
                                .parse::<u64>("timeout")
                                .filter(|interval| *interval >= 1)
                                .unwrap_or(30),
                        );

                        let target = DeliveryTarget::parse(&decode_path_element(target))
                            .ok_or_else(|| {
                                trc::ResourceEvent::BadParameters
                                    .into_err()
                                    .details("Invalid delivery target")
                            })?;
                        let mut rx = spawn_delivery_diagnose(self.clone(), target, timeout);

                        Ok(HttpResponse::new(StatusCode::OK)
                            .with_content_type("text/event-stream")
                            .with_cache_control("no-store")
                            .with_stream_body(BoxBody::new(StreamBody::new(
                                async_stream::stream! {
                                    while let Some(stage) = rx.recv().await {
                                        yield Ok(stage.to_frame());
                                    }
                                    yield Ok(DeliveryStage::Completed.to_frame());
                                },
                            ))))
                    }
                    // SPDX-SnippetBegin
                    // SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
                    // SPDX-License-Identifier: LicenseRef-SEL
                    #[cfg(feature = "enterprise")]
                    ("tracing", _, &Method::GET) if self.core.is_enterprise_edition() => {
                        use crate::api::telemetry::TelemetryApi;

                        self.handle_telemetry_api_request(req, true, &access_token)
                            .await
                    }
                    #[cfg(feature = "enterprise")]
                    ("metrics", _, &Method::GET) if self.core.is_enterprise_edition() => {
                        use crate::api::telemetry::TelemetryApi;

                        self.handle_telemetry_api_request(req, false, &access_token)
                            .await
                    }
                    // SPDX-SnippetEnd
                    ("tracing" | "metrics", _, &Method::GET) => {
                        Err(trc::ResourceEvent::NotFound
                            .ctx(trc::Key::Details, "Enterprise feature"))
                    }
                    _ => Err(trc::ResourceEvent::NotFound.into_err()),
                }
            }
            _ => Err(trc::ResourceEvent::NotFound.into_err()),
        }
    }

    async fn management_access_token(
        &self,
        req: &HttpRequest,
        session: &HttpSessionData,
    ) -> trc::Result<AccessToken> {
        let params = UrlParams::new(req.uri().query());
        if let Some(token) = params.get("token") {
            let path = req.uri().path();
            let grant = if path.starts_with("/api/live/delivery") {
                Some((GrantType::LiveDelivery, Permission::LiveDeliveryTest))
            } else {
                // SPDX-SnippetBegin
                // SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
                // SPDX-License-Identifier: LicenseRef-SEL
                #[cfg(feature = "enterprise")]
                {
                    if self.core.is_enterprise_edition() {
                        if path.starts_with("/api/live/tracing") {
                            Some((GrantType::LiveTracing, Permission::LiveTracing))
                        } else if path.starts_with("/api/live/metrics") {
                            Some((GrantType::LiveMetrics, Permission::LiveMetrics))
                        } else {
                            None
                        }
                    } else {
                        None
                    }
                }
                // SPDX-SnippetEnd
                #[cfg(not(feature = "enterprise"))]
                {
                    None
                }
            };

            if let Some((grant_type, permission)) = grant {
                self.validate_access_token(grant_type.into(), token)
                    .await
                    .map(|token_info| {
                        AccessToken::from_permissions(token_info.account_id, [permission])
                    })
            } else {
                self.authenticate_headers(req, session)
                    .await
                    .map(|auth| auth.access_token)
            }
        } else {
            self.authenticate_headers(req, session)
                .await
                .map(|auth| auth.access_token)
        }
    }
}

pub trait ToManageHttpResponse {
    fn into_http_response(
        self,
        challenge: AuthChallenge,
        resource_metadata: impl FnOnce() -> String,
    ) -> HttpResponse;
}

impl ToManageHttpResponse for &trc::Error {
    fn into_http_response(
        self,
        challenge: AuthChallenge,
        resource_metadata: impl FnOnce() -> String,
    ) -> HttpResponse {
        match self.as_ref() {
            trc::EventType::Auth(
                trc::AuthEvent::Failed
                | trc::AuthEvent::CredentialsRequired
                | trc::AuthEvent::Error
                | trc::AuthEvent::TokenExpired
                | trc::AuthEvent::CredentialExpired,
            ) => HttpResponse::unauthorized(challenge, resource_metadata),
            _ => self.to_request_error().into_http_response(),
        }
    }
}

pub fn accept_language(req: &HttpRequest) -> &str {
    req.headers()
        .get(header::ACCEPT_LANGUAGE)
        .and_then(|value| value.to_str().ok())
        .map(|language| {
            let language = language.split_once(',').map_or(language, |(l, _)| l);
            language.split_once(';').map_or(language, |(l, _)| l).trim()
        })
        .filter(|language| !language.is_empty())
        .unwrap_or("en")
}

pub(crate) const BASIC_CHALLENGE: &str = "Basic realm=\"Stalwart Server\"";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthChallenge {
    Basic,
    Bearer,
    BearerAndBasic,
}

#[cfg(feature = "exchange")]
impl AuthChallenge {
    pub fn exchange(authorization: Option<(&str, &str)>) -> Self {
        if authorization.is_some_and(|(mechanism, _)| mechanism.eq_ignore_ascii_case("bearer")) {
            AuthChallenge::BearerAndBasic
        } else {
            AuthChallenge::Basic
        }
    }
}

pub trait UnauthorizedResponse {
    fn unauthorized(challenge: AuthChallenge, resource_metadata: impl FnOnce() -> String) -> Self;
}

impl UnauthorizedResponse for HttpResponse {
    fn unauthorized(challenge: AuthChallenge, resource_metadata: impl FnOnce() -> String) -> Self {
        let response = HttpResponse::new(StatusCode::UNAUTHORIZED);
        let bearer = || {
            format!(
                "Bearer realm=\"Stalwart Server\", resource_metadata=\"{}\"",
                resource_metadata()
            )
        };
        match challenge {
            AuthChallenge::Basic => response.with_header(header::WWW_AUTHENTICATE, BASIC_CHALLENGE),
            AuthChallenge::Bearer => response.with_header(header::WWW_AUTHENTICATE, bearer()),
            AuthChallenge::BearerAndBasic => response
                .with_header(header::WWW_AUTHENTICATE, bearer())
                .with_header(header::WWW_AUTHENTICATE, BASIC_CHALLENGE),
        }
        .with_content_type("application/problem+json")
        .with_text_body(serde_json::to_string(&RequestError::unauthorized()).unwrap_or_default())
    }
}

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../../stalwart-tests/unit/http/src/api/tests.rs"]
mod tests;
