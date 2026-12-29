/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

#[cfg(feature = "enterprise")]
use crate::run_to_end::RunToEnd;
use crate::{
    HttpSessionManager,
    api::{AuthChallenge, ManagementApi, ToManageHttpResponse},
    assets::{
        BOOKING_PAGE, LOGIN_PAGE, POLL_PAGE, RSVP_PAGE, ui_asset, visitor_page,
        visitor_page_with_status,
    },
    auth::{
        authenticate::{Authenticator, HttpAuthenticated, HttpHeaders},
        oauth::{
            FormData,
            auth::OAuthApiHandler,
            authorize::{PROTECTED_RESOURCE_PATH, resource_metadata_url},
            logout::EndSessionHandler,
            openid::{OidcMetadataRequest, OpenIdHandler},
            registration::ClientRegistrationHandler,
            request_origin,
            token::TokenHandler,
        },
    },
    branding::BrandingHandler,
    calendar_feed::{CalendarFeedHandler, logged_url},
    form::FormHandler,
    is_exchange_enabled,
    legacy_rsvp::legacy_rsvp_url,
    stream::{DisconnectHold, InFlightStream},
    web_key::{WebKeyDirectory, WebKeyRequest},
};
use common::{
    BuildServer, Inner, KV_ACME, Server,
    auth::oauth::{client::RequestOrigin, pages::PAGES_CLIENT_PATH, scope::OAuthScopes},
    config::telemetry::PrometheusAuth,
    ipc::PushEvent,
    manager::{
        app_client::APP_CLIENT_DOCUMENT,
        application::{AppClientDocument, Resource},
    },
    network::{
        SessionData, SessionManager, SessionStream, forwarded::ClientIp, memory::MemoryClass,
    },
};
use compact_str::{CompactString, ToCompactString};
use dav::{DavMethod, request::DavRequestHandler};
#[cfg(feature = "exchange")]
use exchange::{
    ExchangeRequestHandler,
    request::{AUTODISCOVER_CAPABILITY_HEADERS, AutodiscoverDocument},
};
use groupware::DavResourceName;
use http_proto::{
    DownloadResponse, HttpContext, HttpRequest, HttpResponse, HttpResponseBody, HttpSessionData,
    JsonProblemResponse, ToHttpResponse, form_urlencoded, range::ByteRange, request::fetch_body,
};
use hyper::{
    Method, StatusCode,
    body::{self, Body},
    header::{
        self, CONNECTION, CONTENT_ENCODING, CONTENT_SECURITY_POLICY, CONTENT_TYPE, HOST,
        HeaderValue, IF_RANGE, RANGE, X_FRAME_OPTIONS,
    },
    server::conn::http1,
    service::service_fn,
};
use hyper_util::rt::{TokioIo, TokioTimer};
use jmap::{
    api::{
        ToJmapHttpResponse,
        auth::JmapAuthorization,
        budget::ReserveParse,
        event_source::EventSourceHandler,
        request::RequestHandler,
        session::{OAuthCapabilities, SessionHandler},
    },
    blob::{
        download::{BlobDownload, RangedContents},
        upload::BlobUpload,
    },
    websocket::upgrade::WebSocketUpgrade,
};
use jmap_proto::request::{Request, capability::Session};
// SPDX-SnippetBegin
// SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
// SPDX-License-Identifier: LicenseRef-SEL
#[cfg(feature = "enterprise")]
use scim::request::{ScimRequest, ScimRequestHandler};
// SPDX-SnippetEnd
use percent_encoding::percent_decode_str;
use registry::schema::enums::Permission;
use scheduling::api::SchedulingApi;
use std::{str::FromStr, sync::Arc, time::Instant};
use store::dispatch::lookup::KeyValue;
use telemetry::prometheus::negotiate::negotiate;
use trc::SecurityEvent;
use types::{blob::BlobId, id::Id};
use utils::url_params::UrlParams;

const UPLOAD_OWN_ACCOUNT_ONLY: &str = concat!(
    "Files can only be uploaded to your own account. ",
    "Upload to your account and use the returned blobId in the shared account."
);

pub trait ParseHttp: Sync + Send {
    fn parse_http_request(
        &self,
        req: HttpRequest,
        session: HttpSessionData,
        disconnect: &DisconnectHold,
    ) -> impl Future<Output = trc::Result<HttpResponse>> + Send;

    fn ban_scanned_path(
        &self,
        req: &HttpRequest,
        session: &HttpSessionData,
    ) -> impl Future<Output = trc::Result<bool>> + Send;
}

impl ParseHttp for Server {
    async fn parse_http_request(
        &self,
        mut req: HttpRequest,
        session: HttpSessionData,
        disconnect: &DisconnectHold,
    ) -> trc::Result<HttpResponse> {
        let mut path = req.uri().path().split('/');
        path.next();

        // Validate endpoint access
        let ctx = HttpContext::new(&session, &req);
        match ctx.has_endpoint_access(self).await {
            StatusCode::OK => (),
            status => {
                // Allow loopback address to avoid lockouts
                if !session.remote_ip.is_loopback() {
                    return Ok(JsonProblemResponse(status).into_http_response());
                }
            }
        }

        match path.next().unwrap_or_default() {
            "jmap" => {
                match (path.next().unwrap_or_default(), req.method()) {
                    ("", &Method::POST) => {
                        // Authenticate request
                        let HttpAuthenticated {
                            in_flight: _in_flight,
                            access_token,
                            ..
                        } = self.authenticate_headers(&req, &session).await?;

                        if let Some(content_type) = req.headers().get(CONTENT_TYPE) {
                            let is_json = content_type
                                .to_str()
                                .ok()
                                .map(|ct| {
                                    ct.split_once(';')
                                        .map_or(ct, |(m, _)| m)
                                        .trim()
                                        .eq_ignore_ascii_case("application/json")
                                })
                                .unwrap_or(false);
                            if !is_json {
                                return Err(trc::JmapEvent::NotJson
                                    .into_err()
                                    .details("The Content-Type header must be application/json."));
                            }
                        }

                        let bytes = fetch_body(
                            &mut req,
                            self.core.jmap.request_max_size,
                            session.session_id,
                        )
                        .await
                        .ok_or_else(|| trc::LimitEvent::SizeRequest.into_err())?;

                        let mut reservation = self.memory_reservation(MemoryClass::Read);
                        let kept = reservation.reserve_parse(&bytes)?;
                        let mut request = Request::parse(
                            &bytes,
                            self.core.jmap.request_max_calls,
                            self.core.jmap.request_max_size,
                        )?;
                        reservation.shrink_to(kept);
                        request.using = access_token.allowed_capabilities(request.using);
                        let _held = request.has_writes().then(|| disconnect.hold());

                        return Ok(self
                            .handle_jmap_request(request, &access_token, &session, &mut reservation)
                            .await
                            .into_http_response());
                    }
                    ("download", &Method::GET) => {
                        // Authenticate request
                        let HttpAuthenticated {
                            in_flight: _in_flight,
                            access_token,
                            ..
                        } = self.authenticate_headers(&req, &session).await?;
                        let access_token =
                            access_token.assert_allows_oauth_scopes(OAuthScopes::INTEROPERABLE)?;

                        if let (Some(_), Some(blob_id), Some(name)) = (
                            path.next().and_then(|p| Id::from_str(p).ok()),
                            path.next().and_then(BlobId::from_base32),
                            path.next(),
                        ) {
                            let etag = format!("\"{blob_id}\"");
                            let headers = req.headers();
                            let range = headers
                                .get(RANGE)
                                .filter(|_| {
                                    headers.get(IF_RANGE).is_none_or(|if_range| {
                                        if_range.as_bytes() == etag.as_bytes()
                                    })
                                })
                                .and_then(|value| value.to_str().ok())
                                .and_then(ByteRange::parse);

                            let (prefix, blob, range) = match range {
                                None => match self.blob_contents(&blob_id, &access_token).await? {
                                    Some(contents) => {
                                        let (prefix, blob) = contents.into_http_parts()?;
                                        (prefix, blob, None)
                                    }
                                    None => return Err(trc::ResourceEvent::NotFound.into_err()),
                                },
                                Some(range) => match self
                                    .blob_contents_range(&blob_id, &access_token, range)
                                    .await?
                                {
                                    Some(RangedContents::Partial {
                                        prefix,
                                        body,
                                        range,
                                    }) => (prefix, body, Some(range)),
                                    Some(RangedContents::Unsatisfiable { total }) => {
                                        return Ok(HttpResponse::new(
                                            StatusCode::RANGE_NOT_SATISFIABLE,
                                        )
                                        .with_accept_ranges()
                                        .with_etag(etag)
                                        .with_content_range(format!("bytes */{total}")));
                                    }
                                    None => return Err(trc::ResourceEvent::NotFound.into_err()),
                                },
                            };

                            let content_type = req
                                .uri()
                                .query()
                                .and_then(|q| {
                                    form_urlencoded::parse(q.as_bytes())
                                        .find(|(k, _)| k == "accept")
                                        .map(|(_, v)| v.into_owned())
                                })
                                .unwrap_or("application/octet-stream".to_string());

                            return Ok(DownloadResponse {
                                filename: name.to_string(),
                                content_type,
                                etag,
                                prefix,
                                blob,
                                range,
                            }
                            .into_http_response());
                        }
                    }
                    ("upload", &Method::POST) => {
                        // Authenticate request
                        let HttpAuthenticated {
                            in_flight: _in_flight,
                            access_token,
                            ..
                        } = self.authenticate_headers(&req, &session).await?;
                        let access_token =
                            access_token.assert_allows_oauth_scopes(OAuthScopes::INTEROPERABLE)?;

                        if let Some(account_id) = path.next().and_then(|p| Id::from_str(p).ok()) {
                            access_token
                                .assert_is_member(account_id)
                                .map_err(|err| err.details(UPLOAD_OWN_ACCOUNT_ONLY))?;

                            let max_size =
                                if !access_token.has_permission(Permission::UnlimitedUploads) {
                                    self.core.jmap.upload_max_size
                                } else {
                                    0
                                };
                            if let Some(declared) = req
                                .body()
                                .size_hint()
                                .exact()
                                .filter(|&declared| max_size != 0 && declared > max_size as u64)
                            {
                                return Err(trc::LimitEvent::SizeUpload
                                    .into_err()
                                    .ctx(trc::Key::Size, declared)
                                    .ctx(trc::Key::Limit, max_size));
                            }

                            return match fetch_body(&mut req, max_size, session.session_id).await {
                                Some(bytes) => Ok(self
                                    .blob_upload(
                                        account_id,
                                        req.headers()
                                            .get(CONTENT_TYPE)
                                            .and_then(|h| h.to_str().ok())
                                            .unwrap_or("application/octet-stream"),
                                        &bytes,
                                        &access_token,
                                    )
                                    .await?
                                    .into_http_response()),
                                None => Err(trc::LimitEvent::SizeUpload.into_err()),
                            };
                        }
                    }
                    ("eventsource", &Method::GET) => {
                        // Authenticate request
                        let HttpAuthenticated {
                            in_flight: _in_flight,
                            access_token,
                            epoch,
                        } = self.authenticate_headers(&req, &session).await?;
                        let access_token =
                            access_token.assert_allows_oauth_scopes(OAuthScopes::INTEROPERABLE)?;

                        return self
                            .handle_event_source(req, access_token, epoch, session.remote_ip)
                            .await;
                    }
                    ("ws", &Method::GET) => {
                        // Authenticate request
                        let HttpAuthenticated {
                            in_flight: _in_flight,
                            access_token,
                            epoch,
                        } = self.authenticate_headers(&req, &session).await?;
                        let access_token =
                            access_token.assert_allows_oauth_scopes(OAuthScopes::INTEROPERABLE)?;
                        let token_expiry = access_token.token_scope().map(|_| {
                            req.authorization()
                                .and_then(|(_, token)| self.inner.cache.http_auth.expiry(token))
                                .unwrap_or_else(Instant::now)
                        });

                        return self
                            .upgrade_websocket_connection(
                                req,
                                access_token,
                                epoch,
                                token_expiry,
                                session,
                            )
                            .await;
                    }
                    ("session", &Method::GET) => {
                        return if req.headers().contains_key(header::AUTHORIZATION) {
                            // Authenticate request
                            let HttpAuthenticated {
                                in_flight: _in_flight,
                                access_token,
                                ..
                            } = self.authenticate_headers(&req, &session).await?;

                            self.handle_session_resource(
                                self.core.network.http.url_https.to_string(),
                                &access_token,
                            )
                            .await
                            .map(|s| s.into_http_response())
                        } else {
                            Ok(Session::new(
                                &self.core.network.http.url_https,
                                &self.core.jmap.capabilities,
                            )
                            .into_http_response())
                        };
                    }
                    (_, &Method::OPTIONS) => {
                        return Ok(HttpResponse::new(StatusCode::NO_CONTENT));
                    }
                    _ => (),
                }
            }
            "dav" => {
                let response = match (
                    path.next().and_then(DavResourceName::parse),
                    DavMethod::parse(req.method()),
                ) {
                    (Some(_), Some(DavMethod::OPTIONS)) => HttpResponse::new(StatusCode::OK)
                        .with_header(
                            "DAV",
                            concat!(
                                "1, 2, 3, access-control, extended-mkcol, calendar-access, ",
                                "calendar-auto-schedule, calendar-no-timezone, calendar-availability, ",
                                "inbox-availability, addressbook"
                            ),
                        )
                        .with_header(
                            "Allow",
                            concat!(
                                "OPTIONS, GET, HEAD, POST, PUT, DELETE, COPY, MOVE, MKCALENDAR, ",
                                "MKCOL, PROPFIND, PROPPATCH, LOCK, UNLOCK, REPORT, ACL"
                            ),
                        ),
                    (Some(resource), Some(method)) => {
                        // Authenticate request
                        let HttpAuthenticated {
                            in_flight: _in_flight,
                            access_token,
                            ..
                        } = self.authenticate_headers(&req, &session).await?;

                        self.handle_dav_request(req, access_token, &session, resource, method)
                            .await
                    }
                    (_, None) => HttpResponse::new(StatusCode::METHOD_NOT_ALLOWED),
                    (None, _) => HttpResponse::new(StatusCode::NOT_FOUND),
                };

                return Ok(response);
            }
            ".well-known" => match (path.next().unwrap_or_default(), req.method()) {
                ("jmap", &Method::GET) => {
                    return Ok(HttpResponse::new(StatusCode::TEMPORARY_REDIRECT)
                        .with_no_cache()
                        .with_location("/jmap/session"));
                }
                ("caldav", _) => {
                    return Ok(HttpResponse::new(StatusCode::TEMPORARY_REDIRECT)
                        .with_no_cache()
                        .with_location(DavResourceName::Cal.base_path()));
                }
                ("carddav", _) => {
                    return Ok(HttpResponse::new(StatusCode::TEMPORARY_REDIRECT)
                        .with_no_cache()
                        .with_location(DavResourceName::Card.base_path()));
                }
                ("oauth-authorization-server", &Method::GET) => {
                    // Limit anonymous requests
                    self.is_http_anonymous_request_allowed(session.remote_ip)
                        .await?;

                    return self
                        .handle_oauth_metadata(request_origin(&req, &session))
                        .await;
                }
                ("oauth-protected-resource", &Method::GET) => {
                    // Limit anonymous requests
                    self.is_http_anonymous_request_allowed(session.remote_ip)
                        .await?;

                    return self
                        .handle_oauth_protected_resource(
                            request_origin(&req, &session),
                            req.uri()
                                .path()
                                .strip_prefix(PROTECTED_RESOURCE_PATH)
                                .unwrap_or_default(),
                        )
                        .await;
                }
                ("openid-configuration", &Method::GET) => {
                    // Limit anonymous requests
                    self.is_http_anonymous_request_allowed(session.remote_ip)
                        .await?;

                    return self
                        .handle_oidc_metadata(
                            OidcMetadataRequest::WellKnown,
                            request_origin(&req, &session),
                        )
                        .await;
                }
                ("acme-challenge", &Method::GET) if self.has_acme_http_providers() => {
                    if let Some(token) = path.next() {
                        return match self
                            .in_memory_store()
                            .key_get::<String>(KeyValue::<()>::build_key(KV_ACME, token))
                            .await?
                        {
                            Some(proof) => Ok(Resource::new("text/plain", proof.into_bytes())
                                .into_http_response()),
                            None => Err(trc::ResourceEvent::NotFound.into_err()),
                        };
                    }
                }
                ("mta-sts.txt", &Method::GET) => {
                    // Limit anonymous requests
                    self.is_http_anonymous_request_allowed(session.remote_ip)
                        .await?;

                    return if let Some(policy) = &self.core.smtp.session.mta_sts_policy {
                        Ok(Resource::new("text/plain", policy.text.clone()).into_http_response())
                    } else {
                        Err(trc::ResourceEvent::NotFound.into_err())
                    };
                }
                ("user-agent-configuration.json", &Method::GET) => {
                    // Limit anonymous requests
                    self.is_http_anonymous_request_allowed(session.remote_ip)
                        .await?;
                    return Ok(Resource::new(
                        "application/json",
                        self.get_pacc_for_domain(
                            req.headers()
                                .get(header::HOST)
                                .and_then(|h| h.to_str().ok())
                                .map(pacc_domain)
                                .unwrap_or_default(),
                        )
                        .await?
                        .into_bytes(),
                    )
                    .into_http_response()
                    .with_sandbox_policy()
                    .with_cors_unrestricted());
                }
                ("openpgpkey", &Method::GET | &Method::HEAD) => {
                    self.is_http_anonymous_request_allowed(session.remote_ip)
                        .await?;

                    return self
                        .handle_web_key_request(WebKeyRequest::parse(
                            path,
                            req.uri().query(),
                            req.headers(),
                        ))
                        .await;
                }
                ("mail-v1.xml", &Method::GET) => {
                    // Limit anonymous requests
                    self.is_http_anonymous_request_allowed(session.remote_ip)
                        .await?;

                    return self
                        .handle_autoconfig_request(req.uri().query())
                        .await
                        .map(|resource| resource.into_http_response().with_sandbox_policy());
                }
                ("autoconfig", &Method::GET)
                    if path.next().unwrap_or_default() == "mail"
                        && path.next().unwrap_or_default() == "config-v1.1.xml" =>
                {
                    // Limit anonymous requests
                    self.is_http_anonymous_request_allowed(session.remote_ip)
                        .await?;

                    return self.handle_autoconfig_request(req.uri().query()).await.map(
                        |resource| {
                            resource
                                .into_http_response()
                                .with_sandbox_policy()
                                .with_cors_unrestricted()
                        },
                    );
                }
                (_, &Method::OPTIONS) => {
                    return Ok(HttpResponse::new(StatusCode::NO_CONTENT).with_cors_unrestricted());
                }
                _ => (),
            },
            "auth" => match (path.next().unwrap_or_default(), req.method()) {
                ("device", &Method::POST) => {
                    self.is_http_anonymous_request_allowed(session.remote_ip)
                        .await?;

                    return self.handle_device_auth(&mut req, &session).await;
                }
                ("token", &Method::POST) => {
                    self.is_http_anonymous_request_allowed(session.remote_ip)
                        .await?;

                    return self.handle_token_request(&mut req, session).await;
                }
                ("revoke", &Method::POST) => {
                    self.is_http_anonymous_request_allowed(session.remote_ip)
                        .await?;

                    return self.handle_token_revocation(&mut req, session).await;
                }
                ("introspect", &Method::POST) => {
                    // Authenticate request
                    let _auth = self.authenticate_headers(&req, &session).await?;

                    return self
                        .handle_token_introspect(&mut req, session.session_id)
                        .await;
                }
                ("userinfo", &Method::GET) => {
                    // Authenticate request
                    let HttpAuthenticated {
                        in_flight: _in_flight,
                        access_token,
                        ..
                    } = self.authenticate_headers(&req, &session).await?;

                    return self
                        .handle_userinfo_request(access_token.account_id())
                        .await;
                }
                ("register", &Method::POST) => {
                    return self
                        .handle_oauth_registration_request(&mut req, session)
                        .await;
                }
                ("logout", &Method::GET | &Method::POST) => {
                    self.is_http_anonymous_request_allowed(session.remote_ip)
                        .await?;

                    return self.handle_end_session(&mut req, &session).await;
                }
                ("jwks.json", &Method::GET) => {
                    // Limit anonymous requests
                    self.is_http_anonymous_request_allowed(session.remote_ip)
                        .await?;

                    return Ok(self.core.oauth.oidc_jwks.clone().into_http_response());
                }
                (_, &Method::OPTIONS) => {
                    return Ok(HttpResponse::new(StatusCode::NO_CONTENT));
                }
                _ => (),
            },
            // SPDX-SnippetBegin
            // SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
            // SPDX-License-Identifier: LicenseRef-SEL
            #[cfg(feature = "enterprise")]
            "scim" => {
                let (in_flight, access_token) = if req.authorization().is_some() {
                    match self.authenticate_headers(&req, &session).await {
                        Ok(auth) => (auth.in_flight, Some(auth.access_token)),
                        Err(err) => {
                            let response =
                                scim::error::Error::from(err).into_response(session.session_id);
                            return Ok(response);
                        }
                    }
                } else if let Err(err) = self
                    .is_http_anonymous_request_allowed(session.remote_ip)
                    .await
                {
                    return Ok(scim::error::Error::from(err).into_response(session.session_id));
                } else {
                    (None, None)
                };

                if !req.is_scim_write() {
                    return Ok(
                        Box::pin(self.handle_scim_request(req, session, access_token)).await,
                    );
                }

                let server = self.clone();
                return Ok(RunToEnd::new(async move {
                    let _in_flight = in_flight;
                    server.handle_scim_request(req, session, access_token).await
                })
                .await);
            }
            // SPDX-SnippetEnd
            "api" => {
                // Allow CORS preflight requests
                if req.method() == Method::OPTIONS {
                    return Ok(HttpResponse::new(StatusCode::NO_CONTENT));
                }

                return Ok(match self.handle_api_request(&mut req, &session).await {
                    Ok(response) => response,
                    Err(err) => {
                        let response = err.into_http_response(AuthChallenge::Bearer, || {
                            resource_metadata_url(
                                self,
                                request_origin(&req, &session),
                                req.uri().path(),
                            )
                        });
                        trc::error!(err.span_id(session.session_id));
                        response
                    }
                });
            }
            "mail" => {
                if req.method() == Method::GET
                    && path.next().unwrap_or_default() == "config-v1.1.xml"
                {
                    // Limit anonymous requests
                    self.is_http_anonymous_request_allowed(session.remote_ip)
                        .await?;

                    return self
                        .handle_autoconfig_request(req.uri().query())
                        .await
                        .map(|resource| resource.into_http_response().with_sandbox_policy());
                }
            }
            "calendar" if req.method() == Method::GET && path.clone().next() == Some("rsvp") => {
                self.is_http_anonymous_request_allowed(session.remote_ip)
                    .await?;
                let params = UrlParams::new(req.uri().query());
                if let Some(location) =
                    legacy_rsvp_url(self, params.get("i").unwrap_or_default(), params.get("m"))
                {
                    return Ok(HttpResponse::new(StatusCode::SEE_OTHER)
                        .with_header(header::LOCATION, location)
                        .with_header(header::REFERRER_POLICY, "no-referrer")
                        .with_no_store());
                }
            }
            "calfeed" if matches!(req.method(), &Method::GET | &Method::HEAD) => {
                self.is_http_anonymous_request_allowed(session.remote_ip)
                    .await?;
                let file_name = path
                    .next()
                    .filter(|_| path.next().is_none())
                    .unwrap_or_default();
                return Box::pin(self.handle_calendar_feed(&req, file_name)).await;
            }
            "rsvp" if req.method() == Method::GET => {
                self.is_http_anonymous_request_allowed(session.remote_ip)
                    .await?;
                if self.core.groupware.itip_http_rsvp_url.is_some() {
                    return Ok(visitor_page(RSVP_PAGE));
                }
            }
            segment
                if matches!(segment, "autodiscover" | "Autodiscover" | "AutoDiscover")
                    || (is_exchange_enabled(&self.core)
                        && segment.eq_ignore_ascii_case("autodiscover")) =>
            {
                let document_name = path.next().unwrap_or_default();
                #[cfg(feature = "exchange")]
                if self.core.exchange.enabled
                    && let Some(document) = AutodiscoverDocument::parse(document_name)
                    && document.is_routed(req.method())
                {
                    let challenge = AuthChallenge::exchange(req.authorization());
                    let resource_metadata = (challenge != AuthChallenge::Basic).then(|| {
                        resource_metadata_url(
                            self,
                            request_origin(&req, &session),
                            req.uri().path(),
                        )
                    });
                    let result = async {
                        let (_in_flight, access_token) = if req.authorization().is_some() {
                            let HttpAuthenticated {
                                in_flight,
                                access_token,
                                ..
                            } = self.authenticate_headers(&req, &session).await?;
                            (in_flight, Some(access_token))
                        } else {
                            self.is_http_anonymous_request_allowed(session.remote_ip)
                                .await?;
                            (None, None)
                        };
                        self.handle_exchange_autodiscover(req, document, access_token, &session)
                            .await
                    }
                    .await;
                    return Ok(match result {
                        Ok(response) => response,
                        Err(err) => {
                            let response = AUTODISCOVER_CAPABILITY_HEADERS.iter().fold(
                                err.into_http_response(challenge, || {
                                    resource_metadata.unwrap_or_default()
                                }),
                                |response, (name, value)| response.with_header(*name, *value),
                            );
                            trc::error!(err.span_id(session.session_id));
                            response
                        }
                    });
                }
                if req.method() == Method::POST
                    && document_name.eq_ignore_ascii_case("autodiscover.xml")
                {
                    // Limit anonymous requests
                    self.is_http_anonymous_request_allowed(session.remote_ip)
                        .await?;

                    return self
                        .handle_autodiscover_request(
                            fetch_body(&mut req, 8192, session.session_id).await,
                        )
                        .await
                        .map(|resource| resource.into_http_response().with_sandbox_policy());
                } else if document_name.eq_ignore_ascii_case("autodiscover.json") {
                    // Limit anonymous requests
                    self.is_http_anonymous_request_allowed(session.remote_ip)
                        .await?;

                    let path_email = path
                        .map(|segment| percent_decode_str(segment).decode_utf8_lossy().into_owned())
                        .find(|segment| segment.contains('@'));

                    return self
                        .handle_autodiscover_v2_request(req.uri().query(), path_email.as_deref())
                        .await
                        .map(|result| {
                            match result {
                                Ok(resource) => resource.into_http_response(),
                                Err(err) => HttpResponse::new(StatusCode::BAD_REQUEST)
                                    .with_content_type("application/json; charset=utf-8")
                                    .with_text_body(err),
                            }
                            .with_sandbox_policy()
                        });
                }
            }
            "branding" if req.method() == Method::GET => {
                self.is_http_anonymous_request_allowed(session.remote_ip)
                    .await?;

                match path.next() {
                    None | Some("") => {
                        return self.handle_branding_request(&req).await;
                    }
                    // SPDX-SnippetBegin
                    // SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
                    // SPDX-License-Identifier: LicenseRef-SEL
                    #[cfg(feature = "enterprise")]
                    Some("image") => {
                        if let (Some(key), Some(field), Some(hash), None) =
                            (path.next(), path.next(), path.next(), path.next())
                        {
                            return self.handle_branding_image(key, field, hash).await;
                        }
                    }
                    // SPDX-SnippetEnd
                    _ => (),
                }
            }
            "robots.txt" => {
                // Limit anonymous requests
                self.is_http_anonymous_request_allowed(session.remote_ip)
                    .await?;

                return Ok(
                    Resource::new("text/plain", b"User-agent: *\nDisallow: /\n".to_vec())
                        .into_http_response(),
                );
            }
            "healthz" => {
                // Limit anonymous requests
                self.is_http_anonymous_request_allowed(session.remote_ip)
                    .await?;

                match path.next().unwrap_or_default() {
                    "live" => {
                        return Ok(JsonProblemResponse(StatusCode::OK).into_http_response());
                    }
                    "ready" => {
                        return Ok(JsonProblemResponse({
                            let data = &self.core.storage.data;
                            if data.is_active() && data.is_responsive() {
                                StatusCode::OK
                            } else {
                                StatusCode::SERVICE_UNAVAILABLE
                            }
                        })
                        .into_http_response());
                    }
                    _ => (),
                }
            }
            "metrics" => match path.next().unwrap_or_default() {
                "prometheus" => {
                    if let Some(prometheus) = &self.core.metrics.prometheus {
                        if req.method() != Method::GET {
                            return Ok(HttpResponse::new(StatusCode::METHOD_NOT_ALLOWED)
                                .with_header(header::ALLOW, "GET"));
                        }
                        if matches!(prometheus.auth, PrometheusAuth::None) {
                            self.is_http_anonymous_request_allowed(session.remote_ip)
                                .await?;
                        } else if !prometheus.auth.is_authorized(req.authorization_basic()) {
                            let (event, details) = if req.authorization().is_some() {
                                (trc::AuthEvent::Failed, "Invalid credentials.")
                            } else {
                                (
                                    trc::AuthEvent::CredentialsRequired,
                                    "Missing Authorization header.",
                                )
                            };
                            return Err(event
                                .into_err()
                                .details(details)
                                .caused_by(trc::location!()));
                        }

                        let format = negotiate(
                            req.headers()
                                .get(header::ACCEPT)
                                .map(|value| value.as_bytes()),
                        );
                        return Ok(HttpResponse::new(StatusCode::OK)
                            .with_content_type(format.content_type())
                            .with_binary_body(self.export_prometheus_metrics(prometheus, format)));
                    }
                }
                "otel" => {
                    // Reserved for future use
                }
                _ => (),
            },
            // SPDX-SnippetBegin
            // SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
            // SPDX-License-Identifier: LicenseRef-SEL
            #[cfg(feature = "enterprise")]
            "logo" if self.is_enterprise_edition() => {
                self.is_http_anonymous_request_allowed(session.remote_ip)
                    .await?;

                return self.handle_logo_request(&req).await;
            }
            // SPDX-SnippetEnd
            "form" => {
                if let Some(form) = &self.core.network.contact_form {
                    match *req.method() {
                        Method::POST => {
                            self.is_http_anonymous_request_allowed(session.remote_ip)
                                .await?;

                            let form_data =
                                FormData::from_request(&mut req, form.max_size, session.session_id)
                                    .await?;

                            return self.handle_contact_form(&session, form, form_data).await;
                        }
                        Method::OPTIONS => {
                            return Ok(HttpResponse::new(StatusCode::NO_CONTENT));
                        }
                        _ => {}
                    }
                }
            }
            "book" if req.method() == Method::GET => {
                if req.uri().path() == PAGES_CLIENT_PATH {
                    return Ok(
                        match self
                            .pages_client_document(request_origin(&req, &session))
                            .await?
                        {
                            Some(body) => HttpResponse::new(StatusCode::OK)
                                .with_content_type("application/json")
                                .with_no_store()
                                .with_binary_body(body),
                            None => HttpResponse::new(StatusCode::NOT_FOUND),
                        },
                    );
                }
                return Ok(visitor_page(BOOKING_PAGE));
            }
            "poll" if req.method() == Method::GET => {
                return Ok(visitor_page(POLL_PAGE));
            }
            "video" if req.method() == Method::GET => {
                self.is_http_anonymous_request_allowed(session.remote_ip)
                    .await?;
                let target = match path.next().filter(|token| !token.is_empty()) {
                    Some(token) => self.video_redirect(session.remote_ip, token).await,
                    None => None,
                };
                return Ok(match target {
                    Some(target) => HttpResponse::new(StatusCode::FOUND)
                        .with_header(header::LOCATION, target)
                        .with_header(header::REFERRER_POLICY, "no-referrer")
                        .with_no_store(),
                    None => visitor_page_with_status(StatusCode::NOT_FOUND, BOOKING_PAGE),
                });
            }
            "login" | "device" => {
                return Ok(HttpResponse::new(StatusCode::OK)
                    .with_content_type("text/html; charset=utf-8")
                    .with_header(CONTENT_ENCODING, "gzip")
                    .with_header(X_FRAME_OPTIONS, "DENY")
                    .with_header(CONTENT_SECURITY_POLICY, "frame-ancestors 'none'")
                    .with_no_store()
                    .with_binary_body(LOGIN_PAGE));
            }
            external => {
                #[cfg(feature = "exchange")]
                if let Some(endpoint) = self.core.exchange.endpoint(external) {
                    let HttpAuthenticated {
                        in_flight: _in_flight,
                        access_token,
                        ..
                    } = match self.authenticate_headers(&req, &session).await {
                        Ok(authenticated) => authenticated,
                        Err(err) => {
                            let response = err.into_http_response(
                                AuthChallenge::exchange(req.authorization()),
                                || {
                                    resource_metadata_url(
                                        self,
                                        request_origin(&req, &session),
                                        req.uri().path(),
                                    )
                                },
                            );
                            trc::error!(err.span_id(session.session_id));
                            return Ok(response);
                        }
                    };
                    return Box::pin(self.handle_exchange_request(
                        req,
                        endpoint,
                        access_token,
                        &session,
                    ))
                    .await;
                }
                if path.next().is_none() {
                    if let Some(response) = ui_asset(external) {
                        return Ok(response);
                    } else if !external.is_empty() {
                        if !self.inner.data.applications.has_prefix(external)
                            && self.ban_scanned_path(&req, &session).await?
                        {
                            return Err(trc::ResourceEvent::NotFound.into_err());
                        }
                        return Ok(HttpResponse::redirect(format!("/{external}/")));
                    } else if let Some(url) = &self.core.network.http.redirect_root {
                        return Ok(HttpResponse::redirect(url.clone()));
                    }
                } else if req.uri().path().get(external.len() + 2..) == Some(APP_CLIENT_DOCUMENT)
                    && let Some(response) = match self
                        .application_client_document(external, request_origin(&req, &session))
                    {
                        AppClientDocument::Document(document) => {
                            Some(Ok(Resource::new("application/json", document)
                                .into_http_response()
                                .with_no_cache()
                                .with_cors_unrestricted()))
                        }
                        AppClientDocument::Untrusted => {
                            Some(Err(trc::ResourceEvent::NotFound.into_err()))
                        }
                        AppClientDocument::NotShipped => None,
                    }
                {
                    return response;
                } else if let Some(resource) = self
                    .inner
                    .data
                    .applications
                    .serve(
                        external,
                        req.uri()
                            .path()
                            .get(external.len() + 2..)
                            .unwrap_or_default(),
                    )
                    .await?
                {
                    let response = resource
                        .resource
                        .into_http_response()
                        .with_header(X_FRAME_OPTIONS, "DENY")
                        .with_header(CONTENT_SECURITY_POLICY, "frame-ancestors 'none'");
                    return Ok(if !resource.no_cache {
                        response.with_immutable_cache()
                    } else {
                        response.with_no_cache()
                    });
                }
            }
        }

        // Block dangerous URLs
        self.ban_scanned_path(&req, &session).await?;

        Err(trc::ResourceEvent::NotFound.into_err())
    }

    async fn ban_scanned_path(
        &self,
        req: &HttpRequest,
        session: &HttpSessionData,
    ) -> trc::Result<bool> {
        if req.is_cross_origin() {
            return Ok(false);
        }
        let path = req.uri().path();
        let banned = self.is_http_banned_path(path, session.remote_ip).await?;
        if banned {
            trc::event!(
                Security(SecurityEvent::ScanBan),
                SpanId = session.session_id,
                RemoteIp = session.remote_ip,
                Path = CompactString::from(path),
            );
        }
        Ok(banned)
    }
}

async fn handle_session<T: SessionStream>(inner: Arc<Inner>, session: SessionData<T>) {
    let is_tls = session.stream.is_tls();
    #[cfg(feature = "exchange")]
    let title_case_headers = inner.shared_core.load().exchange.enabled;
    #[cfg(not(feature = "exchange"))]
    let title_case_headers = false;

    let disconnect = &DisconnectHold::default();

    if let Err(http_err) = http1::Builder::new()
        .timer(TokioTimer::new())
        .keep_alive(true)
        .title_case_headers(title_case_headers)
        .serve_connection(
            TokioIo::new(InFlightStream::new(
                session.stream,
                session.in_flight,
                disconnect.clone(),
            )),
            service_fn(|req: hyper::Request<body::Incoming>| {
                let instance = session.instance.clone();
                let inner = inner.clone();

                async move {
                    let server = inner.build_server();
                    let has_body = !req.body().is_end_stream();

                    let response = 'response: {
                        // Obtain remote IP
                        let remote_ip = match server
                            .core
                            .network
                            .http
                            .remote_ip_source
                            .resolve(req.headers())
                        {
                            ClientIp::Peer => {
                                trc::event!(
                                    Http(trc::HttpEvent::RequestUrl),
                                    SpanId = session.session_id,
                                    Url = logged_url(req.uri()),
                                );

                                session.remote_ip
                            }
                            ClientIp::Forwarded(forwarded_for) => {
                                trc::event!(
                                    Http(trc::HttpEvent::RequestUrl),
                                    SpanId = session.session_id,
                                    RemoteIp = forwarded_for,
                                    Url = logged_url(req.uri()),
                                );

                                forwarded_for
                            }
                            ClientIp::Missing if session.remote_ip.is_loopback() => {
                                trc::event!(
                                    Http(trc::HttpEvent::RequestUrl),
                                    SpanId = session.session_id,
                                    Url = logged_url(req.uri()),
                                );

                                session.remote_ip
                            }
                            ClientIp::Missing => {
                                trc::event!(
                                    Http(trc::HttpEvent::XForwardedMissing),
                                    SpanId = session.session_id,
                                );
                                session.remote_ip
                            }
                            ClientIp::Invalid => {
                                trc::event!(
                                    Http(trc::HttpEvent::XForwardedInvalid),
                                    ListenerId = instance.id.clone(),
                                    RemoteIp = session.remote_ip,
                                    SpanId = session.session_id,
                                );

                                break 'response JsonProblemResponse(StatusCode::BAD_REQUEST)
                                    .into_http_response();
                            }
                        };

                        // Check if the remote IP has been blocked
                        if server.is_ip_blocked(remote_ip) {
                            trc::event!(
                                Security(trc::SecurityEvent::IpBlocked),
                                ListenerId = instance.id.clone(),
                                RemoteIp = remote_ip,
                                SpanId = session.session_id,
                            );

                            break 'response JsonProblemResponse(StatusCode::FORBIDDEN)
                                .into_http_response();
                        }

                        // Parse HTTP request
                        let challenge_uri = req.uri().clone();
                        let challenge_host = req.headers().get(HOST).cloned();
                        match server
                            .parse_http_request(
                                req,
                                HttpSessionData {
                                    instance,
                                    local_ip: session.local_ip,
                                    local_port: session.local_port,
                                    remote_ip,
                                    remote_port: session.remote_port,
                                    is_tls,
                                    session_id: session.session_id,
                                },
                                disconnect,
                            )
                            .await
                        {
                            Ok(response) => response,
                            Err(err) => {
                                let response =
                                    err.into_http_response(AuthChallenge::BearerAndBasic, || {
                                        resource_metadata_url(
                                            &server,
                                            RequestOrigin {
                                                is_tls,
                                                authority: challenge_host
                                                    .as_ref()
                                                    .and_then(|host| host.to_str().ok())
                                                    .or_else(|| {
                                                        challenge_uri
                                                            .authority()
                                                            .map(|authority| authority.as_str())
                                                    })
                                                    .unwrap_or_default(),
                                            },
                                            challenge_uri.path(),
                                        )
                                    });
                                trc::error!(err.span_id(session.session_id));
                                response
                            }
                        }
                    };

                    trc::event!(
                        Http(trc::HttpEvent::ResponseBody),
                        SpanId = session.session_id,
                        Contents = match response.body() {
                            HttpResponseBody::Text(value) =>
                                trc::Value::String(value.as_str().into()),
                            HttpResponseBody::Binary(_) | HttpResponseBody::Prefixed(_) =>
                                trc::Value::String("[binary data]".into()),
                            HttpResponseBody::Stream(_) => trc::Value::String("[stream]".into()),
                            _ => trc::Value::None,
                        },
                        Code = response.status().as_u16(),
                        Size = response.size(),
                    );

                    // Build response
                    let mut response = response.build();

                    // Add custom headers
                    if !server.core.network.http.response_headers.is_empty() {
                        let headers = response.headers_mut();

                        for (header, value) in &server.core.network.http.response_headers {
                            headers.insert(header.clone(), value.clone());
                        }
                    }

                    if has_body && !response.status().is_success() {
                        response
                            .headers_mut()
                            .insert(CONNECTION, HeaderValue::from_static("close"));
                    }

                    Ok::<_, hyper::Error>(response)
                }
            }),
        )
        .with_upgrades()
        .await
        && !http_err.is_timeout()
    {
        if http_err.is_parse() && !http_err.is_parse_too_large() {
            let server = inner.build_server();
            if server.core.network.http.remote_ip_source.is_peer() {
                match server.is_scanner_fail2banned(session.remote_ip).await {
                    Ok(true) => {
                        trc::event!(
                            Security(SecurityEvent::ScanBan),
                            SpanId = session.session_id,
                            RemoteIp = session.remote_ip,
                            Reason = http_err.to_compact_string(),
                        );
                        return;
                    }
                    Ok(false) => {}
                    Err(err) => {
                        trc::error!(
                            err.span_id(session.session_id)
                                .details("Failed to check for fail2ban")
                        );
                    }
                }
            }
        }

        trc::event!(
            Http(trc::HttpEvent::Error),
            SpanId = session.session_id,
            Reason = http_err.to_compact_string(),
        );
    }
}

impl SessionManager for HttpSessionManager {
    fn handle<T: SessionStream>(self, session: SessionData<T>) -> impl Future<Output = ()> + Send {
        handle_session(self.inner, session)
    }

    #[allow(clippy::manual_async_fn)]
    fn shutdown(&self) -> impl std::future::Future<Output = ()> + Send {
        async {
            let _ = self.inner.ipc.push_tx.send(PushEvent::Stop).await;
        }
    }
}

const PACC_HOST_PREFIX: &str = "ua-auto-config.";

fn pacc_domain(host: &str) -> &str {
    let host = host.rsplit_once(':').map_or(host, |(host, _)| host);
    host.get(..PACC_HOST_PREFIX.len())
        .filter(|prefix| prefix.eq_ignore_ascii_case(PACC_HOST_PREFIX))
        .and_then(|_| host.get(PACC_HOST_PREFIX.len()..))
        .unwrap_or(host)
}

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../stalwart-tests/unit/http/src/request/tests.rs"]
mod tests;
