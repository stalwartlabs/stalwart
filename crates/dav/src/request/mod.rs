/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

mod dispatch;
mod permission;
mod retry;

use crate::{
    DavError, DavMethod, DavResourceName,
    common::{DavCollection, uri::canonical_dav_uri},
};
use common::{Server, auth::AccessToken, network::memory::MEMORY_RETRY_AFTER};
use compact_str::{CompactString, ToCompactString};
use dav_proto::{
    RequestHeaders,
    parser::{FilterError, header::strip_query_and_fragment},
    schema::{
        Namespace,
        response::{BaseCondition, CalCondition, CardCondition, ErrorResponse},
    },
};
use http_proto::{HttpRequest, HttpResponse, HttpSessionData, request::fetch_body};
use hyper::{StatusCode, header};
use registry::schema::enums::Permission;
use std::time::Instant;
use store::write::unavailable_retry_after;
use trc::{EventType, LimitEvent, StoreEvent, WebDavEvent};
use types::collection::Collection;

const CONFLICT_RETRY_AFTER: u64 = 1;

pub trait DavRequestHandler: Sync + Send {
    fn handle_dav_request(
        &self,
        request: HttpRequest,
        access_token: AccessToken,
        session: &HttpSessionData,
        resource: DavResourceName,
        method: DavMethod,
    ) -> impl Future<Output = HttpResponse> + Send;
}

#[derive(Clone, Copy)]
pub(crate) struct DavRequest<'x> {
    pub(crate) server: &'x Server,
    pub(crate) access_token: &'x AccessToken,
    pub(crate) headers: &'x RequestHeaders<'x>,
}

impl DavRequestHandler for Server {
    async fn handle_dav_request(
        &self,
        mut request: HttpRequest,
        access_token: AccessToken,
        session: &HttpSessionData,
        resource: DavResourceName,
        method: DavMethod,
    ) -> HttpResponse {
        let body = if method.has_body()
            || request
                .headers()
                .get(header::CONTENT_LENGTH)
                .and_then(|v| v.to_str().ok())
                .and_then(|v| v.parse::<u64>().ok())
                .is_some_and(|len| len > 0)
        {
            if let Some(body) = fetch_body(
                &mut request,
                if !access_token.has_permission(Permission::UnlimitedUploads) {
                    self.core.groupware.max_request_size
                } else {
                    0
                },
                session.session_id,
            )
            .await
            {
                body
            } else {
                trc::event!(
                    Limit(trc::LimitEvent::SizeRequest),
                    SpanId = session.session_id,
                    Contents = "Request body too large",
                );

                return HttpResponse::new(StatusCode::PAYLOAD_TOO_LARGE);
            }
        } else {
            Vec::new()
        };

        let mut destinations = request.headers().get_all("destination").iter();
        let destination = destinations.next().and_then(|value| value.to_str().ok());
        if destinations.next().is_some() {
            return HttpResponse::new(StatusCode::BAD_REQUEST);
        }
        let raw_uri = request.uri().path();
        let (uri, canonical_destination) = match (
            canonical_dav_uri(raw_uri),
            destination
                .map(|value| canonical_dav_uri(strip_query_and_fragment(value)))
                .transpose(),
        ) {
            (Ok(uri), Ok(destination)) => (uri, destination),
            _ => return HttpResponse::new(StatusCode::BAD_REQUEST),
        };
        let mut headers = RequestHeaders::new(&uri);
        headers.raw_uri = raw_uri;
        for (key, value) in request.headers() {
            if key != "if" {
                headers.parse(key.as_str(), value.to_str().unwrap_or_default());
            } else if !headers.parse_if(value.as_bytes()) {
                return HttpResponse::new(StatusCode::BAD_REQUEST);
            }
        }
        if let Some(destination) = canonical_destination.as_deref() {
            headers.destination = Some(destination);
        }

        let start_time = Instant::now();
        let result = DavRequest {
            server: self,
            access_token: &access_token,
            headers: &headers,
        }
        .dispatch_with_retries(resource, method, &body)
        .await;
        match result {
            Ok(response) => {
                let event = WebDavEvent::from(method);

                trc::event!(
                    WebDav(event),
                    SpanId = session.session_id,
                    Url = headers.uri.to_compact_string(),
                    Type = resource.name(),
                    Headers = &headers,
                    Result = response.status().as_u16(),
                    Elapsed = start_time.elapsed(),
                );

                response
            }
            Err(DavError::Internal(err)) => {
                let err_type = err.event_type();
                let is_half_done = method.is_half_done(&err);
                let retry_after = unavailable_retry_after(&err);

                trc::error!(
                    err.span_id(session.session_id)
                        .ctx(trc::Key::Url, headers.uri.to_compact_string())
                        .ctx(trc::Key::Type, resource.name())
                        .ctx(trc::Key::Elapsed, start_time.elapsed())
                );

                // SPDX-SnippetBegin
                // SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
                // SPDX-License-Identifier: LicenseRef-SEL
                #[cfg(feature = "enterprise")]
                let is_over_quota = matches!(
                    err_type,
                    EventType::Limit(LimitEvent::Quota | LimitEvent::TenantQuota)
                );
                // SPDX-SnippetEnd
                #[cfg(not(feature = "enterprise"))]
                let is_over_quota = matches!(err_type, EventType::Limit(LimitEvent::Quota));

                match err_type {
                    _ if is_over_quota => HttpResponse::new(StatusCode::INSUFFICIENT_STORAGE)
                        .with_xml_body(
                            ErrorResponse::new(BaseCondition::QuotaNotExceeded)
                                .with_namespace(Collection::from(resource).namespace())
                                .to_xml(),
                        )
                        .with_no_cache(),
                    _ if is_half_done => HttpResponse::new(StatusCode::INTERNAL_SERVER_ERROR),
                    EventType::Store(StoreEvent::AssertValueFailed) => {
                        HttpResponse::new(StatusCode::SERVICE_UNAVAILABLE)
                            .with_header("Retry-After", CONFLICT_RETRY_AFTER.to_string())
                    }
                    _ if let Some(retry_after) = retry_after => {
                        HttpResponse::new(StatusCode::SERVICE_UNAVAILABLE)
                            .with_header("Retry-After", retry_after.to_string())
                    }
                    EventType::Limit(LimitEvent::MemoryBudget) => {
                        HttpResponse::new(StatusCode::SERVICE_UNAVAILABLE)
                            .with_header("Retry-After", MEMORY_RETRY_AFTER.to_string())
                    }
                    EventType::Security(_) => HttpResponse::new(StatusCode::FORBIDDEN),
                    _ => HttpResponse::new(StatusCode::INTERNAL_SERVER_ERROR),
                }
            }
            Err(DavError::Parse(err)) => {
                let result = if headers.content_type.is_some_and(|h| h.contains("/xml")) {
                    StatusCode::BAD_REQUEST
                } else {
                    StatusCode::UNSUPPORTED_MEDIA_TYPE
                };

                trc::event!(
                    WebDav(WebDavEvent::Error),
                    SpanId = session.session_id,
                    Url = headers.uri.to_compact_string(),
                    Type = resource.name(),
                    Headers = &headers,
                    Result = result.as_u16(),
                    Reason = err.to_compact_string(),
                    Elapsed = start_time.elapsed(),
                );

                HttpResponse::new(result)
            }
            Err(DavError::Condition(condition)) => {
                let event = WebDavEvent::from(method);

                trc::event!(
                    WebDav(event),
                    SpanId = session.session_id,
                    Url = headers.uri.to_compact_string(),
                    Type = resource.name(),
                    Headers = &headers,
                    Code = condition.code.as_u16(),
                    Result = CompactString::const_new(condition.condition.display_name()),
                    Reason = condition.details,
                    Elapsed = start_time.elapsed(),
                );

                HttpResponse::new(condition.code)
                    .with_xml_body(
                        ErrorResponse::new(condition.condition)
                            .with_namespace(Collection::from(resource).namespace())
                            .to_xml(),
                    )
                    .with_no_cache()
            }
            Err(DavError::Code(code)) => {
                let event = WebDavEvent::from(method);

                trc::event!(
                    WebDav(event),
                    SpanId = session.session_id,
                    Url = headers.uri.to_compact_string(),
                    Type = resource.name(),
                    Headers = &headers,
                    Result = code.as_u16(),
                    Elapsed = start_time.elapsed(),
                );

                HttpResponse::new(code)
            }
        }
    }
}

impl From<dav_proto::parser::Error> for DavError {
    fn from(err: dav_proto::parser::Error) -> Self {
        match err {
            dav_proto::parser::Error::Filter(FilterError::Invalid(Namespace::CalDav)) => {
                DavError::forbidden(CalCondition::ValidFilter)
            }
            dav_proto::parser::Error::Filter(FilterError::UnsupportedCollation(
                Namespace::CalDav,
                collation,
            )) => DavError::forbidden(CalCondition::SupportedCollation(collation)),
            dav_proto::parser::Error::Filter(FilterError::UnsupportedCollation(_, collation)) => {
                DavError::forbidden(CardCondition::SupportedCollation(collation))
            }
            dav_proto::parser::Error::Filter(FilterError::TooComplex(Namespace::CalDav)) => {
                DavError::forbidden(CalCondition::SupportedFilter)
            }
            dav_proto::parser::Error::Filter(FilterError::TooComplex(_)) => {
                DavError::forbidden(CardCondition::SupportedFilter)
            }
            err => DavError::Parse(err),
        }
    }
}

impl From<trc::Error> for DavError {
    fn from(err: trc::Error) -> Self {
        DavError::Internal(err)
    }
}
