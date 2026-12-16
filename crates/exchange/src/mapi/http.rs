/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

use super::session::{ContextId, SessionKey, SessionKind};
use exchange_proto::{
    common::UtcSeconds,
    mapi::{
        Endpoint, RequestType, ResponseCode,
        http::{
            CONTENT_TYPE, MapiHeaders, PENDING_PERIOD_MS, RawMapiHeaders, header, validate_headers,
            write_error_page,
        },
        stream::{DoneTrailer, MetaTag, write_done, write_meta},
    },
};
use http_proto::{HttpRequest, HttpResponse};
use hyper::StatusCode;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

const DONE_TRAILER_HINT: usize = 96;

pub const SERVER_APPLICATION: &str = "Exchange/15.02.1544.004";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Expiration {
    Connect,
    Session,
}

impl Expiration {
    fn millis(self) -> u32 {
        match self {
            Expiration::Connect => exchange_proto::mapi::http::EXPIRATION_CONNECT_MS,
            Expiration::Session => exchange_proto::mapi::http::EXPIRATION_MS,
        }
    }
}

pub struct Envelope {
    pub endpoint: Endpoint,
    pub request_type: RequestType,
    pub request_id: Box<str>,
    pub client_info: Option<Box<str>>,
    pub context: ContextId,
    pub started: Instant,
    pub start_time: UtcSeconds,
}

pub struct Reply {
    pub body: Vec<u8>,
    pub response_code: Option<ResponseCode>,
    pub expiration: Option<Expiration>,
}

impl Reply {
    pub fn response_code(code: ResponseCode) -> Self {
        Reply {
            body: Vec::new(),
            response_code: Some(code),
            expiration: None,
        }
    }
}

pub fn endpoint_from_path(path: &str) -> Option<Endpoint> {
    let rest = path.trim_start_matches('/');
    let (_, rest) = rest.split_once('/')?;
    let segment = rest.split('/').next().unwrap_or_default();
    hashify::map_ignore_case!(segment.as_bytes(), Endpoint,
        "emsmdb" => Endpoint::Emsmdb,
        "nspi" => Endpoint::Nspi,
    )
    .copied()
}

fn header_bytes<'a>(req: &'a HttpRequest, name: &str) -> Option<&'a [u8]> {
    req.headers().get(name).map(|value| value.as_bytes())
}

pub fn parse_envelope(req: &HttpRequest, endpoint: Endpoint) -> Result<Envelope, EnvelopeError> {
    let raw = RawMapiHeaders {
        request_type: header_bytes(req, header::REQUEST_TYPE),
        request_id: header_bytes(req, header::REQUEST_ID),
        client_info: header_bytes(req, header::CLIENT_INFO),
        client_application: header_bytes(req, header::CLIENT_APPLICATION),
        content_type: header_bytes(req, hyper::header::CONTENT_TYPE.as_str()),
    };
    let MapiHeaders {
        request_type,
        request_id,
        client_info,
        ..
    } = validate_headers(endpoint, &raw).map_err(|err| EnvelopeError {
        code: err.response_code(),
        request_type: raw
            .request_type
            .and_then(|value| std::str::from_utf8(value).ok())
            .map(Box::from),
        request_id: raw
            .request_id
            .and_then(|value| std::str::from_utf8(value).ok())
            .map(Box::from),
    })?;
    let context = ContextId::derive(
        client_info.unwrap_or_default().as_bytes(),
        context_request_id(request_id.as_str()).as_bytes(),
    );
    Ok(Envelope {
        endpoint,
        request_type,
        request_id: request_id.as_str().into(),
        client_info: client_info.map(Box::from),
        context,
        started: Instant::now(),
        start_time: UtcSeconds(
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX)),
        ),
    })
}

fn context_request_id(request_id: &str) -> &str {
    request_id
        .rsplit_once(':')
        .map_or(request_id, |(guid, _)| guid)
}

pub struct EnvelopeError {
    pub code: ResponseCode,
    pub request_type: Option<Box<str>>,
    pub request_id: Option<Box<str>>,
}

impl EnvelopeError {
    pub fn new(code: ResponseCode) -> Self {
        EnvelopeError {
            code,
            request_type: None,
            request_id: None,
        }
    }

    pub fn into_response(self) -> HttpResponse {
        let mut body = Vec::new();
        write_error_page(&mut body, self.code);
        let mut response = HttpResponse::new(StatusCode::OK)
            .with_content_type(self.code.content_type())
            .with_header(header::RESPONSE_CODE, self.code.code().to_string())
            .with_header(header::SERVER_APPLICATION, SERVER_APPLICATION)
            .with_cache_control("private")
            .with_binary_body(body);
        if let Some(request_type) = self.request_type {
            response = response.with_header(header::REQUEST_TYPE, request_type.as_ref());
        }
        if let Some(request_id) = self.request_id {
            response = response.with_header(header::REQUEST_ID, request_id.as_ref());
        }
        response
    }
}

pub(crate) fn endpoint_path(endpoint: Endpoint) -> &'static str {
    match endpoint {
        Endpoint::Emsmdb => "/mapi/emsmdb",
        Endpoint::Nspi => "/mapi/nspi",
    }
}

impl Envelope {
    pub fn error(&self, code: ResponseCode) -> HttpResponse {
        EnvelopeError {
            code,
            request_type: Some(self.request_type.header_value().into()),
            request_id: Some(self.request_id.clone()),
        }
        .into_response()
    }

    pub fn context_key(&self, kind: SessionKind, account_id: u32) -> SessionKey {
        SessionKey::new(kind, account_id, self.context)
    }

    pub fn reply(&self, reply: Reply) -> HttpResponse {
        if let Some(code) = reply
            .response_code
            .filter(|code| *code != ResponseCode::Success)
        {
            return self.error(code);
        }
        let mut body = Vec::with_capacity(DONE_TRAILER_HINT.saturating_add(reply.body.len()));
        write_meta(&mut body, MetaTag::Processing);
        write_done(
            &mut body,
            &DoneTrailer {
                start: self.start_time,
                elapsed_ms: u32::try_from(self.started.elapsed().as_millis()).unwrap_or(u32::MAX),
                response_code: None,
            },
        );
        body.extend_from_slice(&reply.body);
        self.response(reply.expiration).with_binary_body(body)
    }

    fn response(&self, expiration: Option<Expiration>) -> HttpResponse {
        let mut response = HttpResponse::new(StatusCode::OK)
            .with_content_type(CONTENT_TYPE)
            .with_header(header::REQUEST_TYPE, self.request_type.header_value())
            .with_header(header::REQUEST_ID, self.request_id.as_ref())
            .with_header(header::RESPONSE_CODE, "0")
            .with_header(header::SERVER_APPLICATION, SERVER_APPLICATION)
            .with_header(header::PENDING_PERIOD, PENDING_PERIOD_MS.to_string())
            .with_cache_control("private");
        if let Some(client_info) = &self.client_info {
            response = response.with_header(header::CLIENT_INFO, client_info.as_ref());
        }
        if let Some(expiration) = expiration {
            response =
                response.with_header(header::EXPIRATION_INFO, expiration.millis().to_string());
        }
        response
    }
}
