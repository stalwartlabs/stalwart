/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::Request;
use crate::{
    error::request::{RequestError, RequestErrorType, RequestLimitError},
    object::AnyId,
    request::{
        Call, RequestMethod,
        parser::{CallList, ErrorText, LenientCall, json_error_event},
    },
    response::{Response, ResponseMethod, serialize::serialize_hex, status::PushObject},
};
use ahash::AHashMap;
use compact_str::{CompactString, ToCompactString, format_compact};
use serde::{
    Deserialize, Deserializer,
    de::{self, MapAccess, Visitor},
};
use simdutf8::basic::from_utf8;
use std::{borrow::Cow, fmt, marker::PhantomData};
use types::type_state::DataType;
use utils::text::CowStr;

#[derive(Debug)]
pub struct WebSocketRequest<'x> {
    pub id: Option<String>,
    pub request: Request<'x>,
}

#[derive(Debug, serde::Serialize)]
pub struct WebSocketResponse<'x> {
    #[serde(rename = "@type")]
    _type: WebSocketResponseType,

    #[serde(rename = "methodResponses")]
    method_responses: Vec<Call<ResponseMethod<'x>>>,

    #[serde(rename = "sessionState")]
    #[serde(serialize_with = "serialize_hex")]
    session_state: u32,

    #[serde(rename = "createdIds")]
    #[serde(skip_serializing_if = "Option::is_none")]
    created_ids: Option<AHashMap<String, AnyId>>,

    #[serde(rename = "requestId")]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub request_id: Option<String>,
}

#[derive(Debug, PartialEq, Eq, serde::Serialize)]
pub enum WebSocketResponseType {
    Response,
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct WebSocketPushEnable {
    pub data_types: Vec<DataType>,
    pub push_state: Option<String>,
}

#[derive(Debug)]
pub enum WebSocketMessage<'x> {
    Request(WebSocketRequest<'x>),
    PushEnable(WebSocketPushEnable),
    PushDisable,
}

#[derive(serde::Serialize, Debug)]
pub struct WebSocketPushObject {
    #[serde(flatten)]
    pub push: PushObject,

    #[serde(rename = "pushState")]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub push_state: Option<String>,
}

#[derive(Debug, serde::Serialize)]
pub struct WebSocketRequestError<'x> {
    #[serde(rename = "@type")]
    pub type_: WebSocketRequestErrorType,

    #[serde(rename = "type")]
    p_type: RequestErrorType,

    #[serde(skip_serializing_if = "Option::is_none")]
    limit: Option<RequestLimitError>,
    status: u16,
    detail: Cow<'x, str>,

    #[serde(rename = "requestId")]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub request_id: Option<String>,
}

#[derive(serde::Serialize, Debug)]
pub enum WebSocketRequestErrorType {
    RequestError,
}

#[derive(Debug)]
pub struct WebSocketParseError {
    pub error: trc::Error,
    pub request_id: Option<String>,
}

#[derive(Deserialize)]
struct WebSocketMessageId {
    id: Option<String>,
}

enum MessageType {
    Request,
    PushEnable,
    PushDisable,
    None,
}

impl<'x> WebSocketMessage<'x> {
    #[cold]
    #[inline(never)]
    fn parse_lenient(
        text: &'x str,
        err: serde_json::Error,
    ) -> Result<Self, (trc::JmapEvent, CompactString)> {
        let reason = ErrorText::capped(err);
        serde_json::from_str::<LenientWebSocketMessage>(text)
            .map(|message| message.0)
            .map_err(|_| (json_error_event(text), reason))
    }

    pub fn parse(
        json: &'x [u8],
        max_calls: usize,
        max_size: usize,
    ) -> Result<Self, WebSocketParseError> {
        if json.len() > max_size {
            return Err(WebSocketParseError {
                error: trc::LimitEvent::SizeRequest.into_err(),
                request_id: None,
            });
        }
        let text = from_utf8(json).map_err(|err| {
            WebSocketParseError::invalid(trc::JmapEvent::NotJson, err.to_compact_string(), None)
        })?;
        match serde_json::from_str::<Self>(text).or_else(|err| Self::parse_lenient(text, err)) {
            Ok(WebSocketMessage::Request(mut req)) => {
                let error = if let Some(capability) = req.request.unknown_capability.take() {
                    trc::JmapEvent::UnknownCapability
                        .into_err()
                        .details(capability)
                } else if req.request.method_calls.len() > max_calls {
                    trc::LimitEvent::CallsIn.into_err()
                } else {
                    return Ok(WebSocketMessage::Request(req));
                };
                Err(WebSocketParseError {
                    error,
                    request_id: req.id,
                })
            }
            Ok(msg) => Ok(msg),
            Err((event, err)) => Err(WebSocketParseError::invalid(
                event,
                err,
                Self::parse_id(text),
            )),
        }
    }

    #[cold]
    #[inline(never)]
    pub fn parse_id(text: &str) -> Option<String> {
        serde_json::from_str::<WebSocketMessageId>(text)
            .ok()
            .and_then(|message| message.id)
    }
}

impl WebSocketParseError {
    #[cold]
    #[inline(never)]
    fn invalid(event: trc::JmapEvent, err: CompactString, request_id: Option<String>) -> Self {
        WebSocketParseError {
            error: event
                .into_err()
                .details(format_compact!("Invalid WebSocket JMAP request {err}")),
            request_id,
        }
    }
}

impl<'de: 'x, 'x: 'de> Deserialize<'de> for WebSocketMessage<'x> {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        deserializer.deserialize_map(WebSocketMessageVisitor::<Vec<Call<RequestMethod<'x>>>> {
            _calls: PhantomData,
        })
    }
}

struct LenientWebSocketMessage<'x>(WebSocketMessage<'x>);

impl<'de> Deserialize<'de> for LenientWebSocketMessage<'de> {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        deserializer
            .deserialize_map(WebSocketMessageVisitor::<Vec<LenientCall<'de>>> {
                _calls: PhantomData,
            })
            .map(LenientWebSocketMessage)
    }
}

struct WebSocketMessageVisitor<C> {
    _calls: PhantomData<C>,
}

impl<'de, C: CallList<'de>> Visitor<'de> for WebSocketMessageVisitor<C> {
    type Value = WebSocketMessage<'de>;

    fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
        formatter.write_str("a WebSocketMessage as a map")
    }

    fn visit_map<V>(self, mut map: V) -> Result<WebSocketMessage<'de>, V::Error>
    where
        V: MapAccess<'de>,
    {
        let mut message_type = MessageType::None;
        let mut request = WebSocketRequest {
            id: None,
            request: Request::default(),
        };
        let mut push_enable = WebSocketPushEnable::default();

        let mut found_request_keys = false;
        let mut found_push_keys = false;

        while let Some(CowStr(key)) = map.next_key()? {
            hashify::fnc_map!(key.as_bytes(),
                b"@type" => {
                    message_type = MessageType::parse(&map.next_value::<CowStr>()?.0);
                },
                b"dataTypes" => {
                    push_enable.data_types = map.next_value::<Option<Vec<DataType>>>()?.unwrap_or_default();
                    found_push_keys = true;
                },
                b"pushState" => {
                    push_enable.push_state = map.next_value()?;
                    found_push_keys = true;
                },
                b"id" => {
                    request.id = map.next_value()?;
                },
                _ => {
                    request.request.deserialize_field::<V, C>(&key, &mut map)?;
                    found_request_keys = true;
                }
            );
        }

        match message_type {
            MessageType::Request if found_request_keys => Ok(WebSocketMessage::Request(request)),
            MessageType::PushEnable if found_push_keys => {
                Ok(WebSocketMessage::PushEnable(push_enable))
            }
            MessageType::PushDisable if !found_request_keys && !found_push_keys => {
                Ok(WebSocketMessage::PushDisable)
            }
            _ => Err(de::Error::custom("Invalid WebSocket JMAP request")),
        }
    }
}

impl MessageType {
    fn parse(s: &str) -> Self {
        hashify::fnc_map!(s.as_bytes(),
            b"Request" => Some(MessageType::Request),
            b"WebSocketPushEnable" => Some(MessageType::PushEnable),
            b"WebSocketPushDisable" => Some(MessageType::PushDisable),
            _ => None,
        )
        .unwrap_or(MessageType::None)
    }
}

impl<'x> WebSocketRequestError<'x> {
    pub fn from_error(error: RequestError<'x>, request_id: Option<String>) -> Self {
        Self {
            type_: WebSocketRequestErrorType::RequestError,
            p_type: error.p_type,
            limit: error.limit,
            status: error.status,
            detail: error.detail,
            request_id,
        }
    }

    pub fn to_json(&self) -> serde_json::Result<String> {
        serde_json::to_string(self)
    }
}

impl<'x> From<RequestError<'x>> for WebSocketRequestError<'x> {
    fn from(value: RequestError<'x>) -> Self {
        Self::from_error(value, None)
    }
}

impl<'x> WebSocketResponse<'x> {
    pub fn from_response(response: Response<'x>, request_id: Option<String>) -> Self {
        Self {
            _type: WebSocketResponseType::Response,
            method_responses: response.method_responses,
            session_state: response.session_state,
            created_ids: response.echo_created_ids.then_some(response.created_ids),
            request_id,
        }
    }

    pub fn to_json(&self) -> Result<String, sonic_rs::Error> {
        sonic_rs::to_string(self)
    }
}

impl WebSocketPushObject {
    pub fn to_json(&self) -> serde_json::Result<String> {
        serde_json::to_string(self)
    }
}
