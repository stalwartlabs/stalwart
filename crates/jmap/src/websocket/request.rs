/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::stream::{CloseReason, Connection};
use crate::api::{
    ToRequestError, budget::ReserveParse, notification::PushAccess, request::RequestHandler,
    session::OAuthCapabilities,
};
use common::{
    BuildServer, Server,
    auth::AccessToken,
    network::memory::{MemoryClass, MemoryReservation},
};
use jmap_proto::{
    error::request::RequestError,
    request::websocket::{
        WebSocketMessage, WebSocketRequest, WebSocketRequestError, WebSocketResponse,
    },
};
use utils::map::bitmap::Bitmap;

pub(super) enum Rejection {
    Close(CloseReason),
    Failed(trc::Error),
}

impl Connection<'_> {
    pub(super) async fn handle_text(&mut self, text: &str) -> Result<Option<String>, CloseReason> {
        let server = self.server.inner.build_server();
        let renewal = server
            .renew_push_access(&self.access_token, &mut self.epoch, self.session.remote_ip)
            .await;
        match self.apply_renewal(renewal) {
            Ok(()) => {}
            Err(Rejection::Close(reason)) => return Err(reason),
            Err(Rejection::Failed(err)) => {
                trc::error!(
                    err.details("Failed to renew WebSocket access token")
                        .span_id(self.session.session_id)
                );
                return Ok(self.encode_error(
                    RequestError::internal_server_error(),
                    WebSocketMessage::parse_id(text),
                ));
            }
        }
        let _in_flight = match server
            .is_http_authenticated_request_allowed(&self.access_token, self.session.remote_ip)
            .await
        {
            Ok(in_flight) => in_flight,
            Err(err) => return Ok(self.refuse(text, err)),
        };
        let mut reservation = server.memory_reservation(MemoryClass::Read);
        let kept = match reservation.reserve_parse(text.as_bytes()) {
            Ok(kept) => kept,
            Err(err) => return Ok(self.refuse(text, err)),
        };

        let config = &server.core.jmap;
        let message = WebSocketMessage::parse(
            text.as_bytes(),
            config.request_max_calls,
            config.request_max_size,
        );
        reservation.shrink_to(kept);
        match message {
            Ok(WebSocketMessage::Request(request)) => {
                Ok(self.handle_request(&server, request, reservation).await)
            }
            Ok(WebSocketMessage::PushEnable(push_enable)) => {
                self.enabled_types = if push_enable.data_types.is_empty() {
                    Bitmap::all()
                } else {
                    push_enable.data_types.into()
                };
                self.enabled_types.intersection(&self.allowed_types);
                Ok(None)
            }
            Ok(WebSocketMessage::PushDisable) => {
                self.enabled_types = Bitmap::new();
                Ok(None)
            }
            Err(err) => {
                let response = self.encode_error(err.error.to_request_error(), err.request_id);
                trc::error!(
                    err.error
                        .details("Rejected WebSocket message")
                        .span_id(self.session.session_id)
                );
                Ok(response)
            }
        }
    }

    async fn handle_request(
        &mut self,
        server: &Server,
        WebSocketRequest { id, mut request }: WebSocketRequest<'_>,
        mut reservation: MemoryReservation,
    ) -> Option<String> {
        request.using = self.access_token.allowed_capabilities(request.using);
        let response = server
            .handle_jmap_request(request, &self.access_token, &self.session, &mut reservation)
            .await;
        let response = WebSocketResponse::from_response(response, id);
        match response.to_json() {
            Ok(json) => Some(json),
            Err(err) => {
                self.failed("Failed to serialize response", err);
                self.encode_error(RequestError::internal_server_error(), response.request_id)
            }
        }
    }

    pub(super) fn apply_renewal(
        &mut self,
        renewal: trc::Result<Option<AccessToken>>,
    ) -> Result<(), Rejection> {
        match renewal {
            Ok(Some(renewed)) => {
                if renewed.push_scope_matches(&self.access_token, Bitmap::all(), self.allowed_types)
                {
                    self.access_token = renewed;
                    Ok(())
                } else {
                    Err(Rejection::Close(CloseReason::AuthorizationChanged))
                }
            }
            Ok(None) => Ok(()),
            Err(err)
                if matches!(
                    err.as_ref(),
                    trc::EventType::Auth(_) | trc::EventType::Security(_)
                ) =>
            {
                Err(Rejection::Close(CloseReason::AuthorizationRevoked))
            }
            Err(err) => Err(Rejection::Failed(err)),
        }
    }

    fn refuse(&self, text: &str, err: trc::Error) -> Option<String> {
        let response = self.encode_error(err.to_request_error(), WebSocketMessage::parse_id(text));
        trc::error!(err.span_id(self.session.session_id));
        response
    }

    fn encode_error(&self, error: RequestError<'_>, request_id: Option<String>) -> Option<String> {
        match WebSocketRequestError::from_error(error, request_id).to_json() {
            Ok(json) => Some(json),
            Err(err) => {
                self.failed("Failed to serialize error response", err);
                None
            }
        }
    }
}
