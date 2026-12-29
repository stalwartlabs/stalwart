/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::request::Rejection;
use crate::api::notification::{ChangedStates, IntoPushObject, PushEvent};
use common::{
    Server,
    auth::AccessToken,
    cache::http_auth::RevocationEpoch,
    ipc::{CalendarAlert, PushNotification},
};
use compact_str::ToCompactString;
use futures_util::{SinkExt, StreamExt};
use http_proto::HttpSessionData;
use hyper::upgrade::Upgraded;
use hyper_util::rt::TokioIo;
use jmap_proto::request::websocket::WebSocketPushObject;
use std::{
    fmt::Display,
    future::Future,
    mem,
    ops::ControlFlow,
    time::{Duration, Instant},
};
use tokio::time::{error::Elapsed, timeout};
use tokio_tungstenite::WebSocketStream;
use trc::{JmapEvent, LimitEvent};
use tungstenite::{
    Error as WsError, Message,
    protocol::{CloseFrame, frame::coding::CloseCode},
};
use types::type_state::DataType;
use utils::map::bitmap::Bitmap;

pub trait WebSocketHandler: Sync + Send {
    fn handle_websocket_stream(
        &self,
        stream: WebSocketStream<TokioIo<Upgraded>>,
        access_token: AccessToken,
        epoch: RevocationEpoch,
        token_expiry: Option<Instant>,
        session: HttpSessionData,
    ) -> impl Future<Output = ()> + Send;
}

pub(super) struct Connection<'x> {
    pub server: &'x Server,
    pub access_token: AccessToken,
    pub epoch: RevocationEpoch,
    pub session: HttpSessionData,
    pub allowed_types: Bitmap<DataType>,
    pub enabled_types: Bitmap<DataType>,
    stream: WebSocketStream<TokioIo<Upgraded>>,
    changed: ChangedStates,
    alerts: Vec<CalendarAlert>,
    last_request: Instant,
    last_push: Option<Instant>,
    last_heartbeat: Option<Instant>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum CloseReason {
    TokenExpired,
    AuthorizationChanged,
    AuthorizationRevoked,
}

impl WebSocketHandler for Server {
    async fn handle_websocket_stream(
        &self,
        stream: WebSocketStream<TokioIo<Upgraded>>,
        access_token: AccessToken,
        epoch: RevocationEpoch,
        token_expiry: Option<Instant>,
        session: HttpSessionData,
    ) {
        trc::event!(
            Jmap(JmapEvent::WebsocketStart),
            SpanId = session.session_id,
            AccountId = access_token.account_id(),
        );

        let mut allowed_types = Bitmap::all();
        access_token.restrict_data_types(&mut allowed_types);
        Connection {
            server: self,
            access_token,
            epoch,
            session,
            allowed_types,
            enabled_types: Bitmap::new(),
            stream,
            changed: ChangedStates::default(),
            alerts: Vec::new(),
            last_request: Instant::now(),
            last_push: None,
            last_heartbeat: None,
        }
        .run(token_expiry)
        .await;
    }
}

impl CloseReason {
    pub fn as_str(self) -> &'static str {
        match self {
            CloseReason::TokenExpired => "Access token expired",
            CloseReason::AuthorizationChanged => "Authorization changed",
            CloseReason::AuthorizationRevoked => "Authorization revoked",
        }
    }
}

impl Connection<'_> {
    async fn run(mut self, token_expiry: Option<Instant>) {
        let mut push_rx = self
            .server
            .subscribe_push_manager(&self.access_token, self.allowed_types);
        let mut received = Vec::new();
        let mut next_event = self.server.core.jmap.web_socket_heartbeat;

        loop {
            let mut wait = next_event;
            if let Some(expiry) = token_expiry {
                let remaining = expiry.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    self.close(CloseReason::TokenExpired).await;
                    break;
                }
                wait = wait.min(remaining);
            }

            let flow = tokio::select! {
                event = timeout(wait, self.stream.next()) => self.handle_event(event).await,
                is_open = push_rx.recv(&mut received) => {
                    if is_open {
                        self.queue_notifications(&mut received);
                        ControlFlow::Continue(())
                    } else {
                        self.stopped("State manager channel closed");
                        ControlFlow::Break(())
                    }
                }
            };
            if flow.is_break() {
                break;
            }

            let flow = if self.changed.is_empty() && self.alerts.is_empty() {
                self.send_heartbeat().await
            } else {
                self.send_notifications().await
            };
            match flow {
                ControlFlow::Continue(Some(wait)) => next_event = wait,
                ControlFlow::Continue(None) => {}
                ControlFlow::Break(()) => break,
            }
        }
    }

    async fn handle_event(
        &mut self,
        event: Result<Option<Result<Message, WsError>>, Elapsed>,
    ) -> ControlFlow<()> {
        match event {
            Ok(Some(Ok(message))) => {
                self.handle_message(message).await?;
                let now = Instant::now();
                self.last_request = now;
                self.last_heartbeat = Some(now);
                ControlFlow::Continue(())
            }
            Ok(Some(Err(WsError::Capacity(err)))) => {
                trc::event!(
                    Limit(LimitEvent::SizeRequest),
                    SpanId = self.session.session_id,
                    Reason = err.to_compact_string()
                );
                self.send_close(CloseCode::Size, "Message too big").await;
                ControlFlow::Break(())
            }
            Ok(Some(Err(err))) => {
                self.failed("Websocket error", err);
                ControlFlow::Break(())
            }
            Ok(None) => ControlFlow::Break(()),
            Err(_) if self.last_request.elapsed() > self.server.core.jmap.web_socket_timeout => {
                self.stopped("Idle client");
                ControlFlow::Break(())
            }
            Err(_) => ControlFlow::Continue(()),
        }
    }

    async fn handle_message(&mut self, message: Message) -> ControlFlow<()> {
        match message {
            Message::Text(text) => match Box::pin(self.handle_text(&text)).await {
                Ok(Some(response)) => {
                    self.send(
                        Message::Text(response.into()),
                        "Failed to send text message",
                    )
                    .await;
                }
                Ok(None) => {}
                Err(reason) => {
                    self.close(reason).await;
                    return ControlFlow::Break(());
                }
            },
            Message::Ping(bytes) => {
                self.send(Message::Pong(bytes), "Failed to send pong message")
                    .await;
            }
            Message::Close(_) => {
                let _ = self.stream.flush().await;
                return ControlFlow::Break(());
            }
            _ => {}
        }
        ControlFlow::Continue(())
    }

    fn queue_notifications(&mut self, received: &mut Vec<PushNotification>) {
        for notification in received.drain(..) {
            match PushEvent::from(notification) {
                PushEvent::StateChange(change) => self.changed.insert(change, &self.enabled_types),
                PushEvent::CalendarAlert(alert) => {
                    if self.enabled_types.contains(DataType::CalendarAlert) {
                        self.alerts.push(alert);
                    }
                }
            }
        }
    }

    async fn send_notifications(&mut self) -> ControlFlow<(), Option<Duration>> {
        let throttle = self.server.core.jmap.web_socket_throttle;
        if let Some(remaining) = self
            .last_push
            .and_then(|sent| throttle.checked_sub(sent.elapsed()))
            .filter(|remaining| !remaining.is_zero())
        {
            return ControlFlow::Continue(Some(remaining));
        }

        if !self.server.is_access_token_current(&self.access_token) {
            let renewal = self
                .server
                .refresh_access_token(&self.access_token, self.session.remote_ip)
                .await;
            match self.apply_renewal(renewal) {
                Ok(()) => {}
                Err(Rejection::Close(reason)) => {
                    self.close(reason).await;
                    return ControlFlow::Break(());
                }
                Err(Rejection::Failed(err)) => {
                    trc::error!(err.span_id(self.session.session_id));
                }
            }
        }

        let alerts = mem::take(&mut self.alerts)
            .into_iter()
            .map(IntoPushObject::into_push_object);
        for push in alerts.chain(self.changed.take()) {
            let payload = WebSocketPushObject {
                push,
                push_state: None,
            };
            match payload.to_json() {
                Ok(json) => {
                    self.send(
                        Message::Text(json.into()),
                        "Failed to send state change message.",
                    )
                    .await;
                }
                Err(err) => self.failed("Failed to serialize state change message.", err),
            }
        }

        let now = Instant::now();
        self.last_push = Some(now);
        self.last_heartbeat = Some(now);
        ControlFlow::Continue(Some(self.server.core.jmap.web_socket_heartbeat))
    }

    async fn send_heartbeat(&mut self) -> ControlFlow<(), Option<Duration>> {
        let heartbeat = self.server.core.jmap.web_socket_heartbeat;
        if self
            .last_heartbeat
            .is_some_and(|sent| sent.elapsed() <= heartbeat)
        {
            return ControlFlow::Continue(None);
        }
        if self
            .send(
                Message::Ping(Vec::new().into()),
                "Failed to send ping message.",
            )
            .await
        {
            self.last_heartbeat = Some(Instant::now());
            ControlFlow::Continue(Some(heartbeat))
        } else {
            ControlFlow::Break(())
        }
    }

    async fn send(&mut self, message: Message, failure: &'static str) -> bool {
        match self.stream.send(message).await {
            Ok(()) => true,
            Err(err) => {
                self.failed(failure, err);
                false
            }
        }
    }

    async fn close(&mut self, reason: CloseReason) {
        self.stopped(reason.as_str());
        self.send_close(CloseCode::Policy, reason.as_str()).await;
    }

    async fn send_close(&mut self, code: CloseCode, reason: &'static str) {
        let _ = self
            .stream
            .close(Some(CloseFrame {
                code,
                reason: reason.into(),
            }))
            .await;
    }

    fn stopped(&self, reason: &'static str) {
        trc::event!(
            Jmap(JmapEvent::WebsocketStop),
            SpanId = self.session.session_id,
            Reason = reason
        );
    }

    pub(super) fn failed(&self, details: &'static str, reason: impl Display) {
        trc::event!(
            Jmap(JmapEvent::WebsocketError),
            Details = details,
            SpanId = self.session.session_id,
            Reason = reason.to_compact_string()
        );
    }
}
