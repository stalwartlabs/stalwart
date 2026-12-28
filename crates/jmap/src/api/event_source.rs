/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::api::notification::{ChangedStates, IntoPushObject, PushAccess, PushEvent};
use common::{
    BuildServer, LONG_1D_SLUMBER, Server, auth::AccessToken, cache::http_auth::RevocationEpoch,
};
use http_body_util::{StreamBody, combinators::BoxBody};
use http_proto::*;
use hyper::{
    StatusCode,
    body::{Bytes, Frame},
};
use jmap_proto::response::status::PushObject;
use std::time::{Duration, Instant};
use std::{future::Future, net::IpAddr, str::FromStr};
use sync_wrapper::SyncFuture;
use types::type_state::DataType;
use utils::map::bitmap::Bitmap;

struct Ping {
    interval: Duration,
    last_ping: Option<Instant>,
    payload: Bytes,
}

trait ServerSentEvent {
    fn to_event(&self) -> Option<Frame<Bytes>>;
}

pub trait EventSourceHandler: Sync + Send {
    fn handle_event_source(
        &self,
        req: HttpRequest,
        access_token: AccessToken,
        epoch: RevocationEpoch,
        remote_ip: IpAddr,
    ) -> impl Future<Output = trc::Result<HttpResponse>> + Send;
}

impl EventSourceHandler for Server {
    async fn handle_event_source(
        &self,
        req: HttpRequest,
        mut access_token: AccessToken,
        mut revocation_epoch: RevocationEpoch,
        remote_ip: IpAddr,
    ) -> trc::Result<HttpResponse> {
        let mut ping = 0;
        let mut types = Bitmap::default();
        let mut close_after_state = false;

        for (key, value) in
            http_proto::form_urlencoded::parse(req.uri().query().unwrap_or_default().as_bytes())
        {
            hashify::fnc_map!(key.as_bytes(),
                "types" => {
                    for type_state in value.split(',') {
                        if type_state == "*" {
                            types = Bitmap::all();
                            break;
                        } else if let Ok(type_state) = DataType::from_str(type_state) {
                            types.insert(type_state);
                        } else {
                            return Err(trc::ResourceEvent::BadParameters.into_err());
                        }
                    }
                },
                "closeafter" => match value.as_ref() {
                    "state" => {
                        close_after_state = true;
                    }
                    "no" => {}
                    _ => return Err(trc::ResourceEvent::BadParameters.into_err()),
                },
                "ping" => match value.parse::<u32>() {
                    Ok(value) => {
                        ping = value;
                    }
                    Err(_) => return Err(trc::ResourceEvent::BadParameters.into_err()),
                },
                _ => {}
            );
        }

        let mut ping = if ping > 0 {
            #[cfg(not(stalwart_tests))]
            let interval = ping.max(30);
            #[cfg(stalwart_tests)]
            let interval = ping;
            let interval_duration = Duration::from_secs(interval as u64);

            Ping {
                interval: interval_duration,
                last_ping: None,
                payload: Bytes::from(format!(
                    "event: ping\ndata: {{\"interval\": {}}}\n\n",
                    interval
                )),
            }
            .into()
        } else {
            None
        };

        let requested_types = types;
        access_token.restrict_data_types(&mut types);
        let mut push_rx = self.subscribe_push_manager(&access_token, types);
        let inner = self.inner.clone();
        let mut changed = ChangedStates::default();
        let throttle = self.core.jmap.event_source_throttle;

        Ok(HttpResponse::new(StatusCode::OK)
            .with_content_type("text/event-stream")
            .with_cache_control("no-store")
            .with_stream_body(BoxBody::new(StreamBody::new(async_stream::stream! {
                let mut last_message = None;
                let mut timeout =
                    ping.as_ref().map(|p| p.interval).unwrap_or(LONG_1D_SLUMBER);
                let mut notifications = Vec::new();

                loop {
                    let received = tokio::time::timeout(timeout, push_rx.recv(&mut notifications)).await;

                    let server = inner.build_server();
                    let renewal = SyncFuture::new(server.renew_push_access(
                        &access_token,
                        &mut revocation_epoch,
                        remote_ip,
                    ))
                    .await;
                    match renewal {
                        Ok(Some(renewed)) => {
                            if !renewed.push_scope_matches(&access_token, requested_types, types) {
                                break;
                            }
                            access_token = renewed;
                        }
                        Ok(None) => (),
                        Err(_) => break,
                    }

                    match received {
                        Ok(true) => {
                            for notification in notifications.drain(..) {
                                match PushEvent::from(notification) {
                                    PushEvent::StateChange(change) => changed.insert(change, &types),
                                    PushEvent::CalendarAlert(alert) => {
                                        if let Some(event) = alert.into_push_object().to_event() {
                                            yield Ok(event);
                                        }
                                    }
                                }
                            }
                        }
                        Ok(false) => break,
                        Err(_) => (),
                    }

                    timeout = if !changed.is_empty() {
                        let elapsed = last_message.map_or(throttle, |sent: Instant| sent.elapsed());
                        if elapsed >= throttle {
                            last_message = Some(Instant::now());
                            if let Some(event) = changed.take().and_then(|states| states.to_event()) {
                                yield Ok(event);
                            }

                            if close_after_state {
                                break;
                            }

                            ping.as_ref().map(|p| p.interval).unwrap_or(LONG_1D_SLUMBER)
                        } else {
                            throttle - elapsed
                        }
                    } else if let Some(ping) = &mut ping {
                        let elapsed = ping.last_ping.map_or(ping.interval, |sent| sent.elapsed());
                        if elapsed >= ping.interval {
                            ping.last_ping = Some(Instant::now());
                            yield Ok(Frame::data(ping.payload.clone()));
                            ping.interval
                        } else {
                            ping.interval - elapsed
                        }
                    } else {
                        LONG_1D_SLUMBER
                    };
                }
            }))))
    }
}

impl ServerSentEvent for PushObject {
    fn to_event(&self) -> Option<Frame<Bytes>> {
        let name = match self {
            PushObject::StateChange { .. } => "state",
            PushObject::EmailPush { .. } => "emailPush",
            PushObject::CalendarAlert { .. } => "calendarAlert",
        };
        match serde_json::to_string(self) {
            Ok(data) => Some(Frame::data(
                format!("event: {name}\ndata: {data}\n\n").into(),
            )),
            Err(err) => {
                trc::error!(
                    trc::ResourceEvent::Error
                        .into_err()
                        .details("Failed to serialize event source message")
                        .reason(err)
                );
                None
            }
        }
    }
}
