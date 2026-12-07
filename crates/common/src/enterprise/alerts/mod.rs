/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: LicenseRef-SEL
 *
 * This file is subject to the Stalwart Enterprise License Agreement (SEL) and
 * is NOT open source software.
 *
 */

pub mod channel;
pub mod send;

use super::{AlertContent, AlertContentToken, AlertMethod, MetricAlert};
use crate::Server;
use crate::expr::{Bump, functions::EmptyResolver};
use ahash::AHashMap;
use compact_str::CompactString;
use futures::future::join_all;
use mail_builder::{
    MessageBuilder,
    headers::{
        HeaderType,
        address::{Address, EmailAddress},
    },
};
use send::{AlertSource, PagerDutyAction, SendResult, until};
use std::{fmt::Write, time::Duration};
use store::write::now;
use tokio::time::Instant;
use trc::{Collector, TelemetryEvent};

const ALERT_RUN_DEADLINE: Duration = Duration::from_secs(240);

#[derive(Debug, PartialEq, Eq)]
pub struct AlertMessage {
    pub from: String,
    pub to: Vec<String>,
    pub body: Vec<u8>,
}

#[derive(Debug, Default)]
pub struct AlertTracker {
    states: AHashMap<u64, AlertState>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AlertState {
    Clear,
    Firing,
    FiringUnsent(Delivery),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Delivery {
    pub delivered: u32,
    pub recipients: u32,
    pub episode: u32,
}

#[derive(Clone, Copy)]
enum AlertAction {
    Notify { delivery: Delivery, retry: bool },
    Resolve { previous: Option<AlertState> },
}

#[derive(Clone, Copy)]
enum Outcome {
    Done,
    Partial(Delivery),
}

const _: () = assert!(size_of::<AlertState>() <= 16);

pub struct PendingAlerts<'x> {
    server: &'x Server,
    actions: Vec<(&'x MetricAlert, AlertAction)>,
}

impl Server {
    pub async fn process_alerts(&self, tracker: &mut AlertTracker) -> Vec<AlertMessage> {
        let (messages, pending) = self.evaluate_alerts(tracker).await;
        pending.deliver(tracker).await;
        messages
    }

    pub async fn evaluate_alerts(
        &self,
        tracker: &mut AlertTracker,
    ) -> (Vec<AlertMessage>, PendingAlerts<'_>) {
        let mut pending = PendingAlerts {
            server: self,
            actions: Vec::new(),
        };
        let Some(enterprise) = self.core.enterprise.as_ref() else {
            tracker.states.clear();
            return (Vec::new(), pending);
        };
        let alerts = &enterprise.metrics_alerts;
        let mut previous = std::mem::take(&mut tracker.states);
        tracker.states.reserve(alerts.len());

        let mut arena = Bump::new();
        for alert in alerts {
            let id = alert.id.id().id();
            let firing = self
                .eval_if(&alert.condition, &EmptyResolver, &mut arena, 0)
                .await
                .unwrap_or(false);
            let state = previous.remove(&id);
            let action = match (firing, state) {
                (true, Some(AlertState::Firing)) | (false, Some(AlertState::Clear)) => {
                    if let Some(state) = state {
                        tracker.states.insert(id, state);
                    }
                    continue;
                }
                (true, Some(AlertState::FiringUnsent(delivery))) => AlertAction::Notify {
                    delivery,
                    retry: true,
                },
                (true, _) => AlertAction::Notify {
                    delivery: Delivery {
                        delivered: 0,
                        recipients: 0,
                        episode: now() as u32,
                    },
                    retry: false,
                },
                (false, previous) => AlertAction::Resolve { previous },
            };
            pending.actions.push((alert, action));
        }

        let mut messages = Vec::new();
        for (alert, action) in &pending.actions {
            if matches!(action, AlertAction::Notify { retry: false, .. }) {
                self.notify_local(alert, &mut messages);
            }
        }

        (messages, pending)
    }

    fn notify_local(&self, alert: &MetricAlert, messages: &mut Vec<AlertMessage>) {
        for method in &alert.method {
            match method {
                AlertMethod::Email {
                    from_name,
                    from_addr,
                    to,
                    subject,
                    body,
                } => {
                    let subject = subject.build();
                    trc::event!(
                        Telemetry(TelemetryEvent::AlertMessage),
                        Id = alert.id.id().id(),
                        Type = "email",
                        To = to
                            .iter()
                            .map(|t| trc::Value::from(CompactString::from(t)))
                            .collect::<Vec<_>>(),
                        Details = subject.clone()
                    );

                    messages.push(AlertMessage {
                        from: from_addr.clone(),
                        to: to.clone(),
                        body: MessageBuilder::new()
                            .from(Address::Address(EmailAddress {
                                name: from_name.as_ref().map(|s| s.into()),
                                email: from_addr.as_str().into(),
                            }))
                            .header(
                                "To",
                                HeaderType::Address(Address::List(
                                    to.iter()
                                        .map(|to| {
                                            Address::Address(EmailAddress {
                                                name: None,
                                                email: to.as_str().into(),
                                            })
                                        })
                                        .collect(),
                                )),
                            )
                            .header("Auto-Submitted", HeaderType::Text("auto-generated".into()))
                            .message_id(self.core.network.message_id())
                            .subject(subject)
                            .text_body(body.build())
                            .write_to_vec()
                            .unwrap_or_default(),
                    });
                }
                AlertMethod::Event { message } => {
                    trc::event!(
                        Telemetry(TelemetryEvent::AlertEvent),
                        Id = alert.id.id().id(),
                        Details = message.as_ref().map(|m| m.build())
                    );
                }
                AlertMethod::Gateway(_)
                | AlertMethod::Webhook(_)
                | AlertMethod::Ntfy(_)
                | AlertMethod::Gotify(_)
                | AlertMethod::PagerDuty(_) => {}
            }
        }
    }

    async fn notify_remote(
        &self,
        alert: &MetricAlert,
        deadline: Instant,
        mut delivery: Delivery,
    ) -> Outcome {
        let source = AlertSource {
            server: self,
            alert_id: alert.id.id().id(),
        };
        let mut done = true;
        for method in &alert.method {
            let (channel, result) = match method {
                AlertMethod::Email { .. } | AlertMethod::Event { .. } => continue,
                AlertMethod::Gateway(channel) => {
                    done &= channel.send(&source, deadline, &mut delivery).await;
                    continue;
                }
                AlertMethod::Webhook(channel) => {
                    ("webhook", until(deadline, channel.send(&source)).await)
                }
                AlertMethod::Ntfy(channel) => ("ntfy", until(deadline, channel.send()).await),
                AlertMethod::Gotify(channel) => ("gotify", until(deadline, channel.send()).await),
                AlertMethod::PagerDuty(channel) => (
                    "pagerDuty",
                    until(deadline, channel.send(&source, PagerDutyAction::Trigger)).await,
                ),
            };
            done &= report(source.alert_id, channel, result);
        }
        if done {
            Outcome::Done
        } else {
            Outcome::Partial(delivery)
        }
    }

    async fn resolve_remote(&self, alert: &MetricAlert, deadline: Instant) -> Outcome {
        let source = AlertSource {
            server: self,
            alert_id: alert.id.id().id(),
        };
        let mut done = true;
        for method in &alert.method {
            if let AlertMethod::PagerDuty(channel) = method {
                done &= report(
                    source.alert_id,
                    "pagerDuty",
                    until(deadline, channel.send(&source, PagerDutyAction::Resolve)).await,
                );
            }
        }
        if done {
            Outcome::Done
        } else {
            Outcome::Partial(Delivery {
                delivered: 0,
                recipients: 0,
                episode: 0,
            })
        }
    }
}

impl PendingAlerts<'_> {
    pub async fn deliver(self, tracker: &mut AlertTracker) {
        let server = self.server;
        let deadline = Instant::now() + ALERT_RUN_DEADLINE;
        let outcomes = join_all(self.actions.iter().map(|(alert, action)| async move {
            match *action {
                AlertAction::Notify { delivery, .. } => {
                    server.notify_remote(alert, deadline, delivery).await
                }
                AlertAction::Resolve { .. } => server.resolve_remote(alert, deadline).await,
            }
        }))
        .await;

        for ((alert, action), outcome) in self.actions.iter().zip(outcomes) {
            let state = match (action, outcome) {
                (AlertAction::Notify { .. }, Outcome::Done) => Some(AlertState::Firing),
                (AlertAction::Notify { .. }, Outcome::Partial(delivery)) => {
                    Some(AlertState::FiringUnsent(delivery))
                }
                (AlertAction::Resolve { previous: None }, _)
                | (AlertAction::Resolve { .. }, Outcome::Done) => Some(AlertState::Clear),
                (AlertAction::Resolve { previous }, Outcome::Partial(_)) => *previous,
            };
            if let Some(state) = state {
                tracker.states.insert(alert.id.id().id(), state);
            }
        }
    }
}

fn report(alert_id: u64, channel: &'static str, result: SendResult) -> bool {
    match result {
        Ok(()) => {
            trc::event!(
                Telemetry(TelemetryEvent::AlertMessage),
                Id = alert_id,
                Type = channel
            );
            true
        }
        Err(err) => {
            trc::event!(
                Telemetry(TelemetryEvent::AlertError),
                Id = alert_id,
                Type = channel,
                Details = err.message
            );
            err.permanent
        }
    }
}

impl AlertContent {
    pub fn build(&self) -> String {
        let mut buf = String::with_capacity(self.len());
        for token in &self.0 {
            token.write(&mut buf);
        }
        buf
    }

    #[allow(clippy::len_without_is_empty)]
    pub fn len(&self) -> usize {
        self.0.iter().map(|t| t.len()).sum()
    }
}

impl AlertContentToken {
    fn write(&self, buf: &mut String) {
        match self {
            AlertContentToken::Text(text) => buf.push_str(text),
            AlertContentToken::Metric(metric_type) => {
                let _ = write!(buf, "{}", Collector::read_metric(*metric_type));
            }
        }
    }

    fn len(&self) -> usize {
        match self {
            AlertContentToken::Text(s) => s.len(),
            AlertContentToken::Metric(_) => 10,
        }
    }
}
