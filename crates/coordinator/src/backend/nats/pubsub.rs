/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::NatsPubSub;
use crate::Subscription;
use async_nats::{Client, Subscriber, connection::State};
use futures::StreamExt;
use tokio::sync::watch;
use trc::{ClusterEvent, Error, EventType};

pub struct NatsPublisher {
    client: Client,
    topic: &'static str,
}

pub struct NatsSubscription {
    subscriber: Subscriber,
    reconnects: watch::Receiver<bool>,
}

pub enum NatsMsg {
    Message(async_nats::Message),
    Reconnected,
}

impl NatsPubSub {
    pub(crate) fn publisher(&self, topic: &'static str) -> NatsPublisher {
        NatsPublisher {
            client: self.client.clone(),
            topic,
        }
    }

    pub async fn subscribe(&self, topic: &'static str) -> trc::Result<Subscription> {
        let mut reconnects = self.reconnects.clone();
        reconnects.mark_unchanged();
        self.client
            .subscribe(topic)
            .await
            .map(|subscriber| {
                Subscription::Nats(NatsSubscription {
                    subscriber,
                    reconnects,
                })
            })
            .map_err(|err| {
                Error::new(EventType::Cluster(ClusterEvent::SubscriberError)).reason(err)
            })
    }
}

impl NatsPublisher {
    pub async fn publish(&mut self, payload: &mut Vec<u8>) -> trc::Result<()> {
        if self.client.connection_state() != State::Connected {
            return Err(Error::new(EventType::Cluster(ClusterEvent::PublisherError))
                .details("Not connected to NATS"));
        }
        self.client
            .publish(self.topic, std::mem::take(payload).into())
            .await
            .map_err(|err| Error::new(EventType::Cluster(ClusterEvent::PublisherError)).reason(err))
    }
}

impl NatsSubscription {
    pub(crate) async fn next(&mut self) -> Option<NatsMsg> {
        tokio::select! {
            biased;
            Ok(()) = self.reconnects.changed() => Some(NatsMsg::Reconnected),
            message = self.subscriber.next() => message.map(NatsMsg::Message),
        }
    }
}

impl NatsMsg {
    pub fn payload(&self) -> &[u8] {
        match self {
            NatsMsg::Message(message) => message.payload.as_ref(),
            NatsMsg::Reconnected => &[],
        }
    }
}

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../../../stalwart-tests/unit/coordinator/src/backend/nats/pubsub/tests.rs"]
mod tests;
