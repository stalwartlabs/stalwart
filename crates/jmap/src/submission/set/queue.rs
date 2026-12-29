/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::{SubmissionError, SubmissionFailure};
use common::{
    Server,
    config::smtp::queue::QueueName,
    network::{ServerInstance, memory::MemoryReservation, stream::NullIo},
};
use email::submission::{Delivered, DeliveryResults, DeliveryStatus, QUEUED_REPLY};
use jmap_proto::error::set::{SetError, SetErrorType};
use smtp::{
    core::{Session, SessionData, State},
    inbound::data::MessageOrigin,
    queue::{Status, spool::SmtpSpool},
};
use smtp_proto::{MailFrom, RcptTo};
use std::{borrow::Cow, future::Future, sync::Arc, time::Duration};
use store::write::BatchBuilder;
use trc::AddContext;
use utils::map::vec_map::VecMap;

pub(super) struct OutgoingMessage {
    pub mail_from: MailFrom<Cow<'static, str>>,
    pub rcpt_to: Vec<RcptTo<Cow<'static, str>>>,
    pub contents: Vec<u8>,
    pub memory: MemoryReservation,
}

pub(super) struct SubmittedMessage {
    pub queue_id: Option<u64>,
    pub delivery_status: VecMap<String, DeliveryStatus>,
}

impl OutgoingMessage {
    pub async fn submit(
        self,
        server: &Server,
        instance: &Arc<ServerInstance>,
        account_id: u32,
    ) -> Result<SubmittedMessage, SubmissionFailure> {
        let session = Session::<NullIo>::local(
            server.clone(),
            instance.clone(),
            SessionData::local(
                server
                    .account_info(account_id)
                    .await
                    .caused_by(trc::location!())?,
                None,
                vec![],
                vec![],
                0,
            ),
        );

        tokio::spawn(self.submit_to(session, MessageOrigin::Submission { account_id }))
            .await
            .map_err(|err| {
                trc::EventType::Server(trc::ServerEvent::ThreadError)
                    .reason(err)
                    .caused_by(trc::location!())
                    .details("Join Error")
            })?
            .map_err(Into::into)
    }

    async fn submit_to(
        self,
        mut session: Session<NullIo>,
        origin: MessageOrigin,
    ) -> Result<SubmittedMessage, SubmissionError> {
        let _ = session.handle_mail_from(self.mail_from).await;
        if let Some(error) = session.has_failed() {
            return Err(SetError::new(SetErrorType::ForbiddenMailFrom)
                .with_description(format!("Server rejected MAIL-FROM: {}", error.trim())));
        }

        let mut delivery_status = VecMap::with_capacity(self.rcpt_to.len());
        let mut is_accepted = false;
        session.params.rcpt_errors_wait = Duration::ZERO;
        for rcpt_to in self.rcpt_to {
            let address = rcpt_to.address.to_string();
            let _ = session.handle_rcpt_to(rcpt_to).await;
            let (delivered, smtp_reply) = match session.has_failed() {
                Some(error) => (Delivered::No, error),
                None => {
                    is_accepted = true;
                    (Delivered::Unknown, QUEUED_REPLY.to_string())
                }
            };
            delivery_status.append(
                address,
                DeliveryStatus {
                    smtp_reply,
                    delivered,
                    displayed: false,
                },
            );
        }
        if !is_accepted {
            return Ok(SubmittedMessage {
                queue_id: None,
                delivery_status,
            });
        }

        session.data.message = self.contents;
        session.data.message_memory = Some(self.memory);
        let response = session.queue_message(origin).await;
        match session.state {
            State::Accepted(queue_id) => Ok(SubmittedMessage {
                queue_id: Some(queue_id),
                delivery_status,
            }),
            _ => Err(SetError::new(SetErrorType::ForbiddenToSend)
                .with_description(format!("Server rejected DATA: {}", response.reason()))),
        }
    }
}

pub(super) trait SubmissionQueue: Sync + Send {
    fn unqueue_message(
        &self,
        queue_id: u64,
    ) -> impl Future<Output = Result<(), &'static str>> + Send;

    fn rollback_queued(
        &self,
        account_id: u32,
        queued_ids: Vec<u64>,
    ) -> impl Future<Output = ()> + Send;
}

impl SubmissionQueue for Server {
    async fn unqueue_message(&self, queue_id: u64) -> Result<(), &'static str> {
        let Some((queue_message, version)) = self
            .read_message_versioned(queue_id, QueueName::default())
            .await
        else {
            return Err("The requested message is no longer in the queue.");
        };
        if queue_message
            .message
            .recipients
            .iter()
            .any(|rcpt| matches!(rcpt.status, Status::Completed(_)))
        {
            return Err("The message was already delivered to at least one recipient.");
        }
        let prev_events = queue_message.message.next_events();
        match queue_message
            .remove_registry(self, prev_events, version)
            .await
            .failure("The message could not be removed from the queue.")
        {
            Some(description) => Err(description),
            None => Ok(()),
        }
    }

    async fn rollback_queued(&self, account_id: u32, queued_ids: Vec<u64>) {
        let mut rollback = BatchBuilder::new();
        for queue_id in queued_ids {
            match self.unqueue_message(queue_id).await {
                Ok(()) => {
                    DeliveryResults::clear(&mut rollback, account_id, queue_id);
                }
                Err(reason) => {
                    trc::error!(
                        trc::StoreEvent::UnexpectedError
                            .into_err()
                            .details("Failed to roll back queued submission.")
                            .reason(reason)
                            .account_id(account_id)
                            .ctx(trc::Key::QueueId, queue_id)
                            .caused_by(trc::location!())
                    );
                }
            }
        }
        if !rollback.is_empty()
            && let Err(err) = self.commit_batch(rollback).await
        {
            trc::error!(err.details("Failed to clear rolled back delivery results."));
        }
    }
}
