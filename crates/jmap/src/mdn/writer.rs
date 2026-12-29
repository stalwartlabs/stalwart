/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::api::set::SetFailure;
use common::{MessageStoreCache, Server};
use email::{
    cache::email::MessageCacheAccess,
    message::{
        mdn::{
            MdnInvalid, MdnMessage, MdnRequest, MdnStatus, OriginalMessage,
            final_recipient_address, validate_mdn,
        },
        metadata::{ArchivedMessageMetadata, MetadataRow},
    },
};
use jmap_proto::{
    error::set::{SetError, SetErrorType},
    object::mdn::{Disposition, Mdn, MdnProperty},
    request::reference::MaybeIdReference,
};
use smtp::{
    queue::spool::QueueOutcome,
    reporting::mdn::{MdnOutcome, MdnSender},
};
use std::sync::Arc;
use store::ValueKey;
use trc::AddContext;
use types::{collection::Collection, field::EmailField, id::Id, keyword::Keyword};

type MdnFailure = SetFailure<MdnProperty>;

pub(super) struct MdnWriter<'x> {
    pub server: &'x Server,
    pub account_id: u32,
    pub cache: Arc<MessageStoreCache>,
    pub sender: MdnSender,
    pub from_name: Option<&'x str>,
    pub from_address: &'x str,
    pub is_own_address: bool,
    pub sent_email_ids: Vec<Id>,
}

impl MdnWriter<'_> {
    pub async fn send(&mut self, mut mdn: Mdn) -> Result<Mdn, MdnFailure> {
        if !self.is_own_address {
            return Err(SetError::new(SetErrorType::ForbiddenFrom)
                .with_description("The identity address is not owned by the account.")
                .into());
        }
        let disposition = validate_mdn(&mdn).map_err(|MdnInvalid { property, reason }| {
            SetError::invalid_property(property, reason)
        })?;
        let (email_id, document_id) = self.unanswered_email(&mdn)?;
        if let Some(final_recipient) = &mdn.final_recipient
            && !final_recipient_address(final_recipient)
                .is_some_and(|address| self.sender.owns_address(&address))
        {
            return Err(SetError::new(SetErrorType::ForbiddenFrom)
                .with_description("The finalRecipient address is not allowed.")
                .into());
        }

        let row = self
            .server
            .store()
            .get_value::<MetadataRow>(ValueKey::immutable(
                self.account_id,
                Collection::Email,
                document_id,
                EmailField::Metadata,
            ))
            .await?
            .ok_or_else(|| SetError::not_found().with_description("Email not found."))?;
        let metadata = row.unarchive().caused_by(trc::location!())?;
        let mut request = {
            let raw_headers = row.raw_headers().caused_by(trc::location!())?;
            match MdnStatus::new(metadata, &raw_headers) {
                MdnStatus::Requested(request) => request,
                MdnStatus::NotRequested => {
                    return Err(SetError::not_found()
                        .with_description("Email has no Disposition-Notification-To header.")
                        .into());
                }
                MdnStatus::Report => {
                    return Err(SetError::forbidden()
                        .with_description("MDNs are not sent in response to reports.")
                        .into());
                }
            }
        };
        if disposition.is_automatic() && !request.allows_automatic() {
            return Err(SetError::forbidden()
                .with_description(concat!(
                    "Automatic MDNs require a single Disposition-Notification-To ",
                    "address matching the Return-Path."
                ))
                .into());
        }

        let default_subject = mdn.subject.is_none();
        let default_text_body = mdn.text_body.is_none();
        let default_final_recipient = mdn.final_recipient.is_none();
        request.apply_defaults(&mut mdn, disposition, self.from_address);

        let raw_message = self
            .build_message(&mdn, disposition, &request, metadata)
            .await?;
        self.queue_message(&request.notify, &raw_message).await?;
        self.sent_email_ids.push(email_id);

        Ok(Mdn {
            subject: mdn.subject.filter(|_| default_subject),
            text_body: mdn.text_body.filter(|_| default_text_body),
            final_recipient: mdn.final_recipient.filter(|_| default_final_recipient),
            original_recipient: mdn.original_recipient,
            original_message_id: mdn.original_message_id,
            ..Default::default()
        })
    }

    fn unanswered_email(&self, mdn: &Mdn) -> Result<(Id, u32), MdnFailure> {
        let Some(MaybeIdReference::Id(email_id)) = mdn.for_email_id else {
            return Err(SetError::invalid_property(
                MdnProperty::ForEmailId,
                "A valid forEmailId is required.",
            )
            .into());
        };
        let message = self
            .cache
            .email_by_jmap_id(email_id)
            .ok_or_else(|| SetError::not_found().with_description("Email not found."))?;
        if self.cache.has_keyword(message, &Keyword::MdnSent)
            || self.sent_email_ids.contains(&email_id)
        {
            return Err(SetError::new(SetErrorType::MdnAlreadySent)
                .with_description("The $mdnsent keyword is already set.")
                .into());
        }
        Ok((email_id, message.document_id()))
    }

    async fn build_message(
        &self,
        mdn: &Mdn,
        disposition: Disposition,
        request: &MdnRequest,
        metadata: &ArchivedMessageMetadata,
    ) -> Result<Vec<u8>, MdnFailure> {
        let max_size = self.server.core.email.mail_max_size;
        let original = if mdn.include_original_message {
            if metadata.size() > max_size {
                return Err(SetError::too_large()
                    .with_description("Original message exceeds the maximum size.")
                    .into());
            }
            let blob = self
                .server
                .fetch_blob(
                    &metadata.blob_hash(),
                    0..usize::MAX,
                    Some(metadata.size() as u64),
                )
                .await?
                .ok_or_else(|| {
                    SetError::not_found().with_description("Blob for email not found.")
                })?;
            Some(blob)
        } else {
            None
        };

        let raw_message = MdnMessage {
            mdn,
            disposition,
            from_name: self.from_name,
            from_address: self.from_address,
            to: &request.notify,
            original_message: original.as_deref().map(|raw| OriginalMessage {
                raw,
                utf8_headers: request.utf8_headers,
            }),
        }
        .build()
        .ok_or_else(|| SetError::forbidden().with_description("The MDN could not be built."))?;
        if raw_message.len() > max_size {
            return Err(SetError::too_large()
                .with_description("MDN exceeds the maximum message size.")
                .into());
        }
        Ok(raw_message)
    }

    async fn queue_message(
        &mut self,
        notify: &[String],
        raw_message: &[u8],
    ) -> Result<(), MdnFailure> {
        let rejected = match self
            .sender
            .send(self.from_address, notify, raw_message)
            .await
        {
            MdnOutcome::Queue(QueueOutcome::Queued) => return Ok(()),
            MdnOutcome::RateLimited => SetError::new(SetErrorType::RateLimit)
                .with_description("Too many messages sent, try again later."),
            MdnOutcome::Queue(QueueOutcome::QuotaExceeded) => {
                SetError::over_quota().with_description("Sending quota exceeded.")
            }
            MdnOutcome::Queue(QueueOutcome::Failed) => {
                SetError::forbidden().with_description("The MDN could not be queued.")
            }
        };
        Err(rejected.into())
    }
}
