/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::{
    SubmissionFailure,
    envelope::SubmissionEnvelope,
    queue::{OutgoingMessage, SubmissionQueue},
};
use crate::api::set::{PatchObject, PatchTarget};
use common::{
    Server,
    network::ServerInstance,
    storage::{index::ObjectIndexBuilder, quota::ObjectQuotaUsage},
};
use email::{
    identity::Identity,
    message::metadata::{HeaderId, MetadataRow},
    submission::{DeliveryResults, EmailSubmission, UndoStatus},
};
use jmap_proto::{
    error::set::{SetError, SetErrorType},
    method::set::SetResponse,
    object::email_submission::{self, EmailSubmissionProperty, EmailSubmissionValue},
    types::date::UTCDate,
};
use jmap_tools::Value;
use smtp_proto::address::EnvelopeAddress;
use std::{borrow::Cow, sync::Arc};
use store::{
    ValueKey,
    write::{Archive, ArchiveBytes, BatchBuilder, Slot, now},
};
use trc::AddContext;
use types::{collection::Collection, field::EmailField, id::Id};

pub(super) struct SubmissionWriter<'x> {
    pub server: &'x Server,
    pub instance: &'x Arc<ServerInstance>,
    pub account_id: u32,
    pub quota: ObjectQuotaUsage,
    pub queued_ids: &'x mut Vec<u64>,
    pub batch: BatchBuilder,
}

pub(super) struct CreatedSubmission {
    pub email_id: Id,
    send_at: u64,
    undo_status: email_submission::UndoStatus,
}

#[derive(Default)]
struct NewSubmission {
    email_id: Option<Id>,
    identity_id: Option<Id>,
    envelope: SubmissionEnvelope,
}

#[derive(Default)]
struct SubmissionPatch {
    undo_status: Option<email_submission::UndoStatus>,
}

impl SubmissionWriter<'_> {
    pub async fn create(
        &mut self,
        object: Value<'_, EmailSubmissionProperty, EmailSubmissionValue>,
        num_created: usize,
        response: &SetResponse<email_submission::EmailSubmission>,
    ) -> Result<(Slot, CreatedSubmission), SubmissionFailure> {
        if !self.quota.has_room(num_created) {
            return Err(SetError::new(SetErrorType::OverQuota)
                .with_description(concat!(
                    "There are too many email submissions, ",
                    "please delete some before adding a new one."
                ))
                .into());
        }

        let mut new = NewSubmission::default();
        new.apply_patch(PatchTarget::Create, object, response, ())?;
        let submission = self.submit(new).await?;
        self.queued_ids.extend(submission.queue_id);

        let created = CreatedSubmission {
            email_id: Id::from_parts(submission.thread_id, submission.email_id),
            send_at: submission.send_at,
            undo_status: match submission.undo_status {
                UndoStatus::Pending => email_submission::UndoStatus::Pending,
                UndoStatus::Final => email_submission::UndoStatus::Final,
                UndoStatus::Canceled => email_submission::UndoStatus::Canceled,
            },
        };
        let slot = self
            .batch
            .reserve_document_id(self.account_id, Collection::EmailSubmission);
        self.batch
            .with_account_id(self.account_id)
            .with_collection(Collection::EmailSubmission)
            .create_document(slot)
            .custom(ObjectIndexBuilder::<(), _>::new().with_changes(submission))
            .caused_by(trc::location!())?
            .commit_point();
        Ok((slot, created))
    }

    pub async fn update(
        &mut self,
        id: Id,
        object: Value<'_, EmailSubmissionProperty, EmailSubmissionValue>,
        response: &SetResponse<email_submission::EmailSubmission>,
    ) -> Result<Id, SubmissionFailure> {
        let document_id = id.document_id();
        let current = self
            .archive(document_id)
            .await?
            .into_deserialized::<EmailSubmission>()
            .caused_by(trc::location!())?;

        let mut patch = SubmissionPatch::default();
        patch.apply_patch(
            PatchTarget::Update(id),
            object,
            response,
            current.inner.queue_id,
        )?;
        let queue_id = match (patch.undo_status, current.inner.queue_id) {
            (Some(email_submission::UndoStatus::Canceled), Some(queue_id)) => queue_id,
            (Some(_), _) => {
                return Err(SetError::invalid_property(
                    EmailSubmissionProperty::UndoStatus,
                    "Email submissions can only be cancelled.",
                )
                .into());
            }
            (None, _) => {
                return Err(SetError::invalid_properties()
                    .with_description("No properties to set were found.")
                    .into());
            }
        };
        self.server
            .unqueue_message(queue_id)
            .await
            .map_err(|reason| SetError::new(SetErrorType::CannotUnsend).with_description(reason))?;

        let mut submission = current.inner.clone();
        submission.undo_status = UndoStatus::Canceled;
        let email_id = Id::from_parts(submission.thread_id, submission.email_id);
        self.batch
            .with_account_id(self.account_id)
            .with_collection(Collection::EmailSubmission)
            .with_document(document_id)
            .custom(
                ObjectIndexBuilder::new()
                    .with_current(current)
                    .with_changes(submission),
            )
            .caused_by(trc::location!())?
            .commit_point();
        Ok(email_id)
    }

    pub async fn destroy(&mut self, id: Id) -> Result<Id, SubmissionFailure> {
        let document_id = id.document_id();
        let archive = self.archive(document_id).await?;
        let current = archive
            .to_unarchived::<EmailSubmission>()
            .caused_by(trc::location!())?;
        let email_id = Id::from_parts(
            u32::from(current.inner.thread_id),
            u32::from(current.inner.email_id),
        );
        let queue_id = current.inner.queue_id.as_ref().map(u64::from);

        self.batch
            .with_account_id(self.account_id)
            .with_collection(Collection::EmailSubmission)
            .with_document(document_id)
            .custom(ObjectIndexBuilder::<_, ()>::new().with_current(current))
            .caused_by(trc::location!())?;
        if let Some(queue_id) = queue_id {
            DeliveryResults::clear(&mut self.batch, self.account_id, queue_id);
        }
        self.batch.commit_point();
        Ok(email_id)
    }

    async fn archive(&self, document_id: u32) -> Result<Archive<ArchiveBytes>, SubmissionFailure> {
        self.server
            .store()
            .get_value::<Archive<ArchiveBytes>>(ValueKey::archive(
                self.account_id,
                Collection::EmailSubmission,
                document_id,
            ))
            .await?
            .ok_or_else(|| SetError::not_found().into())
    }

    async fn submit(&self, new: NewSubmission) -> Result<EmailSubmission, SubmissionFailure> {
        let NewSubmission {
            email_id: Some(email_id),
            identity_id: Some(identity_id),
            mut envelope,
        } = new
        else {
            return Err(SetError::invalid_properties()
                .with_properties([
                    EmailSubmissionProperty::EmailId,
                    EmailSubmissionProperty::IdentityId,
                ])
                .with_description("emailId and identityId properties are required.")
                .into());
        };

        let identity = self
            .server
            .store()
            .get_value::<Archive<ArchiveBytes>>(ValueKey::archive(
                self.account_id,
                Collection::Identity,
                identity_id.document_id(),
            ))
            .await?
            .ok_or_else(|| {
                SetError::invalid_property(
                    EmailSubmissionProperty::IdentityId,
                    "Identity not found.",
                )
            })?;
        let mail_from = envelope.sender(
            &identity
                .unarchive::<Identity>()
                .caused_by(trc::location!())?
                .email,
        )?;

        let row = self
            .server
            .store()
            .get_value::<MetadataRow>(ValueKey::immutable(
                self.account_id,
                Collection::Email,
                email_id.document_id(),
                EmailField::Metadata,
            ))
            .await?
            .ok_or_else(|| {
                SetError::invalid_property(EmailSubmissionProperty::EmailId, "Email not found.")
            })?;
        let metadata = row.unarchive().caused_by(trc::location!())?;

        if envelope.rcpt_to.is_empty() {
            let raw_headers = row.raw_headers().caused_by(trc::location!())?;
            envelope.add_header_recipients(metadata, &raw_headers);
            if envelope.rcpt_to.is_empty() {
                return Err(SetError::new(SetErrorType::NoRecipients)
                    .with_description("No recipients found in email.")
                    .into());
            }
        }
        if EnvelopeAddress::parse(&mail_from.address).is_none() || !envelope.has_valid_recipients()
        {
            return Err(SetError::invalid_property(
                EmailSubmissionProperty::Envelope,
                "Invalid envelope address.",
            )
            .into());
        }

        let send_at = if mail_from.hold_until > 0 {
            mail_from.hold_until
        } else {
            now().saturating_add(mail_from.hold_for)
        };

        let blob = self
            .server
            .fetch_blob(
                &metadata.blob_hash(),
                0..usize::MAX,
                Some(metadata.size() as u64),
            )
            .await?
            .ok_or_else(|| {
                SetError::invalid_property(
                    EmailSubmissionProperty::EmailId,
                    "Blob for email not found.",
                )
            })?;
        let max_size = self.server.core.email.mail_max_size;
        if blob.len() > max_size {
            return Err(SetError::new(SetErrorType::InvalidEmail)
                .with_description(format!("Message exceeds maximum size of {max_size} bytes."))
                .into());
        }
        let without_bcc = match metadata.strip_root_fields(&blob, HeaderId::BCC) {
            Cow::Owned(contents) => Some(contents),
            Cow::Borrowed(_) => None,
        };
        let (contents, memory) = blob.into_parts();

        let submitted = OutgoingMessage {
            mail_from,
            rcpt_to: envelope.rcpt_to,
            contents: without_bcc.unwrap_or(contents),
            memory,
        }
        .submit(self.server, self.instance, self.account_id)
        .await?;

        Ok(EmailSubmission {
            email_id: email_id.document_id(),
            thread_id: email_id.prefix_id(),
            identity_id: identity_id.document_id(),
            send_at,
            queue_id: submitted.queue_id,
            undo_status: if submitted.queue_id.is_some() {
                UndoStatus::Pending
            } else {
                UndoStatus::Final
            },
            envelope: envelope.stored,
            delivery_status: submitted.delivery_status,
        })
    }
}

impl CreatedSubmission {
    pub fn server_set(
        self,
    ) -> [(
        EmailSubmissionProperty,
        Value<'static, EmailSubmissionProperty, EmailSubmissionValue>,
    ); 2] {
        [
            (
                EmailSubmissionProperty::SendAt,
                Value::Element(EmailSubmissionValue::Date(UTCDate::from_timestamp(
                    self.send_at as i64,
                ))),
            ),
            (
                EmailSubmissionProperty::UndoStatus,
                Value::Element(EmailSubmissionValue::UndoStatus(self.undo_status)),
            ),
        ]
    }
}

impl PatchObject<email_submission::EmailSubmission> for NewSubmission {
    type Context<'x> = ();

    fn apply_property(
        &mut self,
        _: PatchTarget,
        property: EmailSubmissionProperty,
        value: Value<'_, EmailSubmissionProperty, EmailSubmissionValue>,
        _: Self::Context<'_>,
    ) -> Result<(), SetError<EmailSubmissionProperty>> {
        match (property, value) {
            (
                EmailSubmissionProperty::EmailId,
                Value::Element(EmailSubmissionValue::Id(email_id)),
            ) => {
                self.email_id = Some(email_id);
            }
            (
                EmailSubmissionProperty::IdentityId,
                Value::Element(EmailSubmissionValue::Id(identity_id)),
            ) => {
                self.identity_id = Some(identity_id);
            }
            (EmailSubmissionProperty::Envelope, Value::Object(envelope)) => {
                self.envelope = SubmissionEnvelope::parse(envelope)?;
            }
            (EmailSubmissionProperty::Envelope, Value::Null)
            | (EmailSubmissionProperty::UndoStatus, Value::Element(_)) => {}
            (property, _) => {
                return Err(SetError::invalid_property(
                    property,
                    "Field could not be set.",
                ));
            }
        }
        Ok(())
    }
}

impl PatchObject<email_submission::EmailSubmission> for SubmissionPatch {
    type Context<'x> = Option<u64>;

    fn apply_property(
        &mut self,
        target: PatchTarget,
        property: EmailSubmissionProperty,
        value: Value<'_, EmailSubmissionProperty, EmailSubmissionValue>,
        queue_id: Self::Context<'_>,
    ) -> Result<(), SetError<EmailSubmissionProperty>> {
        match (property, value) {
            (property @ EmailSubmissionProperty::Id, value) => {
                return target.check_id(property, &value);
            }
            (
                EmailSubmissionProperty::UndoStatus,
                Value::Element(EmailSubmissionValue::UndoStatus(undo_status)),
            ) if queue_id.is_some() => {
                self.undo_status = Some(undo_status);
            }
            (property, _) => {
                return Err(SetError::invalid_property(
                    property,
                    "Field could not be set.",
                ));
            }
        }
        Ok(())
    }
}
