/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::{
    EmailFailure, EmailObject, INVALID_HEADER, INVALID_PROPERTY,
    body::{BodyBuilder, BodyTarget, BodyValues},
    content::ContentField,
    writer::EmailWriter,
};
use crate::{
    api::{
        metadata::{MetadataAccess, MetadataPatches, NewMetadata},
        set::RecordOutcome,
    },
    email::{
        ingest::{IngestRun, QueuedEmail},
        placement::Placement,
    },
};
use common::{Server, auth::AccessToken, network::memory::MemoryReservation};
use email::message::{
    headers::{BuildHeader, ValueToHeader},
    ingest_metadata::IngestMetadata,
};
use jmap_proto::{
    error::set::SetError,
    method::set::SetResponse,
    object::email::{Email, EmailProperty, EmailValue},
    references::resolve::ResolveCreatedReference,
};
use jmap_tools::{Key, Value};
use mail_builder::{
    MessageBuilder,
    headers::{HeaderType, address::Address, date::Date, message_id::MessageId, text::Text},
};
use std::{borrow::Cow, mem};
use utils::map::vec_map::VecMap;

pub(super) struct HeldMessage {
    raw: Vec<u8>,
    _memory: Vec<MemoryReservation>,
}

struct ComposedEmail {
    email: QueuedEmail,
    message: HeldMessage,
    metadata: Option<Box<IngestMetadata>>,
}

struct EmailDraft<'x> {
    builder: MessageBuilder<'x>,
    body: BodyBuilder<'x>,
    placement: Placement,
}

impl EmailWriter<'_> {
    pub async fn create(
        &mut self,
        emails: VecMap<String, EmailObject<'_>>,
        run: &mut IngestRun<'_, HeldMessage>,
        response: &mut SetResponse<Email>,
    ) -> trc::Result<()> {
        for (id, object) in emails {
            let result = self.compose(object, run, response).await;
            if let Some((id, composed)) = response.record_create(id, result)? {
                run.ingest(
                    id,
                    composed.email,
                    composed.message,
                    composed.metadata,
                    response,
                )
                .await?;
            }
        }
        run.flush(response).await
    }

    async fn compose(
        &mut self,
        mut object: EmailObject<'_>,
        run: &mut IngestRun<'_, HeldMessage>,
        response: &mut SetResponse<Email>,
    ) -> Result<ComposedEmail, EmailFailure> {
        let patches = self
            .metadata
            .extract(MetadataPatches::for_create(), &mut object)?;
        let Value::Object(mut object) = object else {
            return Err(SetError::invalid_properties()
                .with_description("Expected an object.")
                .into());
        };
        let values = BodyValues::take(&mut object)?;
        let has_structure = object.contains_key(&Key::Property(EmailProperty::BodyStructure));
        let mut draft = EmailDraft::new(self.server, self.access_token, &values, has_structure);

        for (property, mut value) in object.into_vec() {
            if let Err(err) = response.resolve_self_references(&mut value, 0, false) {
                if !run.has_queued() {
                    return Err(err.into());
                }
                run.flush(response).await?;
                response.resolve_self_references(&mut value, 0, false)?;
            }
            let Key::Property(property) = property else {
                return Err(
                    SetError::invalid_property(property.into_owned(), INVALID_PROPERTY).into(),
                );
            };
            draft.set(property, value).await?;
        }

        draft.body.check_blobs()?;
        draft
            .placement
            .check(self.server, &self.cache, &self.can_add)?;
        let metadata = match patches {
            Some(patches) => {
                self.ingest_metadata(patches, &draft.placement.mailbox_ids)
                    .await?
            }
            None => None,
        };
        Ok(draft.finish(metadata))
    }

    async fn ingest_metadata(
        &mut self,
        patches: MetadataPatches,
        mailbox_ids: &[u32],
    ) -> Result<Option<Box<IngestMetadata>>, EmailFailure> {
        let can_set = self.can_set_metadata();
        let may_write_shared = mailbox_ids.iter().all(|id| can_set.allows_mailbox(*id));
        let access = MetadataAccess {
            may_write_shared,
            may_read: mailbox_ids
                .iter()
                .any(|id| self.can_read.allows_mailbox(*id)),
        };
        Ok(self
            .metadata
            .prepare_ingest(self.server, NewMetadata::Create(patches), access)
            .await??)
    }
}

impl<'x> EmailDraft<'x> {
    fn new(
        server: &'x Server,
        access_token: &'x AccessToken,
        values: &'x BodyValues<'x>,
        has_structure: bool,
    ) -> Self {
        EmailDraft {
            builder: MessageBuilder::new(),
            body: BodyBuilder::new(server, access_token, values, has_structure),
            placement: Placement::default(),
        }
    }

    async fn set(
        &mut self,
        property: EmailProperty,
        value: EmailObject<'x>,
    ) -> Result<(), EmailFailure> {
        let Some((property, value)) = self.placement.apply(property, value)? else {
            return Ok(());
        };
        if let Some(target) = BodyTarget::from_property(&property) {
            return self.body.build(&mut self.builder, target, value).await;
        }
        match (property.as_rfc_header(), property, value) {
            (
                Some(name),
                EmailProperty::MessageId | EmailProperty::InReplyTo | EmailProperty::References,
                Value::Array(values),
            ) => self.header(
                name,
                MessageId {
                    id: values
                        .into_iter()
                        .filter_map(|value| value.into_string())
                        .collect(),
                },
            ),
            (
                Some(name),
                property @ (EmailProperty::Sender
                | EmailProperty::From
                | EmailProperty::To
                | EmailProperty::Cc
                | EmailProperty::Bcc
                | EmailProperty::ReplyTo),
                value,
            ) => match value.try_into_address_list() {
                Some(addresses) => self.header(name, Address::List(addresses)),
                None => return Err(SetError::invalid_property(property, INVALID_PROPERTY).into()),
            },
            (Some(name), EmailProperty::Subject, Value::Str(value)) => {
                self.header(name, Text::new(value));
            }
            (Some(name), EmailProperty::SentAt, Value::Element(EmailValue::Date(value))) => {
                self.header(name, Date::new(value.timestamp()));
            }
            (_, EmailProperty::Header(header), _) if !header.is_valid_name() => {
                return Err(SetError::invalid_property(
                    EmailProperty::Header(header),
                    INVALID_HEADER,
                )
                .into());
            }
            (_, EmailProperty::Header(header), _) if ContentField::is_content(&header.header) => {
                return Err(SetError::invalid_property(
                    EmailProperty::Header(header),
                    "Content-* headers can only be set on body parts.",
                )
                .into());
            }
            (_, EmailProperty::Header(header), value) => {
                self.builder = mem::take(&mut self.builder)
                    .build_header(header, value)
                    .map_err(|header| {
                        SetError::invalid_property(EmailProperty::Header(header), INVALID_PROPERTY)
                    })?;
            }
            (_, _, Value::Null) => {}
            (_, property, _) => {
                return Err(SetError::invalid_property(property, INVALID_PROPERTY).into());
            }
        }
        Ok(())
    }

    fn header(&mut self, name: impl Into<Cow<'x, str>>, value: impl Into<HeaderType<'x>>) {
        self.builder.headers.push((name.into(), value.into()));
    }

    fn finish(mut self, metadata: Option<Box<IngestMetadata>>) -> ComposedEmail {
        self.body.attach_related(&mut self.builder);
        match self
            .builder
            .headers
            .iter_mut()
            .find(|(name, _)| name.eq_ignore_ascii_case("Message-ID"))
        {
            Some((name, _)) => *name = Cow::Borrowed("Message-ID"),
            None => self.header(
                "Message-ID",
                MessageId::new(self.body.server.core.network.message_id()),
            ),
        }

        #[cfg(stalwart_tests)]
        self.builder.headers.sort_unstable();

        let mut raw = Vec::with_capacity((4 * self.body.size / 3) + 1024);
        self.builder.write_to(&mut raw).unwrap_or_default();
        ComposedEmail {
            email: QueuedEmail {
                blob_hash: None,
                placement: self.placement,
                train_classifier: true,
            },
            message: HeldMessage {
                raw,
                _memory: self.body.memory,
            },
            metadata,
        }
    }
}

impl AsRef<[u8]> for HeldMessage {
    fn as_ref(&self) -> &[u8] {
        &self.raw
    }
}
