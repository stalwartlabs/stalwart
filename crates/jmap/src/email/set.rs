/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{
    api::metadata::{
        MetadataAccess, MetadataPatches, MetadataTarget, MetadataType, MetadataWriter, NewMetadata,
        ObjectMetadata,
    },
    blob::download::{BlobAccess, BlobDownload},
    changes::state::JmapCacheState,
    email::{
        PatchResult, conflicting_patch,
        grouped::{GroupedIngest, QueuedEmail},
        handle_email_patch, ingested_into_object, invalid_pointer, parse_keywords,
    },
};
use common::{
    MAX_RECEIVED_AT, MessageUid, Server, auth::AccessToken, ipc::PushNotification,
    network::memory::MemoryReservation, storage::index::ObjectIndexBuilder,
};
use email::message::headers::{BuildHeader, ValueToHeader};
use email::{
    cache::{
        MessageCacheFetch,
        email::{MessageAccess, MessageCacheAccess},
        mailbox::MailboxCacheAccess,
    },
    mailbox::{JUNK_ID, TRASH_ID},
    message::{
        delete::EmailDeletion,
        ingest::{
            EmailIngest, IngestEmail, IngestSource, SpamSamples, group::ThreadKey,
            recheck::ThreadRecheck,
        },
        messagedata::{KeywordDiff, PendingMessageData, merge_keywords},
    },
    presence::update_email_presence,
};
use http_proto::HttpSessionData;
use jmap_proto::{
    error::set::{InvalidProperty, SetError, SetErrorType},
    method::set::{SetRequest, SetResponse},
    object::email::{Email, EmailProperty, EmailValue, HeaderProperty},
    references::resolve::ResolveCreatedReference,
    request::{MaybeInvalid, capability::CapabilityIds},
    types::state::State,
};
use jmap_tools::{Key, Value};
use mail_builder::{
    MessageBuilder,
    headers::{
        HeaderType, address::Address, content_type::ContentType, date::Date, message_id::MessageId,
        raw::Raw, text::Text,
    },
    mime::{BodyPart, MimePart},
};
use mail_parser::{HeaderForm as MimeHeaderForm, MessageParser};
use std::{borrow::Cow, collections::HashMap, future::Future, iter};
use store::{
    ahash::AHashMap,
    roaring::RoaringBitmap,
    write::{BatchBuilder, PendingId, SlotRange},
};
use trc::AddContext;
use types::{
    acl::Acl,
    collection::{Collection, SyncCollection, VanishedCollection},
    id::Id,
    keyword::Keyword,
    type_state::{DataType, StateChange},
};

pub trait EmailSet: Sync + Send {
    fn email_set(
        &self,
        request: SetRequest<'_, Email>,
        access_token: &AccessToken,
        session: &HttpSessionData,
        using: CapabilityIds,
    ) -> impl Future<Output = trc::Result<SetResponse<Email>>> + Send;
}

impl EmailSet for Server {
    async fn email_set(
        &self,
        mut request: SetRequest<'_, Email>,
        access_token: &AccessToken,
        session: &HttpSessionData,
        using: CapabilityIds,
    ) -> trc::Result<SetResponse<Email>> {
        // Prepare response
        let account_id = request.account_id.document_id();
        let mut metadata_writer = MetadataWriter::new(
            ObjectMetadata::new(self, access_token, using, MetadataType::Email),
            account_id,
        );
        let sampled = metadata_writer
            .metadata()
            .viewer_change_id(self, account_id)
            .await?;
        let cache = self.get_cached_messages(account_id).await?;
        let mut response = SetResponse::from_request(&request, self.core.jmap.set_max_objects)?
            .with_state(sampled.assert_state(cache.get_state(false), &request.if_in_state)?);

        // Obtain mailboxIds
        let is_shared = access_token.is_shared(account_id);
        let (
            can_read_mailbox_ids,
            can_add_mailbox_ids,
            can_delete_mailbox_ids,
            can_modify_mailbox_ids,
        ) = if is_shared {
            (
                cache.shared_mailboxes(access_token, Acl::ReadItems).into(),
                cache.shared_mailboxes(access_token, Acl::AddItems).into(),
                cache
                    .shared_mailboxes(access_token, Acl::RemoveItems)
                    .into(),
                cache
                    .shared_mailboxes(access_token, Acl::ModifyItems)
                    .into(),
            )
        } else {
            (None, None, None, None)
        };
        let mut can_set_metadata_mailbox_ids = None;

        // Obtain import access token
        let import_access_token = if account_id != access_token.account_id() {
            #[cfg(stalwart_tests)]
            {
                AccessToken::from_id_maybe_invalid(account_id).into()
            }

            #[cfg(not(stalwart_tests))]
            {
                use common::auth::BuildAccessToken;
                self.access_token(account_id)
                    .await
                    .caused_by(trc::location!())?
                    .build()
                    .into()
            }
        } else {
            None
        };

        let mut last_change_id = None;
        let will_destroy = response.collect_will_destroy(request.unwrap_destroy());

        // Process creates
        let mut recheck = ThreadRecheck::default();
        let mut grouped = GroupedIngest::new(
            import_access_token.as_ref().unwrap_or(access_token),
            session.session_id,
        );
        let creates = request.unwrap_create();
        let grouping = creates.len() > 1;
        'create: for (id, mut object) in creates {
            let metadata_patches =
                match metadata_writer.extract(MetadataPatches::for_create(), &mut object) {
                    Ok(patches) => patches,
                    Err(err) => {
                        response.not_created.append(id, err);
                        continue 'create;
                    }
                };
            let Value::Object(mut object) = object else {
                continue;
            };

            let has_body_structure =
                object.contains_key(&Key::Property(EmailProperty::BodyStructure));
            let mut builder = MessageBuilder::new();
            let mut related_parts = Vec::new();
            let mut attachment_memory = Vec::new();
            let mut mailboxes = Vec::new();
            let mut keywords = Vec::new();
            let mut received_at = None;

            // Parse body values
            let mut invalid_body_values = Vec::new();
            let body_values = object
                .remove(&Key::Property(EmailProperty::BodyValues))
                .and_then(|obj| obj.into_object())
                .and_then(|obj| {
                    let mut values = HashMap::with_capacity(obj.len());
                    for (key, value) in obj.into_vec() {
                        let id = key.into_string();
                        let Value::Object(bv) = value else {
                            return None;
                        };
                        let mut contents = None;
                        for (property, value) in bv.into_vec() {
                            match (property, value) {
                                (Key::Property(EmailProperty::Value), value) => {
                                    contents = value.into_string();
                                }
                                (
                                    Key::Property(
                                        flag @ (EmailProperty::IsTruncated
                                        | EmailProperty::IsEncodingProblem),
                                    ),
                                    Value::Bool(true),
                                ) => {
                                    invalid_body_values.push(InvalidProperty::Path(vec![
                                        Key::Property(EmailProperty::BodyValues),
                                        Key::Owned(id.replace('~', "~0").replace('/', "~1")),
                                        Key::Property(flag),
                                    ]));
                                }
                                _ => {}
                            }
                        }
                        values.insert(id, contents?);
                    }
                    Some(values)
                });
            if !invalid_body_values.is_empty() {
                response.not_created.append(
                    id,
                    SetError::invalid_properties()
                        .with_properties(invalid_body_values)
                        .with_description(
                            "isTruncated and isEncodingProblem must be false or omitted.",
                        ),
                );
                continue 'create;
            }
            let mut size_attachments = 0;
            let mut missing_blobs = Vec::new();

            // Parse properties
            for (property, mut value) in object.into_vec() {
                if let Err(err) = response.resolve_self_references(&mut value, 0, false) {
                    if grouped.is_empty() {
                        response.not_created.append(id, err);
                        continue 'create;
                    }
                    if let Err(err) = flush(
                        self,
                        &mut grouped,
                        &mut response,
                        &mut recheck,
                        &mut last_change_id,
                        account_id,
                    )
                    .await
                    {
                        recheck.finish(self, session.session_id).await;
                        return Err(err);
                    }
                    if let Err(err) = response.resolve_self_references(&mut value, 0, false) {
                        response.not_created.append(id, err);
                        continue 'create;
                    }
                };
                let Key::Property(property) = property else {
                    response.invalid_property_create(id, property.into_owned());
                    continue 'create;
                };

                match (property, value) {
                    (EmailProperty::MailboxIds, Value::Object(ids)) => {
                        mailboxes = ids
                            .into_expanded_boolean_set()
                            .filter_map(|id| {
                                id.try_into_property()?.try_into_id()?.document_id().into()
                            })
                            .collect();
                    }
                    (EmailProperty::Keywords, keywords_ @ Value::Object(_)) => {
                        match parse_keywords(keywords_) {
                            Ok(keywords_) => keywords = keywords_,
                            Err(err) => {
                                response.not_created.append(id, err);
                                continue 'create;
                            }
                        }
                    }
                    (EmailProperty::Pointer(pointer), value) => {
                        match handle_email_patch(&pointer, value) {
                            PatchResult::SetKeyword(keyword) => {
                                if !keywords.contains(keyword) {
                                    keywords.push(keyword.clone());
                                }
                            }
                            PatchResult::RemoveKeyword(keyword) => {
                                keywords.retain(|k| k != keyword);
                            }
                            PatchResult::AddMailbox(id) => {
                                if !mailboxes.contains(&id) {
                                    mailboxes.push(id);
                                }
                            }
                            PatchResult::RemoveMailbox(id) => {
                                mailboxes.retain(|mid| mid != &id);
                            }
                            PatchResult::Invalid | PatchResult::InvalidValue => {
                                response.not_created.append(
                                    id,
                                    invalid_pointer(SetError::invalid_properties(), pointer),
                                );
                                continue 'create;
                            }
                        }
                    }
                    (
                        header @ (EmailProperty::MessageId
                        | EmailProperty::InReplyTo
                        | EmailProperty::References),
                        Value::Array(values),
                    ) => {
                        builder = builder.header(
                            header.as_rfc_header(),
                            MessageId {
                                id: values
                                    .into_iter()
                                    .filter_map(|value| value.into_string())
                                    .collect(),
                            },
                        );
                    }

                    (
                        header @ (EmailProperty::Sender
                        | EmailProperty::From
                        | EmailProperty::To
                        | EmailProperty::Cc
                        | EmailProperty::Bcc
                        | EmailProperty::ReplyTo),
                        value,
                    ) => {
                        if let Some(addresses) = value.try_into_address_list() {
                            builder =
                                builder.header(header.as_rfc_header(), Address::List(addresses));
                        } else {
                            response.invalid_property_create(id, header);
                            continue 'create;
                        }
                    }
                    (EmailProperty::Subject, Value::Str(value)) => {
                        builder = builder.subject(value);
                    }

                    (EmailProperty::ReceivedAt, Value::Element(EmailValue::Date(value))) => {
                        received_at =
                            (value.timestamp().clamp(0, MAX_RECEIVED_AT as i64) as u64).into();
                    }

                    (EmailProperty::SentAt, Value::Element(EmailValue::Date(value))) => {
                        builder = builder.date(Date::new(value.timestamp()));
                    }

                    (
                        property @ (EmailProperty::TextBody
                        | EmailProperty::HtmlBody
                        | EmailProperty::Attachments
                        | EmailProperty::BodyStructure),
                        value,
                    ) => {
                        // Validate request
                        let (values, expected_content_type) = match property {
                            EmailProperty::BodyStructure => (vec![value], None),
                            EmailProperty::TextBody | EmailProperty::HtmlBody
                                if !has_body_structure =>
                            {
                                let values = value.into_array().unwrap_or_default();
                                if values.len() <= 1 {
                                    (
                                        values,
                                        Some(match property {
                                            EmailProperty::TextBody => "text/plain",
                                            EmailProperty::HtmlBody => "text/html",
                                            _ => unreachable!(),
                                        }),
                                    )
                                } else {
                                    response.not_created.append(
                                        id,
                                        SetError::invalid_properties()
                                            .with_property(property)
                                            .with_description("Only one part is allowed."),
                                    );
                                    continue 'create;
                                }
                            }
                            EmailProperty::Attachments if !has_body_structure => {
                                (value.into_array().unwrap_or_default(), None)
                            }
                            _ => {
                                response.not_created.append(
                                    id,
                                    SetError::invalid_properties()
                                        .with_properties([property, EmailProperty::BodyStructure])
                                        .with_description(
                                            "Cannot set both properties on a same request.",
                                        ),
                                );
                                continue 'create;
                            }
                        };

                        // Iterate parts
                        let mut values_stack = Vec::new();
                        let mut values = values.into_iter();
                        let mut parts = Vec::new();
                        loop {
                            while let Some(value) = values.next() {
                                let mut blob_id = None;
                                let mut part_id = None;
                                let mut content_type = None;
                                let mut content_disposition = None;
                                let mut name = None;
                                let mut charset = None;
                                let mut subparts = None;
                                let mut has_size = false;
                                let mut has_cid = false;
                                let mut has_location = false;
                                let mut has_language = false;
                                let mut content_fields = ContentFields::default();
                                let mut headers: Vec<(Cow<str>, HeaderType)> = Vec::new();

                                if let Some(obj) = value.into_object() {
                                    for (body_property, value) in obj.into_vec() {
                                        let Key::Property(body_property) = body_property else {
                                            continue;
                                        };

                                        match (body_property, value) {
                                            (EmailProperty::Type, Value::Str(value)) => {
                                                content_type = value.into_owned().into();
                                            }
                                            (EmailProperty::PartId, Value::Str(value)) => {
                                                part_id = value.into_owned().into();
                                            }
                                            (
                                                EmailProperty::BlobId,
                                                Value::Element(EmailValue::BlobId(value)),
                                            ) => {
                                                blob_id = Some(MaybeInvalid::Value(value));
                                            }
                                            (EmailProperty::BlobId, Value::Str(value))
                                                if is_jmap_id(&value) =>
                                            {
                                                blob_id =
                                                    Some(MaybeInvalid::Invalid(value.into_owned()));
                                            }
                                            (EmailProperty::Disposition, Value::Str(value)) => {
                                                content_disposition = value.into_owned().into();
                                            }
                                            (EmailProperty::Name, Value::Str(value)) => {
                                                name = value.into_owned().into();
                                            }
                                            (EmailProperty::Charset, Value::Str(value)) => {
                                                charset = value.into_owned().into();
                                            }
                                            (EmailProperty::Language, Value::Array(values)) => {
                                                has_language = true;
                                                headers.push((
                                                    "Content-Language".into(),
                                                    Text::new(
                                                        values
                                                            .into_iter()
                                                            .filter_map(|v| v.into_string())
                                                            .fold(
                                                                String::with_capacity(64),
                                                                |mut h, v| {
                                                                    if !h.is_empty() {
                                                                        h.push_str(", ");
                                                                    }
                                                                    h.push_str(&v);
                                                                    h
                                                                },
                                                            ),
                                                    )
                                                    .into(),
                                                ));
                                            }
                                            (EmailProperty::Cid, Value::Str(value)) => {
                                                has_cid = true;
                                                headers.push((
                                                    "Content-ID".into(),
                                                    MessageId::new(value).into(),
                                                ));
                                            }
                                            (EmailProperty::Location, Value::Str(value)) => {
                                                has_location = true;
                                                headers.push((
                                                    "Content-Location".into(),
                                                    Text::new(value).into(),
                                                ));
                                            }
                                            (
                                                EmailProperty::Header(header),
                                                value @ (Value::Str(_) | Value::Array(_)),
                                            ) => {
                                                let result =
                                                    match value {
                                                        Value::Str(value) => content_fields
                                                            .push_raw(&mut headers, &header, value),
                                                        values => values
                                                            .into_array()
                                                            .unwrap_or_default()
                                                            .into_iter()
                                                            .filter_map(|value| value.into_string())
                                                            .try_for_each(|value| {
                                                                content_fields.push_raw(
                                                                    &mut headers,
                                                                    &header,
                                                                    value,
                                                                )
                                                            }),
                                                    };
                                                if let Err(description) = result {
                                                    response.not_created.append(
                                                        id,
                                                        SetError::invalid_properties()
                                                            .with_property((
                                                                property,
                                                                EmailProperty::Header(header),
                                                            ))
                                                            .with_description(description),
                                                    );
                                                    continue 'create;
                                                }
                                            }
                                            (EmailProperty::Headers, _) => {
                                                response.not_created.append(
                                                    id,
                                                    SetError::invalid_properties()
                                                        .with_property((
                                                            property,
                                                            EmailProperty::Headers,
                                                        ))
                                                        .with_description(
                                                            "Headers have to be set individually.",
                                                        ),
                                                );
                                                continue 'create;
                                            }
                                            (EmailProperty::Size, _) => {
                                                has_size = true;
                                            }
                                            (EmailProperty::SubParts, Value::Array(values)) => {
                                                subparts = values.into();
                                            }
                                            (body_property, value) if value != Value::Null => {
                                                response.not_created.append(
                                                    id,
                                                    SetError::invalid_properties()
                                                        .with_property((property, body_property))
                                                        .with_description("Cannot set property."),
                                                );
                                                continue 'create;
                                            }
                                            _ => {}
                                        }
                                    }
                                }

                                // Validate raw Content-* header fields
                                content_fields.set_typed(
                                    ContentField::Type,
                                    content_type.is_some()
                                        || charset.is_some()
                                        || (name.is_some() && content_disposition.is_none()),
                                );
                                content_fields.set_typed(
                                    ContentField::Disposition,
                                    content_disposition.is_some(),
                                );
                                content_fields.set_typed(ContentField::Id, has_cid);
                                content_fields.set_typed(ContentField::Location, has_location);
                                content_fields.set_typed(ContentField::Language, has_language);
                                if let Some(header) = content_fields.conflict() {
                                    response.not_created.append(
                                        id,
                                        SetError::invalid_properties()
                                            .with_property((property, header.clone()))
                                            .with_description(
                                                "Header field is also set through a body part property.",
                                            ),
                                    );
                                    continue 'create;
                                }
                                let has_raw_type = content_fields.has_raw(ContentField::Type);
                                if has_raw_type
                                    && (part_id.is_some()
                                        || content_fields
                                            .media_type
                                            .as_deref()
                                            .is_some_and(|value| value.starts_with("multipart/")))
                                    && let Some(header) =
                                        content_fields.property(ContentField::Type)
                                {
                                    response.not_created.append(
                                        id,
                                        SetError::invalid_properties()
                                            .with_property((property, header.clone()))
                                            .with_description(
                                                "Content-Type can only be set through \"type\" on multipart or \"partId\" body parts.",
                                            ),
                                    );
                                    continue 'create;
                                }
                                let has_cid = has_cid || content_fields.has_raw(ContentField::Id);

                                // Validate content-type
                                let content_type = content_type
                                    .or_else(|| content_fields.media_type.take())
                                    .unwrap_or_else(|| "text/plain".to_string());
                                let is_multipart = content_type.starts_with("multipart/");
                                if is_multipart {
                                    if !matches!(property, EmailProperty::BodyStructure) {
                                        response.not_created.append(
                                            id,
                                            SetError::invalid_properties()
                                                .with_property((property, EmailProperty::Type))
                                                .with_description("Multiparts can only be set with bodyStructure."),
                                        );
                                        continue 'create;
                                    }
                                } else if expected_content_type
                                    .as_ref()
                                    .is_some_and(|v| v != &content_type)
                                {
                                    response.not_created.append(
                                        id,
                                        SetError::invalid_properties()
                                            .with_property((property, EmailProperty::Type))
                                            .with_description(format!(
                                                "Expected one body part of type \"{}\"",
                                                expected_content_type.unwrap()
                                            )),
                                    );
                                    continue 'create;
                                }

                                // Validate partId/blobId
                                match (blob_id.is_some(), part_id.is_some()) {
                                    (true, true) if !is_multipart => {
                                        response.not_created.append(
                                        id,
                                        SetError::invalid_properties()
                                            .with_properties([(property.clone(), EmailProperty::BlobId), (property, EmailProperty::PartId)])
                                            .with_description(
                                                "Cannot specify both \"partId\" and \"blobId\".",
                                            ),
                                    );
                                        continue 'create;
                                    }
                                    (false, false) if !is_multipart => {
                                        response.not_created.append(
                                        id,
                                        SetError::invalid_properties()
                                            .with_description("Expected a \"partId\" or \"blobId\" field in body part."),
                                    );
                                        continue 'create;
                                    }
                                    (false, true) if !is_multipart && has_size => {
                                        response.not_created.append(
                                        id,
                                        SetError::invalid_properties()
                                            .with_property((property, EmailProperty::Size))
                                            .with_description(
                                                "Cannot specify \"size\" when providing a \"partId\".",
                                            ),
                                    );
                                        continue 'create;
                                    }
                                    (true, _) | (_, true) if is_multipart => {
                                        response.not_created.append(
                                        id,
                                        SetError::invalid_properties()
                                            .with_properties([(property.clone(), EmailProperty::BlobId), (property, EmailProperty::PartId)])
                                            .with_description(
                                                "Cannot specify \"partId\" or \"blobId\" in multipart body parts.",
                                            ),
                                    );
                                        continue 'create;
                                    }
                                    _ => (),
                                }

                                let is_related = has_cid
                                    && matches!(property, EmailProperty::Attachments)
                                    && content_disposition
                                        .as_deref()
                                        .or(content_fields.disposition.as_deref())
                                        .is_none_or(|d| !d.eq_ignore_ascii_case("attachment"))
                                    && content_type.split_once('/').is_some_and(|(top, _)| {
                                        hashify::set_ignore_case!(
                                            top.as_bytes(),
                                            "image",
                                            "audio",
                                            "video"
                                        )
                                    });

                                // Set Content-Type and Content-Disposition
                                let is_text = content_type
                                    .as_bytes()
                                    .get(..5)
                                    .is_some_and(|prefix| prefix.eq_ignore_ascii_case(b"text/"));
                                let mut content_type = ContentType::new(content_type);
                                if !is_multipart {
                                    if let Some(charset) = charset {
                                        if part_id.is_none() {
                                            content_type
                                                .attributes
                                                .push(("charset".into(), charset.into()));
                                        } else {
                                            response.not_created.append(
                                            id,
                                            SetError::invalid_properties()
                                                .with_property((property, EmailProperty::Charset))
                                                .with_description(
                                                    "Cannot specify a character set when providing a \"partId\".",
                                                ),
                                        );
                                            continue 'create;
                                        }
                                    } else if part_id.is_some() && is_text {
                                        content_type
                                            .attributes
                                            .push(("charset".into(), "utf-8".into()));
                                    }
                                    match (content_disposition, name) {
                                        (Some(disposition), Some(filename)) => {
                                            headers.push((
                                                "Content-Disposition".into(),
                                                ContentType::new(disposition)
                                                    .attribute("filename", filename)
                                                    .into(),
                                            ));
                                        }
                                        (Some(disposition), None) => {
                                            headers.push((
                                                "Content-Disposition".into(),
                                                ContentType::new(disposition).into(),
                                            ));
                                        }
                                        (None, Some(filename)) => {
                                            content_type
                                                .attributes
                                                .push(("name".into(), filename.into()));
                                        }
                                        (None, None) => (),
                                    };
                                }
                                if !has_raw_type {
                                    headers.push(("Content-Type".into(), content_type.into()));
                                }

                                // In test, sort headers to avoid randomness
                                #[cfg(stalwart_tests)]
                                {
                                    headers.sort_unstable_by(|a, b| match a.0.cmp(&b.0) {
                                        std::cmp::Ordering::Equal => a.1.cmp(&b.1),
                                        ord => ord,
                                    });
                                }
                                // Retrieve contents
                                let target = if is_related {
                                    &mut related_parts
                                } else {
                                    &mut parts
                                };
                                target.push(MimePart {
                                    headers,
                                    contents: if !is_multipart {
                                        if let Some(blob_id) = blob_id {
                                            match blob_id {
                                                MaybeInvalid::Value(blob_id)
                                                    if missing_blobs.is_empty() =>
                                                {
                                                    match self
                                                        .blob_download(&blob_id, access_token)
                                                        .await?
                                                    {
                                                        Some(contents) => {
                                                            let (contents, memory) =
                                                                contents.into_parts();
                                                            attachment_memory.push(memory);
                                                            BodyPart::Binary(contents.into())
                                                        }
                                                        None => {
                                                            missing_blobs
                                                                .push(MaybeInvalid::Value(blob_id));
                                                            BodyPart::Binary(Cow::Borrowed(&[]))
                                                        }
                                                    }
                                                }
                                                MaybeInvalid::Value(blob_id) => {
                                                    if !matches!(
                                                        self.has_access_blob(&blob_id, access_token)
                                                            .await?,
                                                        BlobAccess::Allowed { .. }
                                                    ) {
                                                        missing_blobs
                                                            .push(MaybeInvalid::Value(blob_id));
                                                    }
                                                    BodyPart::Binary(Cow::Borrowed(&[]))
                                                }
                                                invalid => {
                                                    missing_blobs.push(invalid);
                                                    BodyPart::Binary(Cow::Borrowed(&[]))
                                                }
                                            }
                                        } else if let Some(part_id) = part_id {
                                            if let Some(contents) =
                                                body_values.as_ref().and_then(|bv| bv.get(&part_id))
                                            {
                                                BodyPart::Text(contents.as_ref().into())
                                            } else {
                                                response.not_created.append(
                                                    id,
                                                    SetError::invalid_properties()
                                                        .with_property((property, EmailProperty::PartId))
                                                        .with_description(format!(
                                                        "Missing body value for partId {part_id:?}"
                                                    )),
                                                );
                                                continue 'create;
                                            }
                                        } else {
                                            unreachable!()
                                        }
                                    } else {
                                        BodyPart::Multipart(vec![])
                                    },
                                });

                                // Check attachment sizes
                                if !is_multipart {
                                    size_attachments += target.last().unwrap().size();
                                    if self.core.email.mail_attachments_max_size > 0
                                        && size_attachments
                                            > self.core.email.mail_attachments_max_size
                                    {
                                        response.not_created.append(
                                            id,
                                            SetError::invalid_properties()
                                                .with_property(property)
                                                .with_description(format!(
                                                    "Message exceeds maximum size of {} bytes.",
                                                    self.core.email.mail_attachments_max_size
                                                )),
                                        );
                                        continue 'create;
                                    }
                                } else if let Some(subparts) = subparts {
                                    values_stack.push((values, parts));
                                    parts = Vec::with_capacity(subparts.len());
                                    values = subparts.into_iter();
                                    continue;
                                }
                            }

                            if let Some((prev_values, mut prev_parts)) = values_stack.pop() {
                                values = prev_values;
                                prev_parts.last_mut().unwrap().contents =
                                    BodyPart::Multipart(parts);
                                parts = prev_parts;
                            } else {
                                break;
                            }
                        }

                        match property {
                            EmailProperty::TextBody => {
                                builder.text_body = parts.pop();
                            }
                            EmailProperty::HtmlBody => {
                                builder.html_body = parts.pop();
                            }
                            EmailProperty::Attachments => {
                                builder.attachments = (!parts.is_empty()).then_some(parts);
                            }
                            _ => {
                                builder.body = parts.pop();
                            }
                        }
                    }

                    (EmailProperty::Header(header), _)
                        if header
                            .header
                            .as_bytes()
                            .get(..8)
                            .is_some_and(|prefix| prefix.eq_ignore_ascii_case(b"content-")) =>
                    {
                        response.not_created.append(
                            id,
                            SetError::invalid_properties()
                                .with_property(EmailProperty::Header(header))
                                .with_description(
                                    "Content-* headers can only be set on body parts.",
                                ),
                        );
                        continue 'create;
                    }
                    (EmailProperty::Header(header), value) => {
                        match builder.build_header(header, value) {
                            Ok(builder_) => {
                                builder = builder_;
                            }
                            Err(header) => {
                                response.invalid_property_create(id, EmailProperty::Header(header));
                                continue 'create;
                            }
                        }
                    }

                    (_, Value::Null) => (),

                    (property, _) => {
                        response.invalid_property_create(id, property);
                        continue 'create;
                    }
                }
            }

            if !missing_blobs.is_empty() {
                response.not_created.append(
                    id,
                    SetError::new(SetErrorType::BlobNotFound)
                        .with_description("One or more blobIds do not exist on this server.")
                        .with_not_found(missing_blobs),
                );
                continue 'create;
            }

            // Make sure message belongs to at least one mailbox
            if mailboxes.is_empty() {
                response.not_created.append(
                    id,
                    SetError::invalid_properties()
                        .with_property(EmailProperty::MailboxIds)
                        .with_description("Message has to belong to at least one mailbox."),
                );
                continue 'create;
            }

            // Verify that the mailboxIds are valid
            for mailbox_id in &mailboxes {
                if !cache.has_mailbox_id(mailbox_id) {
                    response.not_created.append(
                        id,
                        SetError::invalid_properties()
                            .with_property(EmailProperty::MailboxIds)
                            .with_description(format!(
                                "mailboxId {} does not exist.",
                                Id::from(*mailbox_id)
                            )),
                    );
                    continue 'create;
                } else if can_add_mailbox_ids
                    .as_ref()
                    .is_some_and(|ids| !ids.contains(*mailbox_id))
                {
                    response.not_created.append(
                        id,
                        SetError::forbidden().with_description(format!(
                            "You are not allowed to add messages to mailbox {}.",
                            Id::from(*mailbox_id)
                        )),
                    );
                    continue 'create;
                }
            }

            // Validate per-email limits
            if let Err(err) = self
                .core
                .email
                .limits
                .validate_email(mailboxes.len(), &keywords)
            {
                response.not_created.append(id, err.into());
                continue 'create;
            }

            let ingest_metadata = match metadata_patches {
                Some(metadata_patches) => {
                    let access = MetadataAccess {
                        may_write_shared: !is_shared || {
                            let ids = can_set_metadata_mailbox_ids.get_or_insert_with(|| {
                                cache.shared_mailboxes(access_token, Acl::ModifyMetadata)
                            });
                            mailboxes.iter().all(|id| ids.contains(*id))
                        },
                        may_read: can_read_mailbox_ids
                            .as_ref()
                            .is_none_or(|ids| mailboxes.iter().any(|id| ids.contains(*id))),
                    };
                    match metadata_writer
                        .prepare_ingest(self, NewMetadata::Create(metadata_patches), access)
                        .await?
                    {
                        Ok(metadata) => metadata,
                        Err(err) => {
                            response.not_created.append(id, err);
                            continue 'create;
                        }
                    }
                }
                None => None,
            };

            if !related_parts.is_empty() {
                match builder.html_body.take() {
                    Some(html_body) => {
                        builder.html_body = Some(MimePart::new(
                            ContentType::new("multipart/related").attribute("type", "text/html"),
                            iter::once(html_body)
                                .chain(related_parts)
                                .collect::<Vec<_>>(),
                        ));
                    }
                    None => {
                        builder
                            .attachments
                            .get_or_insert_default()
                            .extend(related_parts);
                    }
                }
            }

            match builder
                .headers
                .iter()
                .position(|(name, _)| name.eq_ignore_ascii_case("Message-ID"))
            {
                Some(pos) => {
                    builder.headers[pos].0 = Cow::Borrowed("Message-ID");
                }
                None => {
                    builder = builder.message_id(self.core.network.message_id());
                }
            }

            // In test, sort headers to avoid randomness
            #[cfg(stalwart_tests)]
            {
                builder
                    .headers
                    .sort_unstable_by(|a, b| match a.0.cmp(&b.0) {
                        std::cmp::Ordering::Equal => a.1.cmp(&b.1),
                        ord => ord,
                    });
            }

            // Build message
            let mut raw_message = Vec::with_capacity((4 * size_attachments / 3) + 1024);
            builder.write_to(&mut raw_message).unwrap_or_default();

            let message = match MessageParser::new().parse(&raw_message) {
                Some(message) => {
                    if let Err(err) = self.core.email.limits.validate_header_section(&message) {
                        response.not_created.append(id, err.into());
                        continue 'create;
                    }
                    Some(message)
                }
                None => None,
            };

            // Ingest message
            if let (Some(parsed), None) = (&message, &ingest_metadata) {
                let key = if grouping {
                    ThreadKey::new(parsed)
                } else {
                    ThreadKey::default()
                };
                if grouped.must_flush_before(raw_message.len())
                    && let Err(err) = flush(
                        self,
                        &mut grouped,
                        &mut response,
                        &mut recheck,
                        &mut last_change_id,
                        account_id,
                    )
                    .await
                {
                    recheck.finish(self, session.session_id).await;
                    return Err(err);
                }
                let email = QueuedEmail {
                    id,
                    blob_hash: None,
                    mailbox_ids: mailboxes,
                    keywords,
                    received_at,
                    train_classifier: true,
                };
                let result = grouped
                    .ingest(self, &email, &raw_message, message.as_ref(), key)
                    .await;
                grouped.queue(
                    email,
                    HeldMessage {
                        raw: raw_message,
                        _memory: attachment_memory,
                    },
                    result,
                );
            } else {
                if let Err(err) = flush(
                    self,
                    &mut grouped,
                    &mut response,
                    &mut recheck,
                    &mut last_change_id,
                    account_id,
                )
                .await
                {
                    recheck.finish(self, session.session_id).await;
                    return Err(err);
                }
                let result = self
                    .email_ingest(IngestEmail {
                        raw_message: &raw_message,
                        message: message.as_ref(),
                        blob_hash: None,
                        access_token: import_access_token.as_ref().unwrap_or(access_token),
                        mailbox_ids: mailboxes,
                        keywords,
                        received_at,
                        source: IngestSource::Jmap {
                            train_classifier: true,
                        },
                        metadata: ingest_metadata,
                        session_id: session.session_id,
                    })
                    .await;
                grouped.results.push((id, result));
            }
            if let Err(err) = record(
                &mut grouped,
                &mut response,
                &mut recheck,
                &mut last_change_id,
                account_id,
            ) {
                recheck.finish(self, session.session_id).await;
                return Err(err);
            }
        }
        if let Err(err) = flush(
            self,
            &mut grouped,
            &mut response,
            &mut recheck,
            &mut last_change_id,
            account_id,
        )
        .await
        {
            recheck.finish(self, session.session_id).await;
            return Err(err);
        }
        recheck.finish(self, session.session_id).await;

        // Process updates
        let mut batch = BatchBuilder::new();
        let mut spam_samples = SpamSamples::default();
        let mut changed_mailboxes: AHashMap<u32, Vec<u32>> = AHashMap::new();
        let mut update_mailboxes: Vec<(u32, Option<u32>)> = Vec::new();
        let mut will_update = Vec::with_capacity(request.update.as_ref().map_or(0, |u| u.len()));
        let mut has_shared_updates = false;
        let mut shared_updates_committed = false;
        metadata_writer
            .preload_updates(self, request.update.as_ref(), |document_id| {
                cache
                    .email_by_id(&document_id)
                    .map(|email| cache.metadata_kinds(email))
            })
            .await?;
        'update: for (id, object) in request.unwrap_update() {
            let id = match id {
                MaybeInvalid::Value(id) => id,
                invalid => {
                    response.not_updated.append(invalid, SetError::not_found());
                    continue 'update;
                }
            };
            // Make sure id won't be destroyed
            if will_destroy.contains(&id) {
                response.not_updated.append(id, SetError::will_destroy());
                continue 'update;
            }
            let document_id = id.document_id();
            let (current_kinds, metadata_writes, has_mailbox_changes, train_spam) = {
                let mut object = object;
                let metadata_patches =
                    match metadata_writer.extract(MetadataPatches::for_update(), &mut object) {
                        Ok(patches) => patches,
                        Err(err) => {
                            response.not_updated.append(id, err);
                            continue 'update;
                        }
                    };

                // Obtain message data
                let Some(data) = cache.message_data(document_id).filter(|data| {
                    data.thread_id == id.prefix_id()
                        && can_read_mailbox_ids.as_ref().is_none_or(|ids| {
                            data.mailboxes
                                .iter()
                                .any(|mailbox| ids.contains(mailbox.mailbox_id))
                        })
                }) else {
                    response.not_updated.append(id, SetError::not_found());
                    continue 'update;
                };
                let mut new_data = data.clone();
                let mut has_keyword_replace = false;
                let mut has_keyword_patch = false;
                let mut has_mailbox_replace = false;
                let mut has_mailbox_patch = false;

                for (property, mut value) in object.into_expanded_object() {
                    if let Err(err) = response.resolve_self_references(&mut value, 0, false) {
                        response.not_updated.append(id, err);
                        continue 'update;
                    };

                    match (property, value) {
                        (Key::Property(EmailProperty::MailboxIds), Value::Object(ids)) => {
                            if has_mailbox_patch {
                                response
                                    .not_updated
                                    .append(id, conflicting_patch(EmailProperty::MailboxIds));
                                continue 'update;
                            }
                            has_mailbox_replace = true;
                            new_data.set_mailboxes(
                                ids.into_expanded_boolean_set()
                                    .filter_map(|id| {
                                        let mailbox_id =
                                            id.try_into_property()?.try_into_id()?.document_id();
                                        MessageUid::new(
                                            mailbox_id,
                                            data.message_uid(mailbox_id).unwrap_or(0),
                                        )
                                        .into()
                                    })
                                    .collect(),
                            );
                        }
                        (Key::Property(EmailProperty::Keywords), keywords @ Value::Object(_)) => {
                            if has_keyword_patch {
                                response
                                    .not_updated
                                    .append(id, conflicting_patch(EmailProperty::Keywords));
                                continue 'update;
                            }
                            has_keyword_replace = true;
                            match parse_keywords(keywords) {
                                Ok(keywords) => new_data.set_keywords(keywords),
                                Err(err) => {
                                    response.not_updated.append(id, err);
                                    continue 'update;
                                }
                            }
                        }
                        (Key::Property(EmailProperty::Pointer(pointer)), value) => {
                            match handle_email_patch(&pointer, value) {
                                PatchResult::SetKeyword(_) | PatchResult::RemoveKeyword(_)
                                    if has_keyword_replace =>
                                {
                                    response
                                        .not_updated
                                        .append(id, conflicting_patch(EmailProperty::Keywords));
                                    continue 'update;
                                }
                                PatchResult::AddMailbox(_) | PatchResult::RemoveMailbox(_)
                                    if has_mailbox_replace =>
                                {
                                    response
                                        .not_updated
                                        .append(id, conflicting_patch(EmailProperty::MailboxIds));
                                    continue 'update;
                                }
                                PatchResult::SetKeyword(keyword) => {
                                    has_keyword_patch = true;
                                    new_data.add_keyword(keyword.clone());
                                }
                                PatchResult::RemoveKeyword(keyword) => {
                                    has_keyword_patch = true;
                                    new_data.remove_keyword(keyword);
                                }
                                PatchResult::AddMailbox(id) => {
                                    has_mailbox_patch = true;
                                    new_data.add_mailbox(MessageUid::new_unassigned(id));
                                }
                                PatchResult::RemoveMailbox(id) => {
                                    has_mailbox_patch = true;
                                    new_data.remove_mailbox(id);
                                }
                                PatchResult::Invalid => {
                                    response.not_updated.append(
                                        id,
                                        invalid_pointer(SetError::invalid_patch(), pointer),
                                    );
                                    continue 'update;
                                }
                                PatchResult::InvalidValue => {
                                    response.not_updated.append(
                                        id,
                                        invalid_pointer(SetError::invalid_properties(), pointer),
                                    );
                                    continue 'update;
                                }
                            }
                        }
                        (Key::Property(EmailProperty::Id), value) => {
                            if !crate::matches_id(&value, id) {
                                response.not_updated.append(
                                    id,
                                    SetError::invalid_properties()
                                        .with_property(EmailProperty::Id)
                                        .with_description("The id property is immutable."),
                                );
                                continue 'update;
                            }
                        }
                        (property, _) => {
                            response.invalid_property_update(id, property.into_owned());
                            continue 'update;
                        }
                    }
                }

                let current_kinds = data.metadata_kinds();
                let mut shared_kinds = None;
                let metadata_writes = if let Some(metadata_patches) = metadata_patches {
                    let access = MetadataAccess {
                        may_write_shared: !is_shared || {
                            let ids = can_set_metadata_mailbox_ids.get_or_insert_with(|| {
                                cache.shared_mailboxes(access_token, Acl::ModifyMetadata)
                            });
                            data.mailboxes
                                .iter()
                                .chain(new_data.added_mailboxes(&data))
                                .all(|mailbox| ids.contains(mailbox.mailbox_id))
                        },
                        may_read: true,
                    };
                    match metadata_writer
                        .prepare_for(
                            self,
                            metadata_patches,
                            access,
                            MetadataTarget::UpdateInThread {
                                document_id,
                                thread_id: data.thread_id,
                            },
                        )
                        .await?
                    {
                        Ok(prepared) if prepared.is_empty() => None,
                        Ok(prepared) => {
                            shared_kinds = prepared.shared_kinds();
                            Some(prepared)
                        }
                        Err(err) => {
                            response.not_updated.append(id, err);
                            continue 'update;
                        }
                    }
                } else {
                    None
                };

                let has_keyword_changes = new_data.has_keyword_changes(&data);
                let has_mailbox_changes = new_data.has_mailbox_changes(&data);
                if !has_keyword_changes && !has_mailbox_changes {
                    match metadata_writes {
                        Some(prepared) => {
                            has_shared_updates |= !prepared.is_private_only();
                            if let Some(presence) = metadata_writer
                                .write(prepared, document_id, &mut batch)
                                .caused_by(trc::location!())?
                            {
                                update_email_presence(
                                    &mut batch,
                                    account_id,
                                    document_id,
                                    current_kinds,
                                    presence,
                                );
                            }
                            batch.commit_point();
                            will_update.push(id);
                        }
                        None => {
                            response.updated.append(id, None);
                        }
                    }
                    continue 'update;
                }

                // Validate per-email limits
                if let Err(err) = new_data.validate_limits(&data, &self.core.email.limits) {
                    response.not_updated.append(id, err.into());
                    continue 'update;
                }

                // Process keywords
                let mut train_spam = None;
                update_mailboxes.clear();
                if has_keyword_changes {
                    // Verify permissions on shared accounts
                    if can_modify_mailbox_ids.as_ref().is_some_and(|ids| {
                        !data
                            .mailboxes
                            .iter()
                            .chain(new_data.added_mailboxes(&data))
                            .all(|mb| ids.contains(mb.mailbox_id))
                    }) {
                        response.not_updated.append(
                            id,
                            SetError::forbidden()
                                .with_description("You are not allowed to modify keywords."),
                        );
                        continue 'update;
                    }
                    if can_delete_mailbox_ids.as_ref().is_some_and(|ids| {
                        new_data
                            .added_keywords(&data)
                            .chain(new_data.removed_keywords(&data))
                            .any(|keyword| keyword == Keyword::Deleted)
                            && !data
                                .mailboxes
                                .iter()
                                .chain(new_data.added_mailboxes(&data))
                                .all(|mb| ids.contains(mb.mailbox_id))
                    }) {
                        response.not_updated.append(
                            id,
                            SetError::forbidden().with_description(
                                "You are not allowed to change the $deleted keyword.",
                            ),
                        );
                        continue 'update;
                    }

                    // Process keyword changes
                    let mut changed_seen = false;
                    for keyword in new_data.added_keywords(&data) {
                        match keyword {
                            Keyword::Seen => {
                                changed_seen = true;
                            }
                            Keyword::Junk => {
                                train_spam = Some(true);
                            }
                            Keyword::NotJunk => {
                                train_spam = Some(false);
                            }
                            _ => {}
                        }
                    }
                    for keyword in new_data.removed_keywords(&data) {
                        match keyword {
                            Keyword::Seen => {
                                changed_seen = true;
                            }
                            Keyword::Junk if train_spam.is_none() => {
                                train_spam = Some(false);
                            }
                            _ => {}
                        }
                    }

                    // Set all current mailboxes as changed if the Seen tag changed
                    if changed_seen {
                        for mailbox_id in new_data.mailboxes.iter() {
                            update_mailboxes.push((mailbox_id.mailbox_id, None));
                        }
                    }
                }

                // Process mailboxes
                let mut uid_slots = SlotRange::default();
                if has_mailbox_changes {
                    // Make sure the message is at least in one mailbox
                    if new_data.mailboxes.is_empty() {
                        response.not_updated.append(
                            id,
                            SetError::invalid_properties()
                                .with_property(EmailProperty::MailboxIds)
                                .with_description("Message has to belong to at least one mailbox."),
                        );
                        continue 'update;
                    }

                    // Make sure all new mailboxIds are valid
                    for mailbox_id in new_data.added_mailboxes(&data) {
                        if cache.has_mailbox_id(&mailbox_id.mailbox_id) {
                            // Verify permissions on shared accounts
                            if can_add_mailbox_ids
                                .as_ref()
                                .is_none_or(|ids| ids.contains(mailbox_id.mailbox_id))
                            {
                                if mailbox_id.mailbox_id == JUNK_ID {
                                    train_spam = Some(true);
                                }

                                update_mailboxes.push((mailbox_id.mailbox_id, None));
                            } else {
                                response.not_updated.append(
                                    id,
                                    SetError::forbidden().with_description(format!(
                                        "You are not allowed to add messages to mailbox {}.",
                                        Id::from(mailbox_id.mailbox_id)
                                    )),
                                );
                                continue 'update;
                            }
                        } else {
                            response.not_updated.append(
                                id,
                                SetError::invalid_properties()
                                    .with_property(EmailProperty::MailboxIds)
                                    .with_description(format!(
                                        "mailboxId {} does not exist.",
                                        Id::from(mailbox_id.mailbox_id)
                                    )),
                            );
                            continue 'update;
                        }
                    }

                    // Add all removed mailboxes to change list
                    for mailbox_id in new_data.removed_mailboxes(&data) {
                        // Verify permissions on shared accounts
                        if can_delete_mailbox_ids
                            .as_ref()
                            .is_none_or(|ids| ids.contains(mailbox_id.mailbox_id))
                        {
                            if mailbox_id.mailbox_id == JUNK_ID
                                && !new_data
                                    .mailboxes
                                    .iter()
                                    .any(|mb| mb.mailbox_id == TRASH_ID)
                            {
                                train_spam = Some(false);
                            }

                            update_mailboxes.push((mailbox_id.mailbox_id, Some(mailbox_id.uid)));
                        } else {
                            response.not_updated.append(
                                id,
                                SetError::forbidden().with_description(format!(
                                    "You are not allowed to delete messages from mailbox {}.",
                                    mailbox_id.mailbox_id
                                )),
                            );
                            continue 'update;
                        }
                    }

                    // Reserve IMAP UIDs for added mailboxes
                    uid_slots = batch.reserve_uids(
                        account_id,
                        new_data
                            .mailboxes
                            .iter()
                            .filter(|m| m.uid == 0)
                            .map(|m| m.mailbox_id),
                    );
                }

                // Write changes
                batch
                    .with_account_id(account_id)
                    .with_collection(Collection::Email)
                    .with_document(document_id);
                if has_mailbox_changes {
                    if let Some(kinds) = shared_kinds {
                        new_data.set_metadata_kinds(kinds);
                    }
                    batch
                        .custom(ObjectIndexBuilder::new().with_current(data).with_changes(
                            PendingMessageData {
                                data: new_data,
                                uid_slots,
                                thread_slot: None,
                                change_id: None,
                            },
                        ))
                        .caused_by(trc::location!())?;
                } else {
                    merge_keywords(
                        &mut batch,
                        data.thread_id,
                        if has_keyword_replace {
                            KeywordDiff::replace(new_data.keywords().collect())
                        } else {
                            new_data.keyword_diff(&data)
                        },
                    );
                }

                (
                    current_kinds,
                    metadata_writes,
                    has_mailbox_changes,
                    train_spam,
                )
            };

            if let Some(train_spam) = train_spam {
                spam_samples.add(document_id, train_spam);
            }

            if let Some(prepared) = metadata_writes
                && let Some(presence) = metadata_writer
                    .write(prepared, document_id, &mut batch)
                    .caused_by(trc::location!())?
                && !has_mailbox_changes
            {
                update_email_presence(&mut batch, account_id, document_id, current_kinds, presence);
            }

            batch.commit_point();
            for (mailbox_id, uid) in update_mailboxes.drain(..) {
                changed_mailboxes.entry(mailbox_id).or_default().extend(uid);
            }
            has_shared_updates = true;
            will_update.push(id);
        }

        self.add_account_spam_samples(&mut batch, account_id, spam_samples, session.session_id)
            .await
            .caused_by(trc::location!())?;

        let mut has_private_changes = false;
        if !batch.is_empty() {
            // Log mailbox changes
            for (parent_id, deleted_uids) in changed_mailboxes {
                batch.log_container_property_change(
                    SyncCollection::Email,
                    PendingId::Assigned(parent_id),
                );
                for deleted_uid in deleted_uids {
                    batch.log_vanished_item(VanishedCollection::Email, (parent_id, deleted_uid));
                }
            }

            match metadata_writer.commit(self, batch).await {
                Ok(assigned_ids) => {
                    if has_shared_updates {
                        shared_updates_committed = true;
                        last_change_id = assigned_ids
                            .last_change_id(account_id, SyncCollection::Email)
                            .into();
                    } else {
                        has_private_changes = true;
                    }

                    // Add to updated list
                    for id in will_update {
                        response.updated.append(id, None);
                    }
                }
                Err(err) if err.is_assertion_failure() => {
                    for id in will_update {
                        response.not_updated.append(
                            id,
                            SetError::forbidden().with_description(
                                "Another process modified this message, please try again.",
                            ),
                        );
                    }
                }
                Err(err) => {
                    return Err(err.caused_by(trc::location!()));
                }
            }
        }

        // Process deletions
        if !will_destroy.is_empty() {
            let (can_read, can_destroy) = match (can_read_mailbox_ids, can_delete_mailbox_ids) {
                (Some(can_read), Some(can_delete)) => (
                    MessageAccess::Mailboxes(can_read),
                    MessageAccess::Mailboxes(can_delete),
                ),
                _ => (MessageAccess::All, MessageAccess::All),
            };
            let mut destroy_ids = RoaringBitmap::new();
            for destroy_id in will_destroy {
                let document_id = destroy_id.document_id();

                match cache
                    .email_by_jmap_id(destroy_id)
                    .filter(|message| can_read.allows(*message))
                {
                    Some(message) if can_destroy.allows_all(message) => {
                        destroy_ids.insert(document_id);
                        response.destroyed.push(destroy_id);
                    }
                    Some(_) => {
                        response.not_destroyed.append(
                            destroy_id,
                            SetError::forbidden()
                                .with_description("You are not allowed to delete this message."),
                        );
                    }
                    None => {
                        response
                            .not_destroyed
                            .append(destroy_id, SetError::not_found());
                    }
                }
            }

            if !destroy_ids.is_empty() {
                // Batch delete messages
                let mut batch = BatchBuilder::new();
                let not_destroyed = self
                    .emails_delete(
                        account_id,
                        access_token.changed_by(),
                        &mut batch,
                        destroy_ids,
                    )
                    .await?;
                if !batch.is_empty() {
                    match self.commit_batch(batch).await {
                        Ok(assigned_ids) => {
                            last_change_id = assigned_ids
                                .last_change_id(account_id, SyncCollection::Email)
                                .into();
                        }
                        Err(err) if err.is_assertion_failure() => {
                            for destroy_id in response.destroyed.drain(..) {
                                response.not_destroyed.append(
                                    destroy_id,
                                    SetError::forbidden().with_description(
                                        "Another process modified this message, please try again.",
                                    ),
                                );
                            }
                        }
                        Err(err) => {
                            return Err(err.caused_by(trc::location!()));
                        }
                    }
                }

                // Mark messages that were not found as not destroyed (this should not occur in practice)
                if !not_destroyed.is_empty() {
                    let mut destroyed = Vec::with_capacity(response.destroyed.len());

                    for destroy_id in response.destroyed {
                        if not_destroyed.contains(destroy_id.document_id()) {
                            response
                                .not_destroyed
                                .append(destroy_id, SetError::not_found());
                        } else {
                            destroyed.push(destroy_id);
                        }
                    }

                    response.destroyed = destroyed;
                }
            }
        }

        // Update state
        // Message ingest does not broadcast state changes
        if let Some(change_id) = last_change_id
            && !shared_updates_committed
            && response.destroyed.is_empty()
        {
            self.broadcast_push_notification(PushNotification::StateChange(
                StateChange::new(account_id)
                    .with_change_id(change_id)
                    .with_change(DataType::Email)
                    .with_change(DataType::Mailbox)
                    .with_change(DataType::Thread),
            ))
            .await;
        }
        if last_change_id.is_some() || has_private_changes {
            response.new_state = metadata_writer
                .metadata()
                .viewer_change_id(self, account_id)
                .await?
                .state(last_change_id.map_or_else(|| cache.get_state(false), State::Exact))
                .into();
        }

        Ok(response)
    }
}

async fn flush(
    server: &Server,
    grouped: &mut GroupedIngest<'_, HeldMessage>,
    response: &mut SetResponse<Email>,
    recheck: &mut ThreadRecheck,
    last_change_id: &mut Option<u64>,
    account_id: u32,
) -> trc::Result<()> {
    grouped.flush(server).await?;
    record(grouped, response, recheck, last_change_id, account_id)
}

fn record(
    grouped: &mut GroupedIngest<'_, HeldMessage>,
    response: &mut SetResponse<Email>,
    recheck: &mut ThreadRecheck,
    last_change_id: &mut Option<u64>,
    account_id: u32,
) -> trc::Result<()> {
    for (id, result) in grouped.results.drain(..) {
        match result {
            Ok(mut message) => {
                recheck.push(account_id, &mut message);
                *last_change_id = message.change_id.into();
                response
                    .created
                    .insert(id, ingested_into_object(message).into());
            }
            Err(err) if err.matches(trc::EventType::Limit(trc::LimitEvent::Quota)) => {
                response.not_created.append(
                    id,
                    SetError::new(SetErrorType::OverQuota)
                        .with_description("You have exceeded your account quota."),
                );
            }
            Err(err) => return Err(err),
        }
    }
    Ok(())
}

struct HeldMessage {
    raw: Vec<u8>,
    _memory: Vec<MemoryReservation>,
}

impl AsRef<[u8]> for HeldMessage {
    fn as_ref(&self) -> &[u8] {
        &self.raw
    }
}

fn is_jmap_id(value: &str) -> bool {
    (1..=255).contains(&value.len())
        && value
            .bytes()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, b'-' | b'_'))
}

#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
enum ContentField {
    Type = 1,
    Disposition = 1 << 1,
    Id = 1 << 2,
    Location = 1 << 3,
    Language = 1 << 4,
    TransferEncoding = 1 << 5,
}

impl ContentField {
    fn parse(name: &str) -> Option<Self> {
        hashify::map_ignore_case!(
            name.as_bytes(),
            ContentField,
            "Content-Type" => ContentField::Type,
            "Content-Disposition" => ContentField::Disposition,
            "Content-ID" => ContentField::Id,
            "Content-Location" => ContentField::Location,
            "Content-Language" => ContentField::Language,
            "Content-Transfer-Encoding" => ContentField::TransferEncoding,
        )
        .copied()
    }
}

#[derive(Default)]
struct ContentFields {
    raw: u8,
    typed: u8,
    properties: Vec<(ContentField, EmailProperty)>,
    media_type: Option<String>,
    disposition: Option<String>,
}

impl ContentFields {
    fn push_raw<'x>(
        &mut self,
        headers: &mut Vec<(Cow<'x, str>, HeaderType<'x>)>,
        header: &HeaderProperty,
        value: Cow<'x, str>,
    ) -> Result<(), &'static str> {
        if let Some(field) = ContentField::parse(&header.header) {
            self.add_raw(field, header, &value)?;
        }
        headers.push((header.header.clone().into(), Raw::from(value).into()));
        Ok(())
    }

    fn add_raw(
        &mut self,
        field: ContentField,
        header: &HeaderProperty,
        value: &str,
    ) -> Result<(), &'static str> {
        if self.has_raw(field) {
            return Err("Header field can only be set once per body part.");
        }
        match field {
            ContentField::TransferEncoding => return Err("Cannot set property."),
            ContentField::Type => {
                let parsed = MimeHeaderForm::ContentType.parse(value.as_bytes());
                let parsed = parsed.value();
                let (ctype, subtype) = parsed
                    .as_content_type()
                    .and_then(|value| Some((value.ctype(), value.subtype()?)))
                    .ok_or("Invalid Content-Type header field.")?;
                let mut media_type = String::with_capacity(ctype.len() + subtype.len() + 1);
                media_type.push_str(ctype);
                media_type.push('/');
                media_type.push_str(subtype);
                media_type.make_ascii_lowercase();
                self.media_type = Some(media_type);
            }
            ContentField::Disposition => {
                let parsed = MimeHeaderForm::ContentType.parse(value.as_bytes());
                let disposition = parsed
                    .value()
                    .as_content_type()
                    .map(|value| value.ctype().to_ascii_lowercase())
                    .ok_or("Invalid Content-Disposition header field.")?;
                self.disposition = Some(disposition);
            }
            ContentField::Id | ContentField::Location | ContentField::Language => {}
        }
        self.raw |= field as u8;
        self.properties
            .push((field, EmailProperty::Header(header.clone())));
        Ok(())
    }

    fn set_typed(&mut self, field: ContentField, is_set: bool) {
        if is_set {
            self.typed |= field as u8;
        }
    }

    fn has_raw(&self, field: ContentField) -> bool {
        self.raw & field as u8 != 0
    }

    fn conflict(&self) -> Option<&EmailProperty> {
        let conflicts = self.raw & self.typed;
        self.properties
            .iter()
            .find(|(field, _)| conflicts & *field as u8 != 0)
            .map(|(_, property)| property)
    }

    fn property(&self, field: ContentField) -> Option<&EmailProperty> {
        self.properties
            .iter()
            .find(|(current, _)| *current == field)
            .map(|(_, property)| property)
    }
}
