/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::{
    EmailError, EmailFailure, EmailObject,
    part::{PartContents, PartFields},
};
use crate::blob::download::{BlobAccess, BlobDownload};
use common::{Server, auth::AccessToken, network::memory::MemoryReservation};
use jmap_proto::{
    error::set::{InvalidProperty, SetError, SetErrorType},
    object::email::{EmailProperty, EmailValue},
    request::MaybeInvalid,
};
use jmap_tools::{Key, Map, Value};
use mail_builder::{
    MessageBuilder,
    headers::content_type::ContentType,
    mime::{BodyPart, MimePart},
};
use std::{borrow::Cow, collections::HashMap, iter, mem};
use types::blob::BlobId;

#[derive(Default)]
pub(super) struct BodyValues<'x>(HashMap<String, Cow<'x, str>>);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum BodyTarget {
    Text,
    Html,
    Attachments,
    Structure,
}

pub(super) struct BodyBuilder<'x> {
    pub server: &'x Server,
    access_token: &'x AccessToken,
    values: &'x BodyValues<'x>,
    has_structure: bool,
    related: Vec<MimePart<'x>>,
    missing_blobs: Vec<MaybeInvalid<BlobId>>,
    pub memory: Vec<MemoryReservation>,
    pub size: usize,
}

impl<'x> BodyValues<'x> {
    pub fn take(object: &mut Map<'x, EmailProperty, EmailValue>) -> Result<Self, EmailError> {
        let Some(Value::Object(object)) = object.remove(&Key::Property(EmailProperty::BodyValues))
        else {
            return Ok(BodyValues::default());
        };

        let mut values = HashMap::with_capacity(object.len());
        let mut set_flags = Vec::new();
        let mut is_valid = true;
        for (part_id, value) in object.into_vec() {
            let part_id = part_id.into_string();
            let mut contents = None;
            for (property, value) in value.into_object().into_iter().flat_map(Map::into_vec) {
                match (property, value) {
                    (Key::Property(EmailProperty::Value), value) => contents = value.into_string(),
                    (
                        Key::Property(
                            flag @ (EmailProperty::IsTruncated | EmailProperty::IsEncodingProblem),
                        ),
                        Value::Bool(true),
                    ) => {
                        set_flags.push(InvalidProperty::Path(vec![
                            Key::Property(EmailProperty::BodyValues),
                            Key::Owned(part_id.replace('~', "~0").replace('/', "~1")),
                            Key::Property(flag),
                        ]));
                    }
                    _ => {}
                }
            }
            let Some(contents) = contents else {
                is_valid = false;
                break;
            };
            values.insert(part_id, contents);
        }

        if !set_flags.is_empty() {
            Err(SetError::invalid_properties()
                .with_properties(set_flags)
                .with_description("isTruncated and isEncodingProblem must be false or omitted."))
        } else if is_valid {
            Ok(BodyValues(values))
        } else {
            Ok(BodyValues::default())
        }
    }

    fn get(&self, part_id: &str) -> Option<&str> {
        self.0.get(part_id).map(AsRef::as_ref)
    }
}

impl BodyTarget {
    pub fn from_property(property: &EmailProperty) -> Option<Self> {
        match property {
            EmailProperty::TextBody => Some(BodyTarget::Text),
            EmailProperty::HtmlBody => Some(BodyTarget::Html),
            EmailProperty::Attachments => Some(BodyTarget::Attachments),
            EmailProperty::BodyStructure => Some(BodyTarget::Structure),
            _ => None,
        }
    }

    pub fn property(self) -> EmailProperty {
        match self {
            BodyTarget::Text => EmailProperty::TextBody,
            BodyTarget::Html => EmailProperty::HtmlBody,
            BodyTarget::Attachments => EmailProperty::Attachments,
            BodyTarget::Structure => EmailProperty::BodyStructure,
        }
    }

    pub fn expected_type(self) -> Option<&'static str> {
        match self {
            BodyTarget::Text => Some("text/plain"),
            BodyTarget::Html => Some("text/html"),
            BodyTarget::Attachments | BodyTarget::Structure => None,
        }
    }

    pub fn invalid(
        self,
        property: EmailProperty,
        description: impl Into<Cow<'static, str>>,
    ) -> EmailError {
        SetError::invalid_property((self.property(), property), description)
    }
}

impl<'x> BodyBuilder<'x> {
    pub fn new(
        server: &'x Server,
        access_token: &'x AccessToken,
        values: &'x BodyValues<'x>,
        has_structure: bool,
    ) -> Self {
        BodyBuilder {
            server,
            access_token,
            values,
            has_structure,
            related: Vec::new(),
            missing_blobs: Vec::new(),
            memory: Vec::new(),
            size: 0,
        }
    }

    pub async fn build(
        &mut self,
        builder: &mut MessageBuilder<'x>,
        target: BodyTarget,
        value: EmailObject<'x>,
    ) -> Result<(), EmailFailure> {
        if self.has_structure && target != BodyTarget::Structure {
            return Err(SetError::invalid_properties()
                .with_properties([target.property(), EmailProperty::BodyStructure])
                .with_description("Cannot set both properties on a same request.")
                .into());
        }
        let values = match target {
            BodyTarget::Structure => vec![value],
            _ => value.into_array().unwrap_or_default(),
        };
        if target.expected_type().is_some() && values.len() > 1 {
            return Err(
                SetError::invalid_property(target.property(), "Only one part is allowed.").into(),
            );
        }

        let mut parts = self.parts(target, values).await?;
        match target {
            BodyTarget::Text => builder.text_body = parts.pop(),
            BodyTarget::Html => builder.html_body = parts.pop(),
            BodyTarget::Attachments => builder.attachments = (!parts.is_empty()).then_some(parts),
            BodyTarget::Structure => builder.body = parts.pop(),
        }
        Ok(())
    }

    pub fn attach_related(&mut self, builder: &mut MessageBuilder<'x>) {
        if self.related.is_empty() {
            return;
        }
        let related = mem::take(&mut self.related);
        match builder.html_body.take() {
            Some(html_body) => {
                builder.html_body = Some(MimePart::new(
                    ContentType::new("multipart/related").attribute("type", "text/html"),
                    iter::once(html_body).chain(related).collect::<Vec<_>>(),
                ));
            }
            None => builder.attachments.get_or_insert_default().extend(related),
        }
    }

    pub fn check_blobs(&mut self) -> Result<(), EmailError> {
        if self.missing_blobs.is_empty() {
            Ok(())
        } else {
            Err(SetError::new(SetErrorType::BlobNotFound)
                .with_description("One or more blobIds do not exist on this server.")
                .with_not_found(mem::take(&mut self.missing_blobs)))
        }
    }

    async fn parts(
        &mut self,
        target: BodyTarget,
        values: Vec<EmailObject<'x>>,
    ) -> Result<Vec<MimePart<'x>>, EmailFailure> {
        let mut parts = Vec::with_capacity(values.len());
        let mut values = values.into_iter();
        let mut parents = Vec::new();

        loop {
            while let Some(value) = values.next() {
                let part = PartFields::parse(target, value)?.into_part(target)?;
                let contents = match part.contents {
                    PartContents::Multipart(subparts) => {
                        parts.push(MimePart {
                            headers: part.headers,
                            contents: BodyPart::Multipart(vec![]),
                        });
                        if let Some(subparts) = subparts {
                            let subtree = Vec::with_capacity(subparts.len());
                            parents.push((
                                mem::replace(&mut values, subparts.into_iter()),
                                mem::replace(&mut parts, subtree),
                            ));
                        }
                        continue;
                    }
                    PartContents::Blob(blob_id) => self.blob(blob_id).await?,
                    PartContents::Value(part_id) => match self.values.get(&part_id) {
                        Some(contents) => BodyPart::Text(Cow::Borrowed(contents)),
                        None => {
                            return Err(target
                                .invalid(
                                    EmailProperty::PartId,
                                    format!("Missing body value for partId {part_id:?}"),
                                )
                                .into());
                        }
                    },
                };

                let mime_part = MimePart {
                    headers: part.headers,
                    contents,
                };
                self.add_size(target, mime_part.size())?;
                if part.is_related {
                    self.related.push(mime_part);
                } else {
                    parts.push(mime_part);
                }
            }

            let Some((parent_values, mut parent_parts)) = parents.pop() else {
                return Ok(parts);
            };
            values = parent_values;
            if let Some(parent) = parent_parts.last_mut() {
                parent.contents = BodyPart::Multipart(parts);
            }
            parts = parent_parts;
        }
    }

    async fn blob(&mut self, blob_id: MaybeInvalid<BlobId>) -> trc::Result<BodyPart<'x>> {
        let is_missing = match &blob_id {
            MaybeInvalid::Value(id) if self.missing_blobs.is_empty() => {
                if let Some(blob) = self.server.blob_download(id, self.access_token).await? {
                    let (contents, memory) = blob.into_parts();
                    self.memory.push(memory);
                    return Ok(BodyPart::Binary(contents.into()));
                }
                true
            }
            MaybeInvalid::Value(id) => !matches!(
                self.server.has_access_blob(id, self.access_token).await?,
                BlobAccess::Allowed { .. }
            ),
            _ => true,
        };
        if is_missing {
            self.missing_blobs.push(blob_id);
        }
        Ok(BodyPart::Binary(Cow::Borrowed(&[])))
    }

    fn add_size(&mut self, target: BodyTarget, size: usize) -> Result<(), EmailError> {
        self.size += size;
        let max_size = self.server.core.email.mail_attachments_max_size;
        if max_size > 0 && self.size > max_size {
            Err(SetError::invalid_property(
                target.property(),
                format!("Message exceeds maximum size of {max_size} bytes."),
            ))
        } else {
            Ok(())
        }
    }
}
