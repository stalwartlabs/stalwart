/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::{
    EmailError, EmailObject, INVALID_HEADER,
    body::BodyTarget,
    content::{ContentField, ContentFields},
};
use jmap_proto::{
    error::set::{InvalidProperty, SetError},
    object::email::{EmailProperty, EmailValue, HEADER_PREFIX},
    request::MaybeInvalid,
};
use jmap_tools::{Key, Map, Value};
use mail_builder::headers::{
    HeaderType, content_type::ContentType, message_id::MessageId, text::Text,
};
use std::borrow::Cow;
use types::blob::BlobId;

#[derive(Default)]
pub(super) struct PartFields<'x> {
    blob_id: Option<MaybeInvalid<BlobId>>,
    part_id: Option<String>,
    content_type: Option<String>,
    disposition: Option<String>,
    name: Option<String>,
    charset: Option<String>,
    subparts: Option<Vec<EmailObject<'x>>>,
    has_size: bool,
    has_cid: bool,
    has_location: bool,
    has_language: bool,
    raw: ContentFields,
    headers: Vec<(Cow<'x, str>, HeaderType<'x>)>,
}

pub(super) struct ParsedPart<'x> {
    pub headers: Vec<(Cow<'x, str>, HeaderType<'x>)>,
    pub contents: PartContents<'x>,
    pub is_related: bool,
}

pub(super) enum PartContents<'x> {
    Blob(MaybeInvalid<BlobId>),
    Value(String),
    Multipart(Option<Vec<EmailObject<'x>>>),
}

trait JmapIdSyntax {
    fn is_jmap_id(&self) -> bool;
}

impl<'x> PartFields<'x> {
    pub fn parse(target: BodyTarget, value: EmailObject<'x>) -> Result<Self, EmailError> {
        let mut fields = PartFields::default();
        for (property, value) in value.into_object().into_iter().flat_map(Map::into_vec) {
            match property {
                Key::Property(property) => fields.set(target, property, value)?,
                property if property.to_string().starts_with(HEADER_PREFIX) => {
                    return Err(SetError::invalid_property(
                        InvalidProperty::Path(vec![
                            Key::Property(target.property()),
                            property.into_owned(),
                        ]),
                        INVALID_HEADER,
                    ));
                }
                _ => {}
            }
        }
        Ok(fields)
    }

    pub fn into_part(mut self, target: BodyTarget) -> Result<ParsedPart<'x>, EmailError> {
        self.check_raw_fields(target)?;
        let media_type = self
            .content_type
            .take()
            .or_else(|| self.raw.media_type.take())
            .unwrap_or_else(|| "text/plain".to_string());
        let is_multipart = media_type.starts_with("multipart/");
        if is_multipart && target != BodyTarget::Structure {
            return Err(target.invalid(
                EmailProperty::Type,
                "Multiparts can only be set with bodyStructure.",
            ));
        }
        if let Some(expected) = target.expected_type()
            && expected != media_type
        {
            return Err(target.invalid(
                EmailProperty::Type,
                format!("Expected one body part of type \"{expected}\""),
            ));
        }

        let contents = self.take_contents(target, is_multipart)?;
        let is_related = target == BodyTarget::Attachments && self.is_related(&media_type);
        if is_multipart {
            self.headers
                .push(("Content-Type".into(), ContentType::new(media_type).into()));
        } else {
            let is_value = matches!(contents, PartContents::Value(_));
            self.add_content_headers(target, media_type, is_value)?;
        }

        #[cfg(stalwart_tests)]
        self.headers.sort_unstable();

        Ok(ParsedPart {
            headers: self.headers,
            contents,
            is_related,
        })
    }

    fn set(
        &mut self,
        target: BodyTarget,
        property: EmailProperty,
        value: EmailObject<'x>,
    ) -> Result<(), EmailError> {
        match (property, value) {
            (EmailProperty::Type, Value::Str(value)) => {
                self.content_type = Some(value.into_owned());
            }
            (EmailProperty::PartId, Value::Str(value)) => {
                self.part_id = Some(value.into_owned());
            }
            (EmailProperty::BlobId, Value::Element(EmailValue::BlobId(value))) => {
                self.blob_id = Some(MaybeInvalid::Value(*value));
            }
            (EmailProperty::BlobId, Value::Str(value)) if value.is_jmap_id() => {
                self.blob_id = Some(MaybeInvalid::Invalid(value.into_owned()));
            }
            (EmailProperty::Disposition, Value::Str(value)) => {
                self.disposition = Some(value.into_owned());
            }
            (EmailProperty::Name, Value::Str(value)) => self.name = Some(value.into_owned()),
            (EmailProperty::Charset, Value::Str(value)) => {
                self.charset = Some(value.into_owned());
            }
            (EmailProperty::Language, Value::Array(values)) => {
                self.has_language = true;
                let mut languages = String::with_capacity(64);
                for language in values.into_iter().filter_map(|value| value.into_string()) {
                    if !languages.is_empty() {
                        languages.push_str(", ");
                    }
                    languages.push_str(&language);
                }
                self.headers
                    .push(("Content-Language".into(), Text::new(languages).into()));
            }
            (EmailProperty::Cid, Value::Str(value)) => {
                self.has_cid = true;
                self.headers
                    .push(("Content-ID".into(), MessageId::new(value).into()));
            }
            (EmailProperty::Location, Value::Str(value)) => {
                self.has_location = true;
                self.headers
                    .push(("Content-Location".into(), Text::new(value).into()));
            }
            (EmailProperty::Header(header), _) if !header.is_valid_name() => {
                return Err(target.invalid(EmailProperty::Header(header), INVALID_HEADER));
            }
            (EmailProperty::Header(header), Value::Str(value)) => {
                if let Err(reason) = self.raw.push_raw(&mut self.headers, &header, value) {
                    return Err(target.invalid(EmailProperty::Header(header), reason));
                }
            }
            (EmailProperty::Header(header), Value::Array(values)) => {
                for value in values.into_iter().filter_map(|value| value.into_string()) {
                    if let Err(reason) = self.raw.push_raw(&mut self.headers, &header, value) {
                        return Err(target.invalid(EmailProperty::Header(header), reason));
                    }
                }
            }
            (EmailProperty::Headers, _) => {
                return Err(target.invalid(
                    EmailProperty::Headers,
                    "Headers have to be set individually.",
                ));
            }
            (EmailProperty::Size, _) => self.has_size = true,
            (EmailProperty::SubParts, Value::Array(values)) => self.subparts = Some(values),
            (_, Value::Null) => {}
            (property, _) => return Err(target.invalid(property, "Cannot set property.")),
        }
        Ok(())
    }

    fn check_raw_fields(&mut self, target: BodyTarget) -> Result<(), EmailError> {
        for (field, is_set) in [
            (
                ContentField::Type,
                self.content_type.is_some()
                    || self.charset.is_some()
                    || (self.name.is_some() && self.disposition.is_none()),
            ),
            (ContentField::Disposition, self.disposition.is_some()),
            (ContentField::Id, self.has_cid),
            (ContentField::Location, self.has_location),
            (ContentField::Language, self.has_language),
        ] {
            self.raw.set_typed(field, is_set);
        }
        if let Some(header) = self.raw.conflict() {
            return Err(target.invalid(
                header.clone(),
                "Header field is also set through a body part property.",
            ));
        }
        if let Some(header) = self.raw.property(ContentField::Type)
            && (self.part_id.is_some()
                || self
                    .raw
                    .media_type
                    .as_deref()
                    .is_some_and(|value| value.starts_with("multipart/")))
        {
            return Err(target.invalid(
                header.clone(),
                concat!(
                    "Content-Type can only be set through \"type\" on multipart ",
                    "or \"partId\" body parts."
                ),
            ));
        }
        Ok(())
    }

    fn take_contents(
        &mut self,
        target: BodyTarget,
        is_multipart: bool,
    ) -> Result<PartContents<'x>, EmailError> {
        match (self.blob_id.take(), self.part_id.take()) {
            (None, None) if is_multipart => Ok(PartContents::Multipart(self.subparts.take())),
            (None, None) => Err(SetError::invalid_properties()
                .with_description("Expected a \"partId\" or \"blobId\" field in body part.")),
            (Some(blob_id), None) if !is_multipart => Ok(PartContents::Blob(blob_id)),
            (None, Some(_)) if !is_multipart && self.has_size => Err(target.invalid(
                EmailProperty::Size,
                "Cannot specify \"size\" when providing a \"partId\".",
            )),
            (None, Some(part_id)) if !is_multipart => Ok(PartContents::Value(part_id)),
            _ => Err(SetError::invalid_properties()
                .with_properties([
                    (target.property(), EmailProperty::BlobId),
                    (target.property(), EmailProperty::PartId),
                ])
                .with_description(if is_multipart {
                    "Cannot specify \"partId\" or \"blobId\" in multipart body parts."
                } else {
                    "Cannot specify both \"partId\" and \"blobId\"."
                })),
        }
    }

    fn is_related(&self, media_type: &str) -> bool {
        (self.has_cid || self.raw.has_raw(ContentField::Id))
            && self
                .disposition
                .as_deref()
                .or(self.raw.disposition.as_deref())
                .is_none_or(|disposition| !disposition.eq_ignore_ascii_case("attachment"))
            && media_type.split_once('/').is_some_and(|(top_level, _)| {
                hashify::set_ignore_case!(top_level.as_bytes(), "image", "audio", "video")
            })
    }

    fn add_content_headers(
        &mut self,
        target: BodyTarget,
        media_type: String,
        is_value: bool,
    ) -> Result<(), EmailError> {
        let is_text = media_type
            .as_bytes()
            .get(..5)
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case(b"text/"));
        let mut content_type = ContentType::new(media_type);
        match self.charset.take() {
            Some(_) if is_value => {
                return Err(target.invalid(
                    EmailProperty::Charset,
                    "Cannot specify a character set when providing a \"partId\".",
                ));
            }
            Some(charset) => content_type = content_type.attribute("charset", charset),
            None if is_value && is_text => {
                content_type = content_type.attribute("charset", "utf-8");
            }
            None => {}
        }
        match (self.disposition.take(), self.name.take()) {
            (Some(disposition), filename) => {
                let mut disposition = ContentType::new(disposition);
                if let Some(filename) = filename {
                    disposition = disposition.attribute("filename", filename);
                }
                self.headers
                    .push(("Content-Disposition".into(), disposition.into()));
            }
            (None, Some(filename)) => content_type = content_type.attribute("name", filename),
            (None, None) => {}
        }
        if !self.raw.has_raw(ContentField::Type) {
            self.headers
                .push(("Content-Type".into(), content_type.into()));
        }
        Ok(())
    }
}

impl JmapIdSyntax for str {
    fn is_jmap_id(&self) -> bool {
        (1..=255).contains(&self.len())
            && self
                .bytes()
                .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, b'-' | b'_'))
    }
}
