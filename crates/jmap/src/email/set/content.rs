/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use jmap_proto::object::email::{EmailProperty, HeaderProperty};
use mail_builder::headers::{HeaderType, raw::Raw};
use mail_parser::HeaderForm;
use std::borrow::Cow;

#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub(super) enum ContentField {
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

    pub fn is_content(name: &str) -> bool {
        name.as_bytes()
            .get(..8)
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case(b"content-"))
    }
}

#[derive(Default)]
pub(super) struct ContentFields {
    raw: u8,
    typed: u8,
    properties: Vec<(ContentField, EmailProperty)>,
    pub media_type: Option<String>,
    pub disposition: Option<String>,
}

impl ContentFields {
    pub fn push_raw<'x>(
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
                let parsed = HeaderForm::ContentType.parse(value.as_bytes());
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
                let parsed = HeaderForm::ContentType.parse(value.as_bytes());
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

    pub fn set_typed(&mut self, field: ContentField, is_set: bool) {
        if is_set {
            self.typed |= field as u8;
        }
    }

    pub fn has_raw(&self, field: ContentField) -> bool {
        self.raw & field as u8 != 0
    }

    pub fn conflict(&self) -> Option<&EmailProperty> {
        let conflicts = self.raw & self.typed;
        self.properties
            .iter()
            .find(|(field, _)| conflicts & *field as u8 != 0)
            .map(|(_, property)| property)
    }

    pub fn property(&self, field: ContentField) -> Option<&EmailProperty> {
        self.properties
            .iter()
            .find(|(current, _)| *current == field)
            .map(|(_, property)| property)
    }
}
