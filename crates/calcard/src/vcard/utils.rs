/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::{VCard, VCardEntry, VCardParameterName, VCardValue};
use crate::{
    common::{CalendarScale, Data, IanaString, IanaType, PartialDateTime, writer::LineWriter},
    vcard::{
        Jscomp, VCardLevel, VCardParameter, VCardParameterValue, VCardPhonetic, VCardType,
        VCardValueType, media_type::media_type_from_legacy,
    },
};
use encodify::base64;
use std::borrow::Cow;

impl VCard {
    pub fn size(&self) -> usize {
        self.entries.iter().map(|e| e.size()).sum()
    }
}

impl VCardEntry {
    pub fn language(&self) -> Option<&str> {
        self.parameters(&VCardParameterName::Language)
            .find_map(|v| v.as_text())
    }

    pub fn alt_id(&self) -> Option<&str> {
        self.parameters(&VCardParameterName::Altid)
            .find_map(|v| v.as_text())
    }

    pub fn prop_id(&self) -> Option<&str> {
        self.parameters(&VCardParameterName::PropId)
            .find_map(|v| v.as_text())
    }

    pub fn size(&self) -> usize {
        self.group.as_ref().map_or(0, |g| g.len())
            + self.name.as_str().len()
            + self.params.iter().map(|p| p.size()).sum::<usize>()
            + self.values.iter().map(|v| v.size()).sum::<usize>()
    }

    pub(crate) fn normalize_legacy_media_type(&mut self) {
        if self
            .values
            .iter()
            .any(|value| matches!(value, VCardValue::Binary(data) if data.content_type.is_none()))
        {
            let property = self.name.as_str();
            let media_type =
                self.params
                    .iter()
                    .find_map(|param| match (&param.name, &param.value) {
                        (VCardParameterName::Mediatype, VCardParameterValue::Text(text)) => {
                            Some(Cow::Owned(text.to_ascii_lowercase()))
                        }
                        (VCardParameterName::Type, VCardParameterValue::Text(text)) => {
                            media_type_from_legacy(property, text)
                        }
                        _ => None,
                    });

            if let Some(media_type) = media_type {
                for value in &mut self.values {
                    if let VCardValue::Binary(data) = value
                        && data.content_type.is_none()
                    {
                        data.content_type = Some(media_type.to_string());
                    }
                }
            }
        }
    }
}

impl VCardValue {
    pub fn into_text(self) -> Option<Cow<'static, str>> {
        match self {
            VCardValue::Text(s) => Some(Cow::Owned(s)),
            VCardValue::Sex(v) => Some(Cow::Borrowed(v.as_str())),
            VCardValue::GramGender(v) => Some(Cow::Borrowed(v.as_str())),
            VCardValue::Kind(v) => Some(Cow::Borrowed(v.as_str())),
            VCardValue::Component(v) => Some(Cow::Owned(v.join(","))),
            VCardValue::Integer(_)
            | VCardValue::Float(_)
            | VCardValue::Boolean(_)
            | VCardValue::PartialDateTime(_)
            | VCardValue::Binary(_) => None,
        }
    }

    pub fn size(&self) -> usize {
        match self {
            VCardValue::Text(v) => v.len(),
            VCardValue::Sex(v) => v.as_str().len(),
            VCardValue::GramGender(v) => v.as_str().len(),
            VCardValue::Kind(v) => v.as_str().len(),
            VCardValue::Component(v) => v.iter().map(|s| s.len()).sum::<usize>(),
            VCardValue::Integer(_) => std::mem::size_of::<i64>(),
            VCardValue::Float(_) => std::mem::size_of::<f64>(),
            VCardValue::Boolean(_) => std::mem::size_of::<bool>(),
            VCardValue::PartialDateTime(_) => std::mem::size_of::<PartialDateTime>(),
            VCardValue::Binary(d) => {
                d.content_type.as_ref().map_or(0, |ct| ct.len()) + d.data.len()
            }
        }
    }
}

impl Data {
    pub fn to_unwrapped_string(&self) -> String {
        const SCHEME: &str = "data:";
        const BASE64_MARKER: &str = ";base64,";
        let media_type = self.content_type.as_deref().unwrap_or_default();
        let mut out = String::with_capacity(
            SCHEME.len()
                + media_type.len()
                + BASE64_MARKER.len()
                + base64::STANDARD.encoded_len(self.data.len()),
        );
        out.push_str(SCHEME);
        out.push_str(media_type);
        out.push_str(BASE64_MARKER);
        base64::STANDARD.encode_append(&self.data, &mut out);
        out
    }
}

impl VCardParameterValue {
    pub fn into_text(self) -> Cow<'static, str> {
        match self {
            VCardParameterValue::Text(s) => Cow::Owned(s),
            VCardParameterValue::ValueType(v) => Cow::Borrowed(v.as_str()),
            VCardParameterValue::Type(v) => Cow::Borrowed(v.as_str()),
            VCardParameterValue::Calscale(v) => Cow::Borrowed(v.as_str()),
            VCardParameterValue::Level(v) => Cow::Borrowed(v.as_str()),
            VCardParameterValue::Phonetic(v) => Cow::Borrowed(v.as_str()),
            VCardParameterValue::Jscomps(v) => {
                let mut jscomps = String::new();
                let _ = jscomps.write_jscomps(&v);
                Cow::Owned(jscomps)
            }
            VCardParameterValue::Integer(i) => Cow::Owned(i.to_string()),
            VCardParameterValue::Timestamp(t) => Cow::Owned(t.to_string()),
            VCardParameterValue::Bool(b) => Cow::Borrowed(if b { "true" } else { "false" }),
            VCardParameterValue::Null => Cow::Borrowed(""),
        }
    }

    pub fn into_phonetic(self) -> Option<IanaType<VCardPhonetic, String>> {
        match self {
            VCardParameterValue::Phonetic(v) => Some(IanaType::Iana(v)),
            VCardParameterValue::Text(v) => Some(IanaType::Other(v)),
            _ => None,
        }
    }

    pub fn into_calscale(self) -> Option<IanaType<CalendarScale, String>> {
        match self {
            VCardParameterValue::Calscale(v) => Some(IanaType::Iana(v)),
            VCardParameterValue::Text(v) => Some(IanaType::Other(v)),
            _ => None,
        }
    }

    pub fn into_level(self) -> Option<IanaType<VCardLevel, String>> {
        match self {
            VCardParameterValue::Level(v) => Some(IanaType::Iana(v)),
            VCardParameterValue::Text(v) => Some(IanaType::Other(v)),
            _ => None,
        }
    }

    pub fn into_type(self) -> Option<IanaType<VCardType, String>> {
        match self {
            VCardParameterValue::Type(v) => Some(IanaType::Iana(v)),
            VCardParameterValue::Text(v) => Some(IanaType::Other(v)),
            _ => None,
        }
    }

    pub fn into_value_type(self) -> Option<IanaType<VCardValueType, String>> {
        match self {
            VCardParameterValue::ValueType(v) => Some(IanaType::Iana(v)),
            VCardParameterValue::Text(v) => Some(IanaType::Other(v)),
            _ => None,
        }
    }

    pub fn into_timestamp(self) -> Option<IanaType<i64, String>> {
        match self {
            VCardParameterValue::Timestamp(t) => Some(IanaType::Iana(t)),
            VCardParameterValue::Text(v) => Some(IanaType::Other(v)),
            _ => None,
        }
    }

    pub fn into_jscomps(self) -> Option<Vec<Jscomp>> {
        match self {
            VCardParameterValue::Jscomps(v) => Some(v),
            _ => None,
        }
    }

    pub fn size(&self) -> usize {
        match self {
            VCardParameterValue::Text(v) => v.len(),
            VCardParameterValue::ValueType(v) => v.as_str().len(),
            VCardParameterValue::Type(v) => v.as_str().len(),
            VCardParameterValue::Calscale(v) => v.as_str().len(),
            VCardParameterValue::Level(v) => v.as_str().len(),
            VCardParameterValue::Phonetic(v) => v.as_str().len(),
            VCardParameterValue::Jscomps(v) => v.iter().map(|j| j.size()).sum::<usize>(),
            VCardParameterValue::Integer(_) => std::mem::size_of::<u32>(),
            VCardParameterValue::Timestamp(_) => std::mem::size_of::<i64>(),
            VCardParameterValue::Bool(_) => std::mem::size_of::<bool>(),
            VCardParameterValue::Null => 0,
        }
    }
}

impl VCardParameter {
    pub fn size(&self) -> usize {
        self.name.as_str().len() + self.value.size()
    }
}

impl Jscomp {
    pub fn size(&self) -> usize {
        match self {
            Jscomp::Entry { .. } => std::mem::size_of::<Jscomp>(),
            Jscomp::Separator(value) => value.len(),
        }
    }
}
