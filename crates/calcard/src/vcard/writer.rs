/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::{VCardValueType, VCardVersion};
use crate::common::{
    PartialDateTime,
    format::{AsciiPush, BufferedWrite},
};
use std::fmt::{self, Display, Write};

pub(crate) const DATE_BUFFER: usize = 48;

impl VCardVersion {
    pub(crate) fn begin_and_version(self) -> &'static str {
        match self {
            VCardVersion::V2_0 => "BEGIN:VCARD\r\nVERSION:2.0\r\n",
            VCardVersion::V2_1 => "BEGIN:VCARD\r\nVERSION:2.1\r\n",
            VCardVersion::V3_0 => "BEGIN:VCARD\r\nVERSION:3.0\r\n",
            VCardVersion::V4_0 => "BEGIN:VCARD\r\nVERSION:4.0\r\n",
        }
    }
}

macro_rules! card_writer {
    () => {
        impl Display for Card {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                self.write_to(f, self.version().unwrap_or_default())
            }
        }

        impl Card {
            pub fn write_to(&self, out: &mut impl Write, version: VCardVersion) -> fmt::Result {
                out.write_buffered::<DOCUMENT_BUFFER>(|buf| {
                    self.write_entries(&mut FoldingWriter::new(buf), version)
                })
            }

            fn write_entries<W: Write + AsciiPush + ?Sized>(
                &self,
                out: &mut FoldingWriter<'_, W>,
                version: VCardVersion,
            ) -> fmt::Result {
                out.write_raw(version.begin_and_version())?;
                for entry in self.entries.iter() {
                    if !matches!(
                        entry.name,
                        Property::Begin | Property::End | Property::Version
                    ) {
                        entry.write_line(out, true, version)?;
                    }
                }
                out.write_raw("END:VCARD\r\n")
            }
        }

        impl Entry {
            pub fn write_with_version(
                &self,
                out: &mut impl Write,
                version: VCardVersion,
            ) -> fmt::Result {
                self.write_with_value(out, true, version)
            }

            pub fn write_with_value(
                &self,
                out: &mut impl Write,
                with_value: bool,
                version: VCardVersion,
            ) -> fmt::Result {
                out.write_buffered::<ENTRY_BUFFER>(|buf| {
                    self.write_line(&mut FoldingWriter::new(buf), with_value, version)
                })
            }

            pub(crate) fn write_line<W: Write + AsciiPush + ?Sized>(
                &self,
                out: &mut FoldingWriter<'_, W>,
                with_value: bool,
                version: VCardVersion,
            ) -> fmt::Result {
                let is_v4 = matches!(version, VCardVersion::V4_0);
                let param_escapes = if is_v4 {
                    ParamEscapes::Caret
                } else {
                    ParamEscapes::Backslash
                };

                if let Some(group_name) = self.group.as_ref() {
                    out.write_undotted_name(group_name)?;
                    out.write_atomic(".")?;
                }

                match &self.name {
                    Property::Other(name) if self.group.is_none() && name.contains('.') => {
                        out.write_escaped_undotted_name(name)?
                    }
                    Property::Other(name) if !is_plain_name(name) => {
                        out.write_escaped_name(name)?
                    }
                    name => out.write_atomic(name.as_str())?,
                }
                let mut types = None;
                let mut last_param: Option<&ParameterName> = None;
                let legacy_binary = if is_v4 {
                    None
                } else {
                    self.values.iter().find_map(|v| match v {
                        Value::Binary(data) => Some(data),
                        _ => None,
                    })
                };

                for param in self.params.iter() {
                    if !is_v4
                        && match param.name {
                            ParameterName::PropId | ParameterName::Jscomps => true,
                            ParameterName::Mediatype => legacy_binary.is_some(),
                            ParameterName::Value => {
                                legacy_binary.is_some()
                                    && matches!(
                                        &param.value,
                                        ParameterValue::ValueType(typ)
                                            if typ.to_native() == VCardValueType::Uri
                                    )
                            }
                            _ => false,
                        }
                    {
                        continue;
                    }

                    if last_param.is_some_and(|last_param| last_param == &param.name) {
                        out.write_atomic(",")?;
                    } else {
                        out.write_atomic(";")?;
                        match &param.name {
                            ParameterName::Other(name) if !is_plain_name(name) => {
                                out.write_escaped_name(name)?
                            }
                            name => out.write_atomic(name.as_str())?,
                        }
                        if !matches!(param.value, ParameterValue::Null) {
                            out.write_atomic("=")?;
                        }
                        last_param = Some(&param.name);
                    }

                    match &param.value {
                        ParameterValue::Text(v)
                            if param.name == ParameterName::Jsptr && !v.as_str().needs_quotes() =>
                        {
                            out.write_atomic("\"")?;
                            out.write_param_value(v, param_escapes)?;
                            out.write_atomic("\"")?;
                        }
                        ParameterValue::Text(v) => {
                            out.write_param_value(v, param_escapes)?;
                        }
                        ParameterValue::Integer(i) => {
                            out.push_u64(i.to_native().into())?;
                        }
                        ParameterValue::Timestamp(v) => {
                            Timestamp(v.to_native()).push_to(out)?;
                        }
                        ParameterValue::Bool(v) => {
                            out.write_atomic(if *v { "TRUE" } else { "FALSE" })?;
                        }
                        ParameterValue::ValueType(v) => {
                            if types.is_none() {
                                types = Some(v.to_native());
                            }
                            out.write_param_value(v.as_str(), param_escapes)?;
                        }
                        ParameterValue::Type(v) => {
                            out.write_param_value(v.as_str(), param_escapes)?;
                        }
                        ParameterValue::Calscale(v) => {
                            out.write_param_value(v.as_str(), param_escapes)?;
                        }
                        ParameterValue::Level(v) => {
                            out.write_param_value(v.as_str(), param_escapes)?;
                        }
                        ParameterValue::Phonetic(v) => {
                            out.write_param_value(v.as_str(), param_escapes)?;
                        }
                        ParameterValue::Jscomps(v) => {
                            out.write_atomic("\"")?;
                            out.write_jscomps(v)?;
                            out.write_atomic("\"")?;
                            last_param = None;
                        }
                        ParameterValue::Null => {
                            last_param = None;
                        }
                    }
                }

                let is_v21_base64 =
                    matches!(version, VCardVersion::V2_1) && legacy_binary.is_some();
                let max_values = if is_v4 {
                    usize::MAX
                } else {
                    self.name.legacy_max_values()
                };

                if !is_v4 {
                    if let Some(data) = legacy_binary {
                        out.write_atomic(if is_v21_base64 {
                            ";ENCODING=BASE64"
                        } else {
                            ";ENCODING=b"
                        })?;

                        if let Some(media_type) = data.content_type.as_deref()
                            && !self
                                .params
                                .iter()
                                .any(|param| param.name == ParameterName::Type)
                            && let Some(token) = legacy_media_type(self.name.as_str(), media_type)
                        {
                            out.write_atomic(";TYPE=")?;
                            out.write_atomic(&token)?;
                        }
                    }

                    if matches!(version, VCardVersion::V2_1)
                        && self.values.iter().take(max_values).any(|v| match v {
                            Value::Text(s) => !s.is_ascii(),
                            Value::Component(items) => items.iter().any(|s| !s.is_ascii()),
                            _ => false,
                        })
                    {
                        out.write_atomic(";CHARSET=UTF-8")?;
                    }
                }

                out.write_atomic(":")?;

                if with_value {
                    self.write_values(out, types, max_values, is_v4)?;
                }

                out.end_line()?;
                if is_v21_base64 {
                    out.end_line()?;
                }
                Ok(())
            }

            fn write_values<W: Write + AsciiPush + ?Sized>(
                &self,
                out: &mut FoldingWriter<'_, W>,
                types: Option<VCardValueType>,
                max_values: usize,
                is_v4: bool,
            ) -> fmt::Result {
                let (default_type, value_separator) = self.name.default_types();
                let default_type = default_type.unwrap_vcard();

                let is_text = matches!(types.unwrap_or(default_type), VCardValueType::Text);
                let (separator, escapes) = match value_separator {
                    ValueSeparator::SemicolonAndComma => (";", TextEscapes::Separators),
                    ValueSeparator::Comma if is_text => (",", TextEscapes::Separators),
                    ValueSeparator::Comma => (",", TextEscapes::Comma),
                    _ if is_text => (";", TextEscapes::Separators),
                    ValueSeparator::Semicolon => (";", TextEscapes::Semicolon),
                    _ => (";", TextEscapes::Plain),
                };

                let mut value_types = self.parameters(&VCardParameterName::Value);
                let mut types_read = 0;
                for (pos, value) in self.values.iter().take(max_values).enumerate() {
                    if pos > 0 {
                        out.write_atomic(separator)?;
                    }

                    match value {
                        Value::Text(v) => {
                            out.write_text(v, escapes)?;
                        }
                        Value::Component(v) => {
                            for (pos, item) in v.iter().enumerate() {
                                if pos > 0 {
                                    out.write_atomic(",")?;
                                }
                                out.write_text(item, TextEscapes::Separators)?;
                            }
                        }
                        Value::Integer(v) => {
                            out.push_i64(v.to_native())?;
                        }
                        Value::Float(v) => {
                            write!(out, "{v}")?;
                        }
                        Value::Boolean(v) => {
                            out.write_atomic(if *v { "TRUE" } else { "FALSE" })?;
                        }
                        Value::PartialDateTime(v) => {
                            let typ = if pos == 0 {
                                types
                            } else {
                                value_types
                                    .nth(pos - mem::replace(&mut types_read, pos + 1))
                                    .and_then(|v| v.as_value_type())
                                    .and_then(|v| v.iana().map(|typ| typ.to_native()))
                            }
                            .unwrap_or(default_type);
                            if is_v4 {
                                v.push_vcard(out, &typ)?;
                            } else {
                                v.push_legacy_vcard(out, &typ)?;
                            }
                        }
                        Value::Binary(v) if v.data.is_empty() => {}
                        Value::Binary(v) => {
                            if is_v4 {
                                let media_type = v.content_type.as_deref().unwrap_or_default();
                                out.write_str("data:")?;
                                out.write_uri(media_type)?;
                                if matches!(
                                    escapes,
                                    TextEscapes::Semicolon | TextEscapes::Separators
                                ) {
                                    out.write_atomic("\\;")?;
                                } else {
                                    out.write_str(";")?;
                                }
                                out.write_atomic("base64\\,")?;
                            }
                            out.write_base64(&v.data)?;
                        }
                        Value::Sex(v) => {
                            out.write_atomic(v.as_str())?;
                        }
                        Value::GramGender(v) => {
                            out.write_atomic(v.as_str())?;
                        }
                        Value::Kind(v) => {
                            out.write_atomic(v.as_str())?;
                        }
                    }
                }

                Ok(())
            }
        }
    };
}

mod live {
    use super::super::{
        VCard as Card, VCardEntry as Entry, VCardParameterName,
        VCardParameterName as ParameterName, VCardParameterValue as ParameterValue,
        VCardProperty as Property, VCardValue as Value, VCardValueType, VCardVersion,
        ValueSeparator, media_type::legacy_media_type,
    };
    use crate::common::{
        IanaString, Native,
        format::{AsciiPush, BufferedWrite},
        parser::Timestamp,
        writer::{
            DOCUMENT_BUFFER, ENTRY_BUFFER, FoldingWriter, LineWriter, NeedsQuotes, ParamEscapes,
            TextEscapes, is_plain_name,
        },
    };
    use std::{
        fmt::{self, Display, Write},
        mem,
    };

    card_writer!();
}

#[cfg(feature = "rkyv")]
mod archived {
    use super::super::{
        ArchivedJscomp, ArchivedVCard as Card, ArchivedVCardEntry as Entry,
        ArchivedVCardParameterName as ParameterName, ArchivedVCardParameterValue as ParameterValue,
        ArchivedVCardProperty as Property, ArchivedVCardValue as Value, ArchivedVCardValueType,
        VCardParameterName, VCardValueType, VCardVersion, ValueSeparator,
        media_type::legacy_media_type,
    };
    use crate::common::{
        ArchivedPartialDateTime, IanaString, PartialDateTime,
        format::{AsciiPush, BufferedWrite},
        parser::Timestamp,
        writer::{
            DOCUMENT_BUFFER, ENTRY_BUFFER, FoldingWriter, JscompRef, LineWriter, NeedsQuotes,
            ParamEscapes, TextEscapes, is_plain_name,
        },
    };
    use std::{
        fmt::{self, Display, Write},
        mem,
    };

    card_writer!();

    impl ArchivedPartialDateTime {
        pub fn format_as_vcard(
            &self,
            out: &mut impl Write,
            fmt: &ArchivedVCardValueType,
        ) -> fmt::Result {
            PartialDateTime::from(self).format_as_vcard(out, &fmt.to_native())
        }

        fn push_vcard(&self, buf: &mut impl AsciiPush, fmt: &VCardValueType) -> fmt::Result {
            PartialDateTime::from(self).push_vcard(buf, fmt)
        }

        fn push_legacy_vcard(&self, buf: &mut impl AsciiPush, fmt: &VCardValueType) -> fmt::Result {
            PartialDateTime::from(self).push_legacy_vcard(buf, fmt)
        }
    }

    impl<'x> From<&'x ArchivedJscomp> for JscompRef<'x> {
        fn from(jscomp: &'x ArchivedJscomp) -> Self {
            match jscomp {
                ArchivedJscomp::Entry { position, value } => JscompRef::Entry {
                    position: position.to_native(),
                    value: value.to_native(),
                },
                ArchivedJscomp::Separator(separator) => JscompRef::Separator(separator),
            }
        }
    }
}

impl PartialDateTime {
    pub fn format_as_vcard(&self, out: &mut impl Write, fmt: &VCardValueType) -> fmt::Result {
        out.write_buffered::<DATE_BUFFER>(|buf| self.push_vcard(buf, fmt))
    }

    pub(crate) fn push_vcard(&self, buf: &mut impl AsciiPush, fmt: &VCardValueType) -> fmt::Result {
        if matches!(fmt, VCardValueType::Timestamp) {
            buf.push_4_digits(self.year.unwrap_or_default())?;
            buf.push_2_digits(self.month.unwrap_or_default())?;
            buf.push_2_digits(self.day.unwrap_or_default())?;
            buf.push_byte(b'T')?;
            buf.push_2_digits(self.hour.unwrap_or_default())?;
            buf.push_2_digits(self.minute.unwrap_or_default())?;
            buf.push_2_digits(self.second.unwrap_or_default())?;
            return self.push_timestamp_zone(buf);
        }

        let missing_time = self.hour.is_none() && self.minute.is_none() && self.second.is_none();
        let missing_tz = self.tz_hour.is_none();

        if matches!(
            fmt,
            VCardValueType::Date | VCardValueType::DateAndOrTime | VCardValueType::DateTime
        ) {
            match (self.year, self.month, self.day) {
                (Some(year), Some(month), Some(day)) => {
                    buf.push_4_digits(year)?;
                    buf.push_2_digits(month)?;
                    buf.push_2_digits(day)?;
                }
                (Some(year), Some(month), None) => {
                    buf.push_4_digits(year)?;
                    if missing_time && missing_tz {
                        buf.push_byte(b'-')?;
                    }
                    buf.push_2_digits(month)?;
                }
                (None, Some(month), Some(day)) => {
                    buf.push_ascii(b"--")?;
                    buf.push_2_digits(month)?;
                    buf.push_2_digits(day)?;
                }
                (None, None, Some(day)) => {
                    buf.push_ascii(b"---")?;
                    buf.push_2_digits(day)?;
                }
                (Some(year), None, None) => {
                    buf.push_4_digits(year)?;
                }
                (None, Some(month), None) => {
                    buf.push_ascii(b"--")?;
                    buf.push_2_digits(month)?;
                }
                _ => {}
            }
        }

        if matches!(
            fmt,
            VCardValueType::DateAndOrTime | VCardValueType::DateTime | VCardValueType::Time
        ) && !missing_time
        {
            if matches!(
                fmt,
                VCardValueType::DateAndOrTime | VCardValueType::DateTime
            ) {
                buf.push_byte(b'T')?;
            }
            let mut last_is_some = false;
            for value in [self.hour, self.minute, self.second] {
                if let Some(value) = value {
                    buf.push_2_digits(value)?;
                    last_is_some = true;
                } else if !last_is_some {
                    buf.push_byte(b'-')?;
                }
            }
        }

        if matches!(
            fmt,
            VCardValueType::DateAndOrTime
                | VCardValueType::DateTime
                | VCardValueType::Time
                | VCardValueType::UtcOffset
        ) {
            match (self.tz_hour, self.tz_minute) {
                (Some(0), Some(0) | None) => {
                    buf.push_byte(b'Z')?;
                }
                (Some(hour), Some(minute)) => {
                    buf.push_byte(if self.tz_minus { b'-' } else { b'+' })?;
                    buf.push_2_digits(hour)?;
                    buf.push_2_digits(minute)?;
                }
                (Some(hour), None) => {
                    buf.push_byte(if self.tz_minus { b'-' } else { b'+' })?;
                    buf.push_2_digits(hour)?;
                }
                _ => {}
            }
        }

        Ok(())
    }

    pub(crate) fn push_legacy_vcard(
        &self,
        buf: &mut impl AsciiPush,
        fmt: &VCardValueType,
    ) -> fmt::Result {
        if matches!(fmt, VCardValueType::Timestamp) {
            buf.push_4_digits(self.year.unwrap_or_default())?;
            buf.push_2_digits(self.month.unwrap_or_default())?;
            buf.push_2_digits(self.day.unwrap_or_default())?;

            if self.hour.is_some() {
                buf.push_byte(b'T')?;
                buf.push_2_digits(self.hour.unwrap_or_default())?;
                buf.push_2_digits(self.minute.unwrap_or_default())?;
                buf.push_2_digits(self.second.unwrap_or_default())?;
            }

            return self.push_timestamp_zone(buf);
        }

        let missing_time = self.hour.is_none() && self.minute.is_none() && self.second.is_none();

        if matches!(
            fmt,
            VCardValueType::Date | VCardValueType::DateAndOrTime | VCardValueType::DateTime
        ) {
            match (self.year, self.month, self.day) {
                (Some(year), Some(month), Some(day)) => {
                    buf.push_4_digits(year)?;
                    buf.push_byte(b'-')?;
                    buf.push_2_digits(month)?;
                    buf.push_byte(b'-')?;
                    buf.push_2_digits(day)?;
                }
                (Some(year), Some(month), None) => {
                    buf.push_4_digits(year)?;
                    buf.push_byte(b'-')?;
                    buf.push_2_digits(month)?;
                }
                (None, Some(month), Some(day)) => {
                    buf.push_ascii(b"--")?;
                    buf.push_2_digits(month)?;
                    buf.push_byte(b'-')?;
                    buf.push_2_digits(day)?;
                }
                (None, None, Some(day)) => {
                    buf.push_ascii(b"---")?;
                    buf.push_2_digits(day)?;
                }
                (Some(year), None, None) => {
                    buf.push_4_digits(year)?;
                }
                (None, Some(month), None) => {
                    buf.push_ascii(b"--")?;
                    buf.push_2_digits(month)?;
                }
                _ => {}
            }
        }

        if matches!(
            fmt,
            VCardValueType::DateAndOrTime | VCardValueType::DateTime | VCardValueType::Time
        ) && !missing_time
        {
            if matches!(
                fmt,
                VCardValueType::DateAndOrTime | VCardValueType::DateTime
            ) {
                buf.push_byte(b'T')?;
            }
            let mut last_is_some = false;
            for value in [self.hour, self.minute, self.second] {
                if let Some(value) = value {
                    if last_is_some {
                        buf.push_byte(b':')?;
                    }
                    buf.push_2_digits(value)?;
                    last_is_some = true;
                } else if !last_is_some {
                    buf.push_byte(b'-')?;
                }
            }
        }

        if matches!(
            fmt,
            VCardValueType::DateAndOrTime
                | VCardValueType::DateTime
                | VCardValueType::Time
                | VCardValueType::UtcOffset
        ) {
            match (self.tz_hour, self.tz_minute) {
                (Some(0), Some(0) | None) => {
                    buf.push_byte(b'Z')?;
                }
                (Some(hour), Some(minute)) => {
                    buf.push_byte(if self.tz_minus { b'-' } else { b'+' })?;
                    buf.push_2_digits(hour)?;
                    buf.push_byte(b':')?;
                    buf.push_2_digits(minute)?;
                }
                (Some(hour), None) => {
                    buf.push_byte(if self.tz_minus { b'-' } else { b'+' })?;
                    buf.push_2_digits(hour)?;
                }
                _ => {}
            }
        }

        Ok(())
    }

    fn push_timestamp_zone(&self, buf: &mut impl AsciiPush) -> fmt::Result {
        if let Some(tz_hour) = self.tz_hour {
            let tz_minute = self.tz_minute.unwrap_or_default();
            if tz_hour == 0 && tz_minute == 0 {
                buf.push_byte(b'Z')?;
            } else {
                buf.push_byte(if self.tz_minus { b'-' } else { b'+' })?;
                buf.push_2_digits(tz_hour)?;

                if let Some(tz_minute) = self.tz_minute {
                    buf.push_2_digits(tz_minute)?;
                }
            }
        }
        Ok(())
    }
}

impl Display for VCardVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            VCardVersion::V2_0 => "2.0",
            VCardVersion::V2_1 => "2.1",
            VCardVersion::V3_0 => "3.0",
            VCardVersion::V4_0 => "4.0",
        })
    }
}

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../../stalwart-tests/unit/calcard/src/vcard/writer/tests.rs"]
mod tests;
