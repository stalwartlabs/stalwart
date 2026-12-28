/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{
    common::{
        CalendarScale, Data, IanaString, IanaType, PartialDateTime,
        format::{AsciiPush, BufferedWrite},
        jsprop::text::IntoAsciiLowercase,
        writer::{LineWriter, TextEscapes},
    },
    icalendar::{
        ICalendarEntry, ICalendarParameterName, ICalendarParameterValue, ICalendarPeriod,
        ICalendarProperty, ICalendarRecurrenceRule, ICalendarValue, ICalendarValueType, Uri,
        ValueSeparator, writer::DATE_BUFFER,
    },
    jscalendar::{
        JSCalendarId,
        import::{EntryState, ICalendarParams, ImportedMap, ImportedValue},
    },
};
use encodify::base64;
use jmap_tools::{Key, Map, Value};
use smallvec::SmallVec;
use std::{
    borrow::Cow,
    fmt::{self, Write},
    mem,
};

const EXTENDED_DATE_TIME_LEN: usize = "2026-03-02T10:00:00Z".len();

struct JcalRule<I: JSCalendarId, B: JSCalendarId>(ImportedMap<I, B>);

trait JcalValues {
    fn into_unprocessed_text(self, separator: ValueSeparator) -> String;
}

impl EntryState {
    pub(super) fn into_jcal<I: JSCalendarId, B: JSCalendarId>(mut self) -> ImportedValue<I, B> {
        let mut value_type = None;
        let mut params = ICalendarParams::default();
        self.jcal_parameters(&mut params, &mut value_type);

        let ICalendarEntry { name, values, .. } = self.entry;
        let (_, separator) = name.default_types();
        let value_type = value_type.unwrap_or(IanaType::Iana(name.jcal_type()));

        let (type_name, value_type) = match value_type {
            IanaType::Iana(value_type) => (Cow::Borrowed(value_type.as_jcal_str()), value_type),
            IanaType::Other(value_type) => (
                Cow::Owned(value_type.to_ascii_lowercase()),
                ICalendarValueType::Text,
            ),
        };

        let is_structured = separator == ValueSeparator::Semicolon && values.len() > 1;
        let mut rest = None;
        let value = if value_type == ICalendarValueType::Unknown {
            Value::Str(values.into_unprocessed_text(separator).into())
        } else {
            let mut values = values
                .into_iter()
                .map(|value| value.into_jcal_value(value_type));
            if is_structured {
                Value::Array(values.collect())
            } else {
                let first = values.next().unwrap_or(Value::Str(Cow::Borrowed("")));
                rest = Some(values).filter(|values| values.len() > 0);
                first
            }
        };

        let mut property = vec![
            Value::Str(name.into_string().into_ascii_lowercase().into()),
            Value::Object(params.into_jscalendar_value().unwrap_or_default()),
            Value::Str(type_name),
            value,
        ];
        property.extend(rest.into_iter().flatten());

        Value::Array(property)
    }

    pub(super) fn jcal_parameters<I: JSCalendarId, B: JSCalendarId>(
        &mut self,
        params: &mut ICalendarParams<I, B>,
        value_type: &mut Option<IanaType<ICalendarValueType, String>>,
    ) {
        if self.entry.params.is_empty() {
            return;
        }
        let default_type = self.entry.name.jcal_type();

        for param in mem::take(&mut self.entry.params) {
            if matches!(param.name, ICalendarParameterName::Value) {
                if let Some(v) = param
                    .value
                    .into_value_type()
                    .filter(|v| !v.is_iana_and(|v| v == &default_type))
                {
                    *value_type = Some(v);
                }
            } else if let (ICalendarParameterName::Range, ICalendarParameterValue::Bool(true)) =
                (&param.name, &param.value)
            {
                params.push(param.name, Value::Str("THISANDFUTURE".into()));
            } else if let Some(value) = param.value.into_text() {
                params.push(param.name, Value::Str(value));
            }
        }
    }
}

impl JcalValues for SmallVec<ICalendarValue, 1> {
    fn into_unprocessed_text(mut self, separator: ValueSeparator) -> String {
        if let [ICalendarValue::Text(text)] = self.as_mut_slice()
            && TextEscapes::Separators.split_at_first(text).is_none()
        {
            return mem::take(text);
        }
        let separator = match separator {
            ValueSeparator::Comma => ",",
            ValueSeparator::Semicolon | ValueSeparator::None => ";",
        };
        let text_len = self
            .iter()
            .map(|value| value.as_text().map_or(0, str::len))
            .sum::<usize>();
        let mut out = String::with_capacity(text_len + text_len / 8 + self.len());
        for (pos, value) in self.into_iter().enumerate() {
            if pos > 0 {
                out.push_str(separator);
            }
            let _ = match value {
                ICalendarValue::Integer(value) => write!(out, "{value}"),
                ICalendarValue::Float(value) => write!(out, "{value}"),
                ICalendarValue::Boolean(value) => {
                    out.write_str(if value { "TRUE" } else { "FALSE" })
                }
                value => match value.into_jcal_value::<String, String>(ICalendarValueType::Unknown)
                {
                    Value::Str(text) => out.write_text(&text, TextEscapes::Separators),
                    _ => Ok(()),
                },
            };
        }
        out
    }
}

impl ICalendarValue {
    fn into_jcal_value<I: JSCalendarId, B: JSCalendarId>(
        self,
        value_type: ICalendarValueType,
    ) -> ImportedValue<I, B> {
        match self {
            ICalendarValue::Text(v) => Value::Str(v.into()),
            ICalendarValue::Integer(v) => Value::Number(v.into()),
            ICalendarValue::Float(v) => Value::Number(v.into()),
            ICalendarValue::Boolean(v) => Value::Bool(v),
            ICalendarValue::PartialDateTime(v) => Value::Str(v.to_jcal(value_type).into()),
            ICalendarValue::Binary(v) if value_type == ICalendarValueType::Binary => {
                let mut out = String::with_capacity(base64::STANDARD.encoded_len(v.len()));
                base64::STANDARD.encode_append(&v, &mut out);
                Value::Str(out.into())
            }
            ICalendarValue::Binary(v) => Value::Str(
                Uri::Data(Box::new(Data {
                    content_type: None,
                    data: v,
                }))
                .into_unwrapped_string()
                .into(),
            ),
            ICalendarValue::Uri(v) => Value::Str(v.into_unwrapped_string().into()),
            ICalendarValue::Duration(v) => Value::Str(v.to_string().into()),
            ICalendarValue::RecurrenceRule(v) if value_type == ICalendarValueType::Recur => {
                Value::Object(v.into_jcal_object())
            }
            ICalendarValue::RecurrenceRule(v) => Value::Str(v.to_string().into()),
            ICalendarValue::Period(v) if value_type == ICalendarValueType::Period => {
                Value::Array(v.to_jcal().map(|part| Value::Str(part.into())).into())
            }
            ICalendarValue::Period(v) => Value::Str(v.to_string().into()),
            ICalendarValue::CalendarScale(v) => Value::Str(v.as_str().into()),
            ICalendarValue::Method(v) => Value::Str(v.as_str().into()),
            ICalendarValue::Classification(v) => Value::Str(v.as_str().into()),
            ICalendarValue::Status(v) => Value::Str(v.as_str().into()),
            ICalendarValue::Transparency(v) => Value::Str(v.as_str().into()),
            ICalendarValue::Action(v) => Value::Str(v.as_str().into()),
            ICalendarValue::BusyType(v) => Value::Str(v.as_str().into()),
            ICalendarValue::ParticipantType(v) => Value::Str(v.as_str().into()),
            ICalendarValue::ResourceType(v) => Value::Str(v.as_str().into()),
            ICalendarValue::Proximity(v) => Value::Str(v.as_str().into()),
        }
    }
}

impl ICalendarProperty {
    pub(in crate::jscalendar) fn jcal_type(&self) -> ICalendarValueType {
        match self {
            ICalendarProperty::Attendee
            | ICalendarProperty::Organizer
            | ICalendarProperty::CalendarAddress => ICalendarValueType::CalAddress,
            ICalendarProperty::Other(_) => ICalendarValueType::Unknown,
            name => name.default_types().0.unwrap_ical(),
        }
    }
}

impl ICalendarValueType {
    fn as_jcal_str(&self) -> &'static str {
        match self {
            ICalendarValueType::Binary => "binary",
            ICalendarValueType::Boolean => "boolean",
            ICalendarValueType::CalAddress => "cal-address",
            ICalendarValueType::Date => "date",
            ICalendarValueType::DateTime => "date-time",
            ICalendarValueType::Duration => "duration",
            ICalendarValueType::Float => "float",
            ICalendarValueType::Integer => "integer",
            ICalendarValueType::Period => "period",
            ICalendarValueType::Recur => "recur",
            ICalendarValueType::Text => "text",
            ICalendarValueType::Time => "time",
            ICalendarValueType::Unknown => "unknown",
            ICalendarValueType::Uri => "uri",
            ICalendarValueType::UtcOffset => "utc-offset",
            ICalendarValueType::XmlReference => "xml-reference",
            ICalendarValueType::Uid => "uid",
        }
    }
}

impl PartialDateTime {
    fn to_jcal(&self, value_type: ICalendarValueType) -> String {
        let value_type = match value_type {
            ICalendarValueType::Date
            | ICalendarValueType::DateTime
            | ICalendarValueType::Time
            | ICalendarValueType::UtcOffset => value_type,
            _ => match (self.has_date(), self.has_time()) {
                (true, true) => ICalendarValueType::DateTime,
                (true, false) => ICalendarValueType::Date,
                (false, true) => ICalendarValueType::Time,
                (false, false) => ICalendarValueType::UtcOffset,
            },
        };
        let mut out = String::with_capacity(EXTENDED_DATE_TIME_LEN);
        let _ = out.write_buffered::<DATE_BUFFER>(|buf| self.push_jcal(buf, value_type));
        out
    }

    fn to_ical_text(&self) -> String {
        let mut out = String::with_capacity(EXTENDED_DATE_TIME_LEN);
        let _ = self.format_as_ical(
            &mut out,
            if self.has_time() {
                &ICalendarValueType::DateTime
            } else {
                &ICalendarValueType::Date
            },
        );
        out
    }

    fn push_jcal(&self, out: &mut impl AsciiPush, value_type: ICalendarValueType) -> fmt::Result {
        if matches!(
            value_type,
            ICalendarValueType::Date | ICalendarValueType::DateTime
        ) {
            out.push_4_digits(self.year.unwrap_or_default())?;
            out.push_byte(b'-')?;
            out.push_2_digits(self.month.unwrap_or_default())?;
            out.push_byte(b'-')?;
            out.push_2_digits(self.day.unwrap_or_default())?;
        }
        if value_type == ICalendarValueType::DateTime {
            out.push_byte(b'T')?;
        }
        if matches!(
            value_type,
            ICalendarValueType::DateTime | ICalendarValueType::Time
        ) {
            out.push_2_digits(self.hour.unwrap_or_default())?;
            out.push_byte(b':')?;
            out.push_2_digits(self.minute.unwrap_or_default())?;
            out.push_byte(b':')?;
            out.push_2_digits(self.second.unwrap_or_default())?;
            if (self.tz_hour, self.tz_minute) == (Some(0), Some(0)) {
                out.push_byte(b'Z')?;
            }
        }
        if value_type == ICalendarValueType::UtcOffset {
            out.push_byte(if self.tz_minus { b'-' } else { b'+' })?;
            out.push_2_digits(self.tz_hour.unwrap_or_default())?;
            out.push_byte(b':')?;
            out.push_2_digits(self.tz_minute.unwrap_or_default())?;
        }
        Ok(())
    }
}

impl ICalendarPeriod {
    fn to_jcal(&self) -> [String; 2] {
        match self {
            ICalendarPeriod::Range { start, end } => {
                [start, end].map(|date| date.to_jcal(ICalendarValueType::DateTime))
            }
            ICalendarPeriod::Duration { start, duration } => [
                start.to_jcal(ICalendarValueType::DateTime),
                duration.to_string(),
            ],
        }
    }
}

impl ICalendarRecurrenceRule {
    fn into_jcal_object<I: JSCalendarId, B: JSCalendarId>(self) -> ImportedMap<I, B> {
        let mut rule = JcalRule(Map::from(Vec::with_capacity(4)));
        rule.set("freq", Value::Str(self.freq.as_str().into()));
        if let Some(until) = self.until {
            rule.set(
                "until",
                Value::Str(
                    if until.to_date_time().is_some() {
                        until.to_jcal(ICalendarValueType::Unknown)
                    } else {
                        until.to_ical_text()
                    }
                    .into(),
                ),
            );
        }
        if let Some(count) = self.count.filter(|count| *count > 0) {
            rule.set("count", Value::Number(count.into()));
        }
        if let Some(interval) = self.interval {
            rule.set("interval", Value::Number(u64::from(interval).into()));
        }
        rule.set_list("bysecond", self.bysecond, |v| {
            Value::Number(i64::from(v).into())
        });
        rule.set_list("byminute", self.byminute, |v| {
            Value::Number(i64::from(v).into())
        });
        rule.set_list("byhour", self.byhour, |v| {
            Value::Number(i64::from(v).into())
        });
        rule.set_list("byday", self.byday, |v| {
            Value::Str(if v.ordwk.is_some() {
                v.to_string().into()
            } else {
                v.weekday.as_str().into()
            })
        });
        rule.set_list("bymonthday", self.bymonthday, |v| {
            Value::Number(i64::from(v).into())
        });
        rule.set_list("byyearday", self.byyearday, |v| {
            Value::Number(i64::from(v).into())
        });
        rule.set_list("byweekno", self.byweekno, |v| {
            Value::Number(i64::from(v).into())
        });
        rule.set_list("bymonth", self.bymonth, |v| {
            if v.is_leap() {
                Value::Str(v.to_string().into())
            } else {
                Value::Number(u64::from(v.month()).into())
            }
        });
        rule.set_list("bysetpos", self.bysetpos, |v| Value::Number(v.into()));
        if let Some(wkst) = self.wkst {
            rule.set("wkst", Value::Str(wkst.as_str().into()));
        }
        if let Some(rscale) = self
            .rscale
            .or(self.skip.is_some().then_some(CalendarScale::Gregorian))
        {
            rule.set("rscale", Value::Str(rscale.as_str().into()));
        }
        if let Some(skip) = self.skip {
            rule.set("skip", Value::Str(skip.as_str().into()));
        }
        rule.0
    }
}

impl<I: JSCalendarId, B: JSCalendarId> JcalRule<I, B> {
    fn set(&mut self, part: &'static str, value: ImportedValue<I, B>) {
        self.0.insert_unchecked(Key::Borrowed(part), value);
    }

    fn set_list<T>(
        &mut self,
        part: &'static str,
        items: Vec<T>,
        to_value: impl FnMut(T) -> ImportedValue<I, B>,
    ) {
        let mut values = items.into_iter().map(to_value);
        match (values.next(), values.len()) {
            (None, _) => {}
            (Some(value), 0) => self.set(part, value),
            (Some(first), _) => {
                self.set(
                    part,
                    Value::Array([first].into_iter().chain(values).collect()),
                );
            }
        }
    }
}
