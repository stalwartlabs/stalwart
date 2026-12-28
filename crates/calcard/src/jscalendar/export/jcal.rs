/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use self::rule::JcalRule;
use crate::{
    Parser,
    common::{
        CalendarScale, IanaParse, IanaType, PartialDateTime, export::OutputBudget, parser::Integer,
        writer::TextEscapes,
    },
    icalendar::{
        ICalendarAction, ICalendarClassification, ICalendarComponent, ICalendarDuration,
        ICalendarEntry, ICalendarFreeBusyType, ICalendarMethod, ICalendarParameter,
        ICalendarParticipantType, ICalendarPeriod, ICalendarProperty, ICalendarProximityValue,
        ICalendarResourceType, ICalendarStatus, ICalendarTransparency, ICalendarValue,
        ICalendarValueType, Uri, ValueSeparator, ValueType,
    },
    jscalendar::{JSCalendarId, JSCalendarProperty, JSCalendarValue},
};
use encodify::base64;
use jmap_tools::Value;
use smallvec::SmallVec;
use std::{iter, mem};

mod rule;

const BASIC_FORMAT_LEN: usize = 64;

trait JcalValue: Sized {
    fn is_period(&self) -> bool;
    fn into_items(self, value_type: &ValueType) -> SmallVec<Self, 1>;
    fn into_jcal_value(self, value_type: &ValueType) -> Option<ICalendarValue>;
    fn into_ical_value(self, value_type: &ValueType) -> Result<ICalendarValue, Self>;
}

trait JcalText {
    fn is_unprocessed(&self, separator: ValueSeparator) -> bool;
    fn split_unprocessed(&self, separator: ValueSeparator) -> SmallVec<String, 1>;
    fn to_basic_format(&self, is_time: bool) -> SmallVec<u8, BASIC_FORMAT_LEN>;
}

impl ICalendarComponent {
    pub(super) fn import_properties<I: JSCalendarId, B: JSCalendarId>(
        &mut self,
        props: Vec<Value<'_, JSCalendarProperty<I>, JSCalendarValue<I, B>>>,
        output: &mut OutputBudget,
    ) {
        for prop in props.into_iter().flat_map(|prop| prop.into_array()) {
            let mut prop = prop.into_iter();
            let Some(name) = prop
                .next()
                .and_then(|v| v.into_string())
                .map(|name| {
                    ICalendarProperty::parse(name.as_bytes())
                        .unwrap_or(ICalendarProperty::Other(name.to_ascii_uppercase()))
                })
                .filter(|name| match name {
                    ICalendarProperty::Begin | ICalendarProperty::End => false,
                    ICalendarProperty::Dtstamp | ICalendarProperty::LastModified => {
                        !self.has_property(name)
                    }
                    _ => true,
                })
            else {
                continue;
            };
            let Some(params) = prop.next() else {
                continue;
            };
            let Some(value_type) =
                prop.next()
                    .and_then(|v| v.into_string())
                    .map(|v| match ICalendarValueType::parse(v.as_bytes()) {
                        Some(v) => IanaType::Iana(v),
                        None => IanaType::Other(v.to_ascii_uppercase()),
                    })
            else {
                continue;
            };
            let Some(first) = prop.next() else {
                continue;
            };

            let (default_type, separator) = name.default_types();
            let is_unknown = matches!(value_type, IanaType::Iana(ICalendarValueType::Unknown));
            let (convert_type, has_type) = match &value_type {
                IanaType::Iana(value_type)
                    if *value_type == ICalendarValueType::Unknown
                        || *value_type == name.jcal_type() =>
                {
                    (default_type, false)
                }
                IanaType::Iana(value_type) => (ValueType::Ical(*value_type), true),
                IanaType::Other(_) => (ValueType::Ical(ICalendarValueType::Text), true),
            };

            let values = match first {
                Value::Str(text) if text.is_empty() && prop.len() == 0 => SmallVec::new(),
                Value::Str(text)
                    if is_unknown
                        && prop.len() == 0
                        && !convert_type.is_uri()
                        && text.is_unprocessed(separator) =>
                {
                    text.split_unprocessed(separator)
                        .into_iter()
                        .filter_map(|text| {
                            Value::<JSCalendarProperty<I>, JSCalendarValue<I, B>>::Str(text.into())
                                .into_ical_value(&convert_type)
                                .ok()
                        })
                        .collect()
                }
                first @ (Value::Str(_) | Value::Number(_)) if prop.len() == 0 => {
                    first.into_ical_value(&convert_type).into_iter().collect()
                }
                first => iter::once(first)
                    .chain(prop)
                    .flat_map(|value| value.into_items(&convert_type))
                    .filter_map(|value| value.into_jcal_value(&convert_type))
                    .collect(),
            };

            let mut entry = ICalendarEntry::new(name);
            entry.import_jcal_params(params, output);
            entry.values = values;
            if has_type {
                entry.params.push(ICalendarParameter::value(value_type));
            }
            self.entries.push(entry);
        }
    }
}

impl ValueType {
    fn is_uri(&self) -> bool {
        matches!(
            self,
            ValueType::Ical(ICalendarValueType::Uri | ICalendarValueType::CalAddress)
        )
    }
}

impl ValueSeparator {
    fn escapes(self) -> TextEscapes {
        match self {
            ValueSeparator::None => TextEscapes::Plain,
            ValueSeparator::Comma => TextEscapes::Comma,
            ValueSeparator::Semicolon => TextEscapes::Semicolon,
        }
    }
}

impl JcalText for str {
    fn is_unprocessed(&self, separator: ValueSeparator) -> bool {
        separator.escapes().split_at_first(self).is_some()
    }

    fn split_unprocessed(&self, separator: ValueSeparator) -> SmallVec<String, 1> {
        let escapes = separator.escapes();
        let mut values = SmallVec::new();
        let mut value = String::with_capacity(self.len());
        let mut rest = self;
        while let Some((run, special, tail)) = escapes.split_at_first(rest) {
            value.push_str(run);
            rest = tail;
            match special {
                b'\\' => {
                    let mut chars = tail.chars();
                    value.push(match chars.next() {
                        Some('n' | 'N') => '\n',
                        Some('r' | 'R') => '\r',
                        Some(ch) => ch,
                        None => '\\',
                    });
                    rest = chars.as_str();
                }
                b'\r' | b'\n' => value.push(char::from(special)),
                _ => values.push(mem::take(&mut value)),
            }
        }
        value.push_str(rest);
        values.push(value);
        values
    }

    fn to_basic_format(&self, is_time: bool) -> SmallVec<u8, BASIC_FORMAT_LEN> {
        let mut basic = SmallVec::with_capacity(self.len());
        let mut in_time = is_time;
        let mut after_digit = false;
        for ch in self.bytes() {
            match ch {
                b'-' if after_digit && !in_time => {}
                b':' if in_time => {}
                _ => {
                    match ch {
                        b'T' | b't' => in_time = true,
                        b'/' => in_time = is_time,
                        _ => {}
                    }
                    basic.push(ch);
                }
            }
            after_digit = ch.is_ascii_digit();
        }
        basic
    }
}

impl<I: JSCalendarId, B: JSCalendarId> JcalValue
    for Value<'_, JSCalendarProperty<I>, JSCalendarValue<I, B>>
{
    fn is_period(&self) -> bool {
        matches!(self, Value::Array(parts)
            if matches!(parts.as_slice(), [Value::Str(start), Value::Str(_)] if !start.contains('/')))
    }

    fn into_items(self, value_type: &ValueType) -> SmallVec<Self, 1> {
        if *value_type == ValueType::Ical(ICalendarValueType::Period) && self.is_period() {
            return SmallVec::from([self]);
        }
        match self {
            Value::Array(items) => SmallVec::from_vec(items),
            value => SmallVec::from([value]),
        }
    }

    fn into_jcal_value(self, value_type: &ValueType) -> Option<ICalendarValue> {
        match (value_type, self) {
            (ValueType::Ical(ICalendarValueType::Period), Value::Array(parts)) => {
                let [start, end] = <[_; 2]>::try_from(parts).ok()?;
                let mut period = start.into_owned_string()?;
                period.push('/');
                period.push_str(&end.into_string()?);
                Self::Str(period.into()).into_ical_value(value_type).ok()
            }
            (ValueType::Ical(ICalendarValueType::Recur), Value::Object(rule)) => {
                if let Some(rule) = rule.to_rule() {
                    return Some(ICalendarValue::RecurrenceRule(Box::new(rule)));
                }
                Self::Str(rule.into_rule_text().into())
                    .into_ical_value(value_type)
                    .ok()
            }
            (_, value) => value.into_ical_value(value_type).ok(),
        }
    }

    fn into_ical_value(self, value_type: &ValueType) -> Result<ICalendarValue, Self> {
        match self {
            Value::Element(e) => match e {
                JSCalendarValue::CalendarScale(v) => Ok(ICalendarValue::CalendarScale(v)),
                JSCalendarValue::DateTime(v) => Ok(ICalendarValue::PartialDateTime(v.into())),
                JSCalendarValue::Duration(v) => Ok(ICalendarValue::Duration(v)),
                JSCalendarValue::Method(v) => Ok(ICalendarValue::Method(v)),
                JSCalendarValue::AlertAction(_)
                | JSCalendarValue::FreeBusyStatus(_)
                | JSCalendarValue::ParticipantKind(_)
                | JSCalendarValue::ParticipantRole(_)
                | JSCalendarValue::ParticipationStatus(_)
                | JSCalendarValue::Privacy(_)
                | JSCalendarValue::Progress(_)
                | JSCalendarValue::RelativeTo(_)
                | JSCalendarValue::ScheduleAgent(_)
                | JSCalendarValue::EventStatus(_)
                | JSCalendarValue::Frequency(_)
                | JSCalendarValue::Skip(_)
                | JSCalendarValue::Weekday(_)
                | JSCalendarValue::Month(_)
                | JSCalendarValue::LinkRelation(_)
                | JSCalendarValue::Type(_)
                | JSCalendarValue::Id(_)
                | JSCalendarValue::BlobId(_)
                | JSCalendarValue::IdReference(_) => Err(Value::Element(e)),
            },
            Value::Str(s) => {
                match value_type {
                    ValueType::CalendarScale => {
                        if let Some(value) = CalendarScale::parse(s.as_ref().as_bytes()) {
                            return Ok(ICalendarValue::CalendarScale(value));
                        }
                    }
                    ValueType::Method => {
                        if let Some(value) = ICalendarMethod::parse(s.as_ref().as_bytes()) {
                            return Ok(ICalendarValue::Method(value));
                        }
                    }
                    ValueType::Classification => {
                        if let Some(value) = ICalendarClassification::parse(s.as_ref().as_bytes()) {
                            return Ok(ICalendarValue::Classification(value));
                        }
                    }
                    ValueType::Status => {
                        if let Some(value) = ICalendarStatus::parse(s.as_ref().as_bytes()) {
                            return Ok(ICalendarValue::Status(value));
                        }
                    }
                    ValueType::Transparency => {
                        if let Some(value) = ICalendarTransparency::parse(s.as_ref().as_bytes()) {
                            return Ok(ICalendarValue::Transparency(value));
                        }
                    }
                    ValueType::Action => {
                        if let Some(value) = ICalendarAction::parse(s.as_ref().as_bytes()) {
                            return Ok(ICalendarValue::Action(value));
                        }
                    }
                    ValueType::BusyType => {
                        if let Some(value) = ICalendarFreeBusyType::parse(s.as_ref().as_bytes()) {
                            return Ok(ICalendarValue::BusyType(value));
                        }
                    }
                    ValueType::ParticipantType => {
                        if let Some(value) = ICalendarParticipantType::parse(s.as_ref().as_bytes())
                        {
                            return Ok(ICalendarValue::ParticipantType(value));
                        }
                    }
                    ValueType::ResourceType => {
                        if let Some(value) = ICalendarResourceType::parse(s.as_ref().as_bytes()) {
                            return Ok(ICalendarValue::ResourceType(value));
                        }
                    }
                    ValueType::Proximity => {
                        if let Some(value) = ICalendarProximityValue::parse(s.as_ref().as_bytes()) {
                            return Ok(ICalendarValue::Proximity(value));
                        }
                    }
                    ValueType::Ical(typ) => match typ {
                        ICalendarValueType::Uri | ICalendarValueType::CalAddress => {
                            return Ok(ICalendarValue::Uri(Uri::parse(s)));
                        }
                        ICalendarValueType::Date => {
                            let mut dt = PartialDateTime::default();
                            if dt.parse_ical_date(&mut s.to_basic_format(false).iter().peekable()) {
                                return Ok(ICalendarValue::PartialDateTime(dt));
                            }
                        }
                        ICalendarValueType::Time => {
                            let mut dt = PartialDateTime::default();
                            if dt.parse_ical_time(&mut s.to_basic_format(true).iter().peekable()) {
                                return Ok(ICalendarValue::PartialDateTime(dt));
                            }
                        }
                        ICalendarValueType::DateTime => {
                            if let (dt, true) = PartialDateTime::from_timestamp_bytes(
                                &s.to_basic_format(false),
                                false,
                            ) {
                                return Ok(ICalendarValue::PartialDateTime(dt));
                            }
                        }
                        ICalendarValueType::UtcOffset => {
                            let mut dt = PartialDateTime::default();
                            if dt.parse_zone(&mut s.as_ref().as_bytes().iter().peekable()) {
                                return Ok(ICalendarValue::PartialDateTime(dt));
                            }
                        }
                        ICalendarValueType::Duration => {
                            if let Some(duration) = ICalendarDuration::parse(s.as_ref().as_bytes())
                            {
                                return Ok(ICalendarValue::Duration(duration));
                            }
                        }
                        ICalendarValueType::Float => {
                            if let Ok(float) = s.as_ref().parse::<f64>()
                                && float.is_finite()
                            {
                                return Ok(ICalendarValue::Float(float));
                            }
                        }
                        ICalendarValueType::Integer => {
                            if let Some(integer) = Integer::parse(s.as_ref().as_bytes()) {
                                return Ok(ICalendarValue::Integer(integer.0));
                            }
                        }
                        ICalendarValueType::Period => {
                            if let Some(period) = ICalendarPeriod::parse(&s.to_basic_format(false))
                            {
                                return Ok(ICalendarValue::Period(Box::new(period)));
                            }
                        }
                        ICalendarValueType::Recur => {
                            let mut parser = Parser::new(s.as_ref());
                            if let Ok(recur) = parser.rrule() {
                                return Ok(ICalendarValue::RecurrenceRule(Box::new(recur)));
                            }
                        }
                        ICalendarValueType::Boolean => {
                            if s.eq_ignore_ascii_case("true") {
                                return Ok(ICalendarValue::Boolean(true));
                            } else if s.eq_ignore_ascii_case("false") {
                                return Ok(ICalendarValue::Boolean(false));
                            }
                        }
                        ICalendarValueType::Binary => {
                            return Ok(match Uri::parse(s) {
                                Uri::Data(data) => ICalendarValue::Binary(data.data),
                                Uri::Location(text) => {
                                    match base64::STANDARD.decode(text.as_bytes()) {
                                        Ok(data) => ICalendarValue::Binary(data),
                                        Err(_) => ICalendarValue::Text(text),
                                    }
                                }
                            });
                        }
                        ICalendarValueType::Text
                        | ICalendarValueType::Unknown
                        | ICalendarValueType::XmlReference
                        | ICalendarValueType::Uid => (),
                    },
                }

                Ok(ICalendarValue::Text(s.into_owned()))
            }
            Value::Bool(b) => Ok(ICalendarValue::Boolean(b)),
            Value::Number(n) => {
                if let Some(integer) = n.as_i64() {
                    Ok(ICalendarValue::Integer(integer))
                } else if let Some(integer) = n.as_u64() {
                    Ok(ICalendarValue::Text(integer.to_string()))
                } else {
                    n.as_f64()
                        .filter(|float| float.is_finite())
                        .map(ICalendarValue::Float)
                        .ok_or(Value::Number(n))
                }
            }
            value => Err(value),
        }
    }
}
