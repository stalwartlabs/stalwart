/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::{ICalendarValueType, Uri};
use crate::common::{
    PartialDateTime,
    format::{AsciiPush, BufferedWrite},
};
use std::fmt::{self, Write};

pub(crate) const RRULE_BUFFER: usize = 256;
pub(crate) const DURATION_BUFFER: usize = 64;
pub(crate) const DATE_BUFFER: usize = 32;
pub(crate) const PERIOD_BUFFER: usize = 96;

macro_rules! calendar_writer {
    () => {
        impl Calendar {
            pub fn write_to(&self, out: &mut impl Write) -> fmt::Result {
                out.write_buffered::<DOCUMENT_BUFFER>(|buf| {
                    self.write_components(&mut FoldingWriter::new(buf))
                })
            }

            fn write_components<W: Write + AsciiPush + ?Sized>(
                &self,
                out: &mut FoldingWriter<'_, W>,
            ) -> fmt::Result {
                let root = [ComponentId::from(0u32)];
                let mut component_iter = root.iter();
                let mut component_stack = ComponentStack::new();
                let mut visited = VisitedComponents::new(self.components.len());

                loop {
                    if let Some(component_id) = component_iter.next() {
                        let component_id = component_id.to_native() as usize;
                        let Some(component) = self
                            .components
                            .get(component_id)
                            .filter(|_| visited.insert(component_id))
                        else {
                            continue;
                        };
                        component.component_type.write_boundary(out, "BEGIN:")?;

                        for entry in component.entries.iter() {
                            if !matches!(entry.name, Property::Begin | Property::End) {
                                entry.write_line(out, true)?;
                            }
                        }

                        if !component.component_ids.is_empty() {
                            component_stack.push((component, component_iter));
                            component_iter = component.component_ids.iter();
                        } else {
                            component.component_type.write_boundary(out, "END:")?;
                        }
                    } else if let Some((component, iter)) = component_stack.pop() {
                        component.component_type.write_boundary(out, "END:")?;
                        component_iter = iter;
                    } else {
                        break;
                    }
                }

                Ok(())
            }
        }

        impl ComponentType {
            #[inline(always)]
            fn write_boundary<W: Write + AsciiPush + ?Sized>(
                &self,
                out: &mut FoldingWriter<'_, W>,
                keyword: &str,
            ) -> fmt::Result {
                match self {
                    ComponentType::Other(name) if !is_plain_name(name) => {
                        out.write_escaped_boundary(keyword, name)
                    }
                    name => out.write_boundary(keyword, name.as_str()),
                }
            }
        }

        impl Entry {
            pub fn write_to(&self, out: &mut impl Write) -> fmt::Result {
                self.write_with_value(out, true)
            }

            pub fn write_with_value(&self, out: &mut impl Write, with_value: bool) -> fmt::Result {
                out.write_buffered::<ENTRY_BUFFER>(|buf| {
                    self.write_line(&mut FoldingWriter::new(buf), with_value)
                })
            }

            pub(crate) fn write_line<W: Write + AsciiPush + ?Sized>(
                &self,
                out: &mut FoldingWriter<'_, W>,
                with_value: bool,
            ) -> fmt::Result {
                match &self.name {
                    Property::Other(name) if !is_plain_name(name) => {
                        out.write_escaped_name(name)?
                    }
                    name => out.write_atomic(name.as_str())?,
                }

                if matches!(self.values.first(), Some(Value::Binary(_))) {
                    out.write_atomic(";ENCODING=BASE64")?;
                    if !self
                        .params
                        .iter()
                        .any(|param| param.name == ParameterName::Value)
                    {
                        out.write_atomic(";VALUE=BINARY")?;
                    }
                }

                let mut types = None;
                let mut last_param: Option<&ParameterName> = None;

                for param in self.params.iter() {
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
                        ParameterValue::Text(v) if matches!(param.name, ParameterName::Jsptr) => {
                            out.write_quoted_param_value(v, ParamEscapes::Caret)?;
                        }
                        ParameterValue::Text(v) => {
                            if matches!(param.name, ParameterName::Value) {
                                types = Some(ICalendarValueType::Text);
                            }
                            out.write_param_value(v, ParamEscapes::Caret)?;
                        }
                        ParameterValue::Integer(i) => {
                            out.push_u64(i.to_native())?;
                        }
                        ParameterValue::Bool(v) => {
                            let v = if !matches!(param.name, ParameterName::Range) {
                                if *v { "TRUE" } else { "FALSE" }
                            } else {
                                "THISANDFUTURE"
                            };
                            out.write_atomic(v)?;
                        }
                        ParameterValue::Uri(uri) => {
                            out.write_atomic("\"")?;
                            uri.write_param_text(out)?;
                            out.write_atomic("\"")?;
                        }
                        ParameterValue::Cutype(v) => {
                            out.write_param_value(v.as_str(), ParamEscapes::Caret)?;
                        }
                        ParameterValue::Fbtype(v) => {
                            out.write_param_value(v.as_str(), ParamEscapes::Caret)?;
                        }
                        ParameterValue::Partstat(v) => {
                            out.write_param_value(v.as_str(), ParamEscapes::Caret)?;
                        }
                        ParameterValue::Related(v) => {
                            out.write_param_value(v.as_str(), ParamEscapes::Caret)?;
                        }
                        ParameterValue::Reltype(v) => {
                            out.write_param_value(v.as_str(), ParamEscapes::Caret)?;
                        }
                        ParameterValue::Role(v) => {
                            out.write_param_value(v.as_str(), ParamEscapes::Caret)?;
                        }
                        ParameterValue::ScheduleAgent(v) => {
                            out.write_param_value(v.as_str(), ParamEscapes::Caret)?;
                        }
                        ParameterValue::ScheduleForceSend(v) => {
                            out.write_param_value(v.as_str(), ParamEscapes::Caret)?;
                        }
                        ParameterValue::Value(v) => {
                            types = Some(v.to_native());
                            out.write_param_value(v.as_str(), ParamEscapes::Caret)?;
                        }
                        ParameterValue::Display(v) => {
                            out.write_param_value(v.as_str(), ParamEscapes::Caret)?;
                        }
                        ParameterValue::Feature(v) => {
                            out.write_param_value(v.as_str(), ParamEscapes::Caret)?;
                        }
                        ParameterValue::Duration(v) => {
                            out.push_duration(v.parts())?;
                        }
                        ParameterValue::Linkrel(v) => {
                            out.write_param_value(v.as_str(), ParamEscapes::Caret)?;
                        }
                        ParameterValue::Null => {
                            last_param = None;
                        }
                    }
                }

                out.write_atomic(":")?;

                if !with_value {
                    return out.end_line();
                }

                let (default_type, separator) = self.name.default_types();
                let separator = if !matches!(separator, ValueSeparator::Comma) {
                    ";"
                } else {
                    ","
                };
                let default_type = default_type.unwrap_ical();

                for (pos, value) in self.values.iter().enumerate() {
                    if pos > 0 {
                        out.write_atomic(separator)?;
                    }

                    let text = match value {
                        Value::Binary(v) => {
                            out.write_base64(v)?;
                            continue;
                        }
                        Value::Boolean(v) => {
                            out.write_atomic(if *v { "TRUE" } else { "FALSE" })?;
                            continue;
                        }
                        Value::Uri(v) => {
                            v.write_value(out)?;
                            continue;
                        }
                        Value::PartialDateTime(v) => {
                            v.push_ical(out, &types.unwrap_or(default_type))?;
                            continue;
                        }
                        Value::Duration(v) => {
                            out.push_duration(v.parts())?;
                            continue;
                        }
                        Value::RecurrenceRule(v) => {
                            v.push_to(out)?;
                            continue;
                        }
                        Value::Period(v) => {
                            v.push_to(out)?;
                            continue;
                        }
                        Value::Float(v) => {
                            write!(out, "{v}")?;
                            continue;
                        }
                        Value::Integer(v) => {
                            out.push_i64(v.to_native())?;
                            continue;
                        }
                        Value::Text(v) => {
                            match types.unwrap_or(default_type) {
                                ICalendarValueType::Uri | ICalendarValueType::CalAddress => {
                                    out.write_uri(v)?;
                                }
                                ICalendarValueType::Recur => {
                                    out.write_text(v, TextEscapes::Plain)?
                                }
                                _ => out.write_text(v, TextEscapes::Separators)?,
                            }
                            continue;
                        }
                        Value::CalendarScale(v) => v.as_str(),
                        Value::Method(v) => v.as_str(),
                        Value::Classification(v) => v.as_str(),
                        Value::Status(v) => v.as_str(),
                        Value::Transparency(v) => v.as_str(),
                        Value::Action(v) => v.as_str(),
                        Value::BusyType(v) => v.as_str(),
                        Value::ParticipantType(v) => v.as_str(),
                        Value::ResourceType(v) => v.as_str(),
                        Value::Proximity(v) => v.as_str(),
                    };

                    out.write_atomic(text)?;
                }

                out.end_line()
            }
        }

        impl UriValue {
            fn write_value(&self, out: &mut impl LineWriter) -> fmt::Result {
                match self {
                    UriValue::Data(v) => {
                        out.write_str("data:")?;
                        out.write_uri(v.content_type.as_deref().unwrap_or_default())?;
                        out.write_str(";")?;
                        out.write_atomic("base64,")?;
                        out.write_base64(&v.data)
                    }
                    UriValue::Location(v) => out.write_uri(v),
                }
            }

            fn write_param_text(&self, out: &mut impl LineWriter) -> fmt::Result {
                match self {
                    UriValue::Data(v) => {
                        out.write_str("data:")?;
                        out.write_param_text(
                            v.content_type.as_deref().unwrap_or_default(),
                            ParamEscapes::Caret,
                        )?;
                        out.write_str(";")?;
                        out.write_atomic("base64,")?;
                        out.write_base64(&v.data)
                    }
                    UriValue::Location(v) => out.write_param_text(v, ParamEscapes::Caret),
                }
            }
        }

        impl RecurrenceRule {
            pub(crate) fn push_to(&self, buf: &mut impl AsciiPush) -> fmt::Result {
                buf.push_ascii_str("FREQ=")?;
                buf.push_ascii_str(self.freq.as_str())?;
                if let Some(until) = self.until.as_ref() {
                    buf.push_ascii_str(";UNTIL=")?;
                    until.push_ical(
                        buf,
                        if until.has_date_and_time() {
                            &ICalendarValueType::DateTime
                        } else {
                            &ICalendarValueType::Date
                        },
                    )?;
                }
                if let Some(count) = self.count.as_ref().filter(|count| count.to_native() > 0) {
                    buf.push_ascii_str(";COUNT=")?;
                    buf.push_u64(count.to_native().into())?;
                }
                if let Some(interval) = self.interval.as_ref() {
                    buf.push_ascii_str(";INTERVAL=")?;
                    buf.push_u64(interval.to_native().into())?;
                }
                buf.push_list(";BYSECOND=", &self.bysecond, |buf, item| {
                    buf.push_u64(item.to_native().into())
                })?;
                buf.push_list(";BYMINUTE=", &self.byminute, |buf, item| {
                    buf.push_u64(item.to_native().into())
                })?;
                buf.push_list(";BYHOUR=", &self.byhour, |buf, item| {
                    buf.push_u64(item.to_native().into())
                })?;
                buf.push_list(";BYDAY=", &self.byday, |buf, item| item.push_to(buf))?;
                buf.push_list(";BYMONTHDAY=", &self.bymonthday, |buf, item| {
                    buf.push_i64(item.to_native().into())
                })?;
                buf.push_list(";BYYEARDAY=", &self.byyearday, |buf, item| {
                    buf.push_i64(item.to_native().into())
                })?;
                buf.push_list(";BYWEEKNO=", &self.byweekno, |buf, item| {
                    buf.push_i64(item.to_native().into())
                })?;
                buf.push_list(";BYMONTH=", &self.bymonth, |buf, item| item.push_to(buf))?;
                buf.push_list(";BYSETPOS=", &self.bysetpos, |buf, item| {
                    buf.push_i64(item.to_native().into())
                })?;
                if let Some(wkst) = self.wkst.as_ref() {
                    buf.push_ascii_str(";WKST=")?;
                    buf.push_ascii_str(wkst.as_str())?;
                }
                if let Some(rscale) = self.rscale.as_ref() {
                    buf.push_ascii_str(";RSCALE=")?;
                    buf.push_ascii_str(rscale.as_str())?;
                } else if self.skip.is_some() {
                    buf.push_ascii_str(";RSCALE=")?;
                    buf.push_ascii_str(CalendarScale::Gregorian.as_str())?;
                }
                if let Some(skip) = self.skip.as_ref() {
                    buf.push_ascii_str(";SKIP=")?;
                    buf.push_ascii_str(skip.as_str())?;
                }

                Ok(())
            }
        }

        impl Display for RecurrenceRule {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_buffered::<RRULE_BUFFER>(|buf| self.push_to(buf))
            }
        }

        impl Day {
            fn push_to(&self, buf: &mut impl AsciiPush) -> fmt::Result {
                if let Some(ordwk) = self.ordwk.as_ref() {
                    buf.push_i64(ordwk.to_native().into())?;
                }
                buf.push_ascii_str(self.weekday.as_str())
            }
        }

        impl Display for Day {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_buffered::<DATE_BUFFER>(|buf| self.push_to(buf))
            }
        }

        impl Month {
            fn push_to(&self, buf: &mut impl AsciiPush) -> fmt::Result {
                buf.push_u64(self.month().into())?;
                if self.is_leap() {
                    buf.push_byte(b'L')?;
                }
                Ok(())
            }
        }

        impl Display for Month {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_buffered::<DATE_BUFFER>(|buf| self.push_to(buf))
            }
        }

        impl Period {
            fn push_to(&self, buf: &mut impl AsciiPush) -> fmt::Result {
                match self {
                    Period::Range { start, end } => {
                        start.push_ical(buf, &ICalendarValueType::DateTime)?;
                        buf.push_byte(b'/')?;
                        end.push_ical(buf, &ICalendarValueType::DateTime)
                    }
                    Period::Duration { start, duration } => {
                        start.push_ical(buf, &ICalendarValueType::DateTime)?;
                        buf.push_byte(b'/')?;
                        buf.push_duration(duration.parts())
                    }
                }
            }
        }

        impl Display for Period {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_buffered::<PERIOD_BUFFER>(|buf| self.push_to(buf))
            }
        }

        impl Duration {
            pub(crate) fn parts(&self) -> DurationParts {
                DurationParts {
                    neg: self.neg,
                    weeks: self.weeks.to_native(),
                    days: self.days.to_native(),
                    hours: self.hours.to_native(),
                    minutes: self.minutes.to_native(),
                    seconds: self.seconds.to_native(),
                }
            }
        }

        impl Display for Duration {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_buffered::<DURATION_BUFFER>(|buf| buf.push_duration(self.parts()))
            }
        }

        impl Display for Calendar {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                self.write_to(f)
            }
        }
    };
}

mod live {
    use super::super::{
        ICalendar as Calendar, ICalendarComponentType as ComponentType, ICalendarDay as Day,
        ICalendarDuration as Duration, ICalendarEntry as Entry, ICalendarMonth as Month,
        ICalendarParameterName as ParameterName, ICalendarParameterValue as ParameterValue,
        ICalendarPeriod as Period, ICalendarProperty as Property,
        ICalendarRecurrenceRule as RecurrenceRule, ICalendarValue as Value, ICalendarValueType,
        Uri as UriValue, ValueSeparator,
        writer::{DATE_BUFFER, DURATION_BUFFER, PERIOD_BUFFER, RRULE_BUFFER},
    };
    use crate::common::{
        CalendarScale, IanaString, Native,
        format::{AsciiPush, BufferedWrite, DurationParts},
        stack::ComponentStack,
        writer::{
            DOCUMENT_BUFFER, ENTRY_BUFFER, FoldingWriter, LineWriter, ParamEscapes, TextEscapes,
            VisitedComponents, is_plain_name,
        },
    };
    use std::fmt::{self, Display, Write};

    type ComponentId = u32;

    calendar_writer!();
}

#[cfg(feature = "rkyv")]
mod archived {
    use super::super::{
        ArchivedICalendar as Calendar, ArchivedICalendarComponentType as ComponentType,
        ArchivedICalendarDay as Day, ArchivedICalendarDuration as Duration,
        ArchivedICalendarEntry as Entry, ArchivedICalendarMonth as Month,
        ArchivedICalendarParameterName as ParameterName,
        ArchivedICalendarParameterValue as ParameterValue, ArchivedICalendarPeriod as Period,
        ArchivedICalendarProperty as Property, ArchivedICalendarRecurrenceRule as RecurrenceRule,
        ArchivedICalendarValue as Value, ArchivedICalendarValueType, ArchivedUri as UriValue,
        ICalendarValueType, ValueSeparator,
        writer::{DATE_BUFFER, DURATION_BUFFER, PERIOD_BUFFER, RRULE_BUFFER},
    };
    use crate::common::{
        ArchivedPartialDateTime, CalendarScale, IanaString, Native, PartialDateTime,
        format::{AsciiPush, BufferedWrite, DurationParts},
        stack::ComponentStack,
        writer::{
            DOCUMENT_BUFFER, ENTRY_BUFFER, FoldingWriter, LineWriter, ParamEscapes, TextEscapes,
            VisitedComponents, is_plain_name,
        },
    };
    use rkyv::primitive::ArchivedU32 as ComponentId;
    use std::fmt::{self, Display, Write};

    calendar_writer!();

    impl ArchivedPartialDateTime {
        pub fn format_as_ical(
            &self,
            out: &mut impl Write,
            fmt: &ArchivedICalendarValueType,
        ) -> fmt::Result {
            PartialDateTime::from(self).format_as_ical(out, &fmt.to_native())
        }

        fn push_ical(&self, buf: &mut impl AsciiPush, fmt: &ICalendarValueType) -> fmt::Result {
            PartialDateTime::from(self).push_ical(buf, fmt)
        }
    }
}

impl Uri {
    pub fn to_unwrapped_string(&self) -> String {
        match self {
            Uri::Data(v) => v.to_unwrapped_string(),
            Uri::Location(v) => v.to_string(),
        }
    }

    pub fn into_unwrapped_string(self) -> String {
        match self {
            Uri::Data(v) => v.to_unwrapped_string(),
            Uri::Location(v) => v,
        }
    }
}

impl PartialDateTime {
    pub fn format_as_ical(&self, out: &mut impl Write, fmt: &ICalendarValueType) -> fmt::Result {
        out.write_buffered::<DATE_BUFFER>(|buf| self.push_ical(buf, fmt))
    }

    pub(crate) fn push_ical(
        &self,
        buf: &mut impl AsciiPush,
        fmt: &ICalendarValueType,
    ) -> fmt::Result {
        if matches!(fmt, ICalendarValueType::Date | ICalendarValueType::DateTime) {
            buf.push_4_digits(self.year.unwrap_or_default())?;
            buf.push_2_digits(self.month.unwrap_or_default())?;
            buf.push_2_digits(self.day.unwrap_or_default())?;
        }

        if matches!(fmt, ICalendarValueType::DateTime) {
            buf.push_byte(b'T')?;
        }

        if matches!(fmt, ICalendarValueType::DateTime | ICalendarValueType::Time) {
            buf.push_2_digits(self.hour.unwrap_or_default())?;
            buf.push_2_digits(self.minute.unwrap_or_default())?;
            buf.push_2_digits(self.second.unwrap_or_default())?;

            if matches!((self.tz_hour, self.tz_minute), (Some(0), Some(0))) {
                buf.push_byte(b'Z')?;
            }
        }

        if matches!(fmt, ICalendarValueType::UtcOffset) {
            buf.push_byte(if self.tz_minus { b'-' } else { b'+' })?;
            buf.push_2_digits(self.tz_hour.unwrap_or_default())?;
            buf.push_2_digits(self.tz_minute.unwrap_or_default())?;
        }

        Ok(())
    }
}

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../../stalwart-tests/unit/calcard/src/icalendar/writer/tests.rs"]
mod tests;
