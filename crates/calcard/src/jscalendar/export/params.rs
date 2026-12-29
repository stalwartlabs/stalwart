/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{
    common::{
        IanaParse, LinkRelation, PartialDateTime,
        export::OutputBudget,
        jsprop::converted::ConvertedQuery,
        parser::Boolean,
        timezone::{NaiveTimestamp, Tz, ZonedDateTime},
    },
    icalendar::*,
    jscalendar::{
        JSCalendarDateTime, JSCalendarId, JSCalendarProperty, JSCalendarValue,
        export::ConvertedComponent, import::descriptions::DescriptionSource,
    },
    jscontact::export::params::ParamValue,
};
use jiff::civil;
use jmap_tools::{Key, Value};
use mail_parser::decoders::html::html_to_text;
use std::{borrow::Cow, str::FromStr};

impl ICalendarEntry {
    pub(super) fn import_converted<I: JSCalendarId, B: JSCalendarId>(
        self,
        path: &[JSCalendarProperty<I>],
        conversions: &mut Option<ConvertedComponent<'_, I, B>>,
        output: &mut OutputBudget,
    ) -> Self {
        self.import_converted_with_id(path, conversions, None, output)
    }

    pub(super) fn import_converted_with_id<I: JSCalendarId, B: JSCalendarId>(
        mut self,
        path: &[JSCalendarProperty<I>],
        conversions: &mut Option<ConvertedComponent<'_, I, B>>,
        id: Option<&str>,
        output: &mut OutputBudget,
    ) -> Self {
        let Some(conversions) = conversions
            .as_mut()
            .filter(|c| c.converted_props_count < c.converted_props.len())
        else {
            return self;
        };

        let value = self.values.first().and_then(|v| v.as_text());
        let jsid = if matches!(self.name, ICalendarProperty::RelatedTo) {
            value
        } else {
            id.or_else(|| self.jsid())
        };

        let mut matched_once = false;

        let query = ConvertedQuery {
            language: None,
            path,
            id: jsid,
            id_position: 1,
            excluded: None,
        };
        let candidates =
            conversions
                .converted_lookup
                .candidates(&conversions.converted_props, None, &query);
        for (keys, value) in conversions
            .converted_props
            .get_mut(candidates)
            .unwrap_or_default()
        {
            if matches!(value, Value::Null) {
                continue;
            }

            if !query.has_head(keys) {
                if matched_once {
                    break;
                }
                continue;
            }
            matched_once = true;

            if query.matches(keys) {
                self.import_converted_properties(std::mem::take(value), output);
                conversions.converted_props_count += 1;
                break;
            }
        }

        if self
            .parameter(&ICalendarParameterName::Value)
            .is_some_and(|v| {
                matches!(
                    v,
                    ICalendarParameterValue::Value(ICalendarValueType::Binary)
                )
            })
            && let Some(ICalendarValue::Uri(Uri::Data(data))) = self.values.first_mut()
        {
            let bin = ICalendarValue::Binary(std::mem::take(&mut data.data));
            if let Some(content_type) = data.content_type.take()
                && !self.has_parameter(&ICalendarParameterName::Fmttype)
            {
                self.params.push(ICalendarParameter::fmttype(content_type));
            }
            self.values[0] = bin;
        }

        self
    }

    pub(super) fn import_converted_properties<I: JSCalendarId, B: JSCalendarId>(
        &mut self,
        props: Value<'_, JSCalendarProperty<I>, JSCalendarValue<I, B>>,
        output: &mut OutputBudget,
    ) {
        let mut value_type = None;
        for (key, value) in props.into_expanded_object() {
            match key {
                Key::Property(JSCalendarProperty::Name) => {
                    if let Some(name) = value.into_string() {
                        let name = ICalendarProperty::parse(name.as_bytes())
                            .unwrap_or_else(|| ICalendarProperty::Other(name.to_ascii_uppercase()));
                        if !self.name.replaces_converted(&name) {
                            self.name = name;
                        }
                    }
                }
                Key::Property(JSCalendarProperty::Parameters) => {
                    self.import_jcal_params(value, output);
                }
                Key::Property(JSCalendarProperty::ValueType) => {
                    value_type = value.into_string();
                }
                _ => {}
            }
        }
        if let Some(value_type) = value_type {
            self.params
                .retain(|param| param.name != ICalendarParameterName::Value);
            self.params.push(ICalendarParameter {
                name: ICalendarParameterName::Value,
                value: ICalendarValueType::parse(value_type.as_bytes()).map_or_else(
                    || ICalendarParameterValue::Text(value_type.to_ascii_uppercase()),
                    ICalendarParameterValue::Value,
                ),
            });
        }
    }

    pub(super) fn import_jcal_params<I: JSCalendarId, B: JSCalendarId>(
        &mut self,
        params: Value<'_, JSCalendarProperty<I>, JSCalendarValue<I, B>>,
        output: &mut OutputBudget,
    ) {
        for (key, value) in params.into_expanded_object() {
            let (first, rest) = match value {
                Value::Array(values) => (None, values),
                value => (Some(value), Vec::new()),
            };
            let mut values = first
                .into_iter()
                .chain(rest)
                .filter_map(ParamValue::try_from_value)
                .peekable();

            if values.peek().is_none() {
                continue;
            }

            let key = key.to_string();
            let Some(param) = ICalendarParameterName::try_parse(key.as_bytes()) else {
                let key = key.into_owned();

                for value in values {
                    if !output.take(key.len()) {
                        return;
                    }
                    self.params.push(ICalendarParameter {
                        name: ICalendarParameterName::Other(key.to_ascii_uppercase()),
                        value: value.into_string().into_owned().into(),
                    });
                }

                continue;
            };
            if param.yields_to_participant() && self.has_parameter(&param) {
                continue;
            }

            for value in values {
                let value = match &param {
                    ICalendarParameterName::Value => {
                        let value = value.into_string();
                        ICalendarValueType::parse(value.as_bytes())
                            .map(ICalendarParameterValue::Value)
                            .unwrap_or_else(|| ICalendarParameterValue::Text(value.into_owned()))
                    }
                    ICalendarParameterName::Size | ICalendarParameterName::Order => {
                        match value.into_number() {
                            Ok(n) => ICalendarParameterValue::Integer(n.unsigned_abs()),
                            Err(value) => {
                                ICalendarParameterValue::Text(value.into_string().into_owned())
                            }
                        }
                    }
                    ICalendarParameterName::Rsvp
                    | ICalendarParameterName::Derived
                    | ICalendarParameterName::Owner => {
                        let value = value.into_string();
                        Boolean::parse(value.as_bytes())
                            .map(|v| ICalendarParameterValue::Bool(v.0))
                            .unwrap_or_else(|| ICalendarParameterValue::Text(value.into_owned()))
                    }
                    ICalendarParameterName::Altrep
                    | ICalendarParameterName::DelegatedFrom
                    | ICalendarParameterName::DelegatedTo
                    | ICalendarParameterName::Dir
                    | ICalendarParameterName::Member
                    | ICalendarParameterName::SentBy
                    | ICalendarParameterName::Schema => {
                        ICalendarParameterValue::Uri(Uri::parse(value.into_string().into_owned()))
                    }
                    ICalendarParameterName::Range => {
                        let value = value.into_string();
                        if value.eq_ignore_ascii_case("THISANDFUTURE") {
                            ICalendarParameterValue::Bool(true)
                        } else {
                            ICalendarParameterValue::Text(value.into_owned())
                        }
                    }
                    ICalendarParameterName::Gap => {
                        let value = value.into_string();
                        ICalendarDuration::parse(value.as_bytes())
                            .map(ICalendarParameterValue::Duration)
                            .unwrap_or_else(|| ICalendarParameterValue::Text(value.into_owned()))
                    }
                    ICalendarParameterName::Cutype => {
                        let value = value.into_string();
                        ICalendarUserTypes::parse(value.as_bytes())
                            .map(ICalendarParameterValue::Cutype)
                            .unwrap_or_else(|| ICalendarParameterValue::Text(value.into_owned()))
                    }
                    ICalendarParameterName::Fbtype => {
                        let value = value.into_string();
                        ICalendarFreeBusyType::parse(value.as_bytes())
                            .map(ICalendarParameterValue::Fbtype)
                            .unwrap_or_else(|| ICalendarParameterValue::Text(value.into_owned()))
                    }
                    ICalendarParameterName::Partstat => {
                        let value = value.into_string();
                        ICalendarParticipationStatus::parse(value.as_bytes())
                            .map(ICalendarParameterValue::Partstat)
                            .unwrap_or_else(|| ICalendarParameterValue::Text(value.into_owned()))
                    }
                    ICalendarParameterName::Related => {
                        let value = value.into_string();
                        ICalendarRelated::parse(value.as_bytes())
                            .map(ICalendarParameterValue::Related)
                            .unwrap_or_else(|| ICalendarParameterValue::Text(value.into_owned()))
                    }
                    ICalendarParameterName::Reltype => {
                        let value = value.into_string();
                        ICalendarRelationshipType::parse(value.as_bytes())
                            .map(ICalendarParameterValue::Reltype)
                            .unwrap_or_else(|| ICalendarParameterValue::Text(value.into_owned()))
                    }
                    ICalendarParameterName::Role => {
                        let value = value.into_string();
                        ICalendarParticipationRole::parse(value.as_bytes())
                            .map(ICalendarParameterValue::Role)
                            .unwrap_or_else(|| ICalendarParameterValue::Text(value.into_owned()))
                    }
                    ICalendarParameterName::ScheduleAgent => {
                        let value = value.into_string();
                        ICalendarScheduleAgentValue::parse(value.as_bytes())
                            .map(ICalendarParameterValue::ScheduleAgent)
                            .unwrap_or_else(|| ICalendarParameterValue::Text(value.into_owned()))
                    }
                    ICalendarParameterName::ScheduleForceSend => {
                        let value = value.into_string();
                        ICalendarScheduleForceSendValue::parse(value.as_bytes())
                            .map(ICalendarParameterValue::ScheduleForceSend)
                            .unwrap_or_else(|| ICalendarParameterValue::Text(value.into_owned()))
                    }
                    ICalendarParameterName::Display => {
                        let value = value.into_string();
                        ICalendarDisplayType::parse(value.as_bytes())
                            .map(ICalendarParameterValue::Display)
                            .unwrap_or_else(|| ICalendarParameterValue::Text(value.into_owned()))
                    }
                    ICalendarParameterName::Feature => {
                        let value = value.into_string();
                        ICalendarFeatureType::parse(value.as_bytes())
                            .map(ICalendarParameterValue::Feature)
                            .unwrap_or_else(|| ICalendarParameterValue::Text(value.into_owned()))
                    }
                    ICalendarParameterName::Linkrel => {
                        let value = value.into_string();
                        LinkRelation::parse(value.as_bytes())
                            .map(ICalendarParameterValue::Linkrel)
                            .unwrap_or_else(|| ICalendarParameterValue::Text(value.into_owned()))
                    }
                    _ => ICalendarParameterValue::Text(value.into_string().into_owned()),
                };

                self.params.push(ICalendarParameter {
                    name: param.clone(),
                    value,
                });
            }
        }
    }
}

impl ICalendarEntry {
    pub(super) fn with_date(mut self, dt: ZonedDateTime, is_date: bool) -> Self {
        if !is_date {
            return self.with_date_time(dt);
        }

        debug_assert!(self.values.is_empty());
        self.retain_date_params();
        self.values
            .push(PartialDateTime::from_date_timestamp(dt.naive_timestamp()).into());
        self
    }

    pub(super) fn with_dates(mut self, dts: Vec<ZonedDateTime>, is_date: bool) -> Self {
        if !is_date {
            return self.with_date_times(dts);
        }

        debug_assert!(self.values.is_empty());
        self.retain_date_params();
        for dt in dts {
            self.values
                .push(PartialDateTime::from_date_timestamp(dt.naive_timestamp()).into());
        }
        self
    }

    pub(super) fn with_date_time(self, dt: ZonedDateTime) -> Self {
        self.with_date_times([dt])
    }

    pub(super) fn with_period(mut self, dt: ZonedDateTime, duration: ICalendarDuration) -> Self {
        self = self.with_date_time(dt);

        if let Some(ICalendarValue::PartialDateTime(start)) = self.values.pop() {
            self.values.push(ICalendarValue::Period(Box::new(
                ICalendarPeriod::Duration { start, duration },
            )));
        }

        if !self.has_parameter(&ICalendarParameterName::Value) {
            self.params
                .push(ICalendarParameter::value(ICalendarValueType::Period));
        }

        self
    }

    pub(super) fn with_date_times(mut self, dts: impl IntoIterator<Item = ZonedDateTime>) -> Self {
        debug_assert!(self.values.is_empty());

        self.remove_non_date_time_value_type();
        let mut dts = dts.into_iter().peekable();
        let mut has_tz_id = self.tz_id().is_some();
        let mut zone = self
            .tz_id()
            .and_then(|id| Tz::from_str(id).ok())
            .map(|tz| (tz, false));
        if zone.is_some() && dts.peek().is_some_and(|dt| dt.timezone().is_floating()) {
            self.params
                .retain(|param| param.name != ICalendarParameterName::Tzid);
            has_tz_id = false;
            zone = None;
        }

        for dt in dts {
            let (tz, is_utc) = *zone.get_or_insert_with(|| {
                let tz = dt.timezone();
                (tz, !has_tz_id && tz.is_utc())
            });
            let dt = if tz == dt.timezone() {
                dt
            } else {
                dt.with_timezone(tz)
            };
            self.values.push(
                if is_utc {
                    PartialDateTime::from_utc_timestamp(dt.naive_timestamp())
                } else {
                    PartialDateTime::from_naive_timestamp(dt.naive_timestamp())
                }
                .into(),
            );
        }

        if !has_tz_id
            && let Some((tz, false)) = zone
            && let Some(tz_name) = tz.name()
        {
            self.params
                .push(ICalendarParameter::tzid(tz_name.into_owned()));
        }

        self
    }

    fn remove_non_date_time_value_type(&mut self) {
        self.params.retain(|param| {
            !matches!(
                (&param.name, &param.value),
                (
                    ICalendarParameterName::Value,
                    ICalendarParameterValue::Value(
                        ICalendarValueType::Period | ICalendarValueType::Date
                    )
                )
            )
        });
    }

    fn retain_date_params(&mut self) {
        let mut has_date_type = false;
        self.params
            .retain(|param| match (&param.name, &param.value) {
                (ICalendarParameterName::Tzid, _) => false,
                (
                    ICalendarParameterName::Value,
                    ICalendarParameterValue::Value(ICalendarValueType::Date),
                ) => {
                    has_date_type = true;
                    true
                }
                (ICalendarParameterName::Value, _) => false,
                _ => true,
            });
        if !has_date_type {
            self.params
                .push(ICalendarParameter::value(ICalendarValueType::Date));
        }
    }
}

impl ICalendarProperty {
    fn replaces_converted(&self, converted: &Self) -> bool {
        matches!(
            (self, converted),
            (Self::Dtend, Self::Duration)
                | (Self::StyledDescription, Self::Description)
                | (Self::Dtstamp, Self::LastModified)
        )
    }
}

impl JSCalendarDateTime {
    pub fn to_naive_date_time(&self) -> Option<civil::DateTime> {
        civil::DateTime::from_naive_timestamp(self.timestamp)
    }
}

impl From<JSCalendarDateTime> for PartialDateTime {
    fn from(dt: JSCalendarDateTime) -> Self {
        if !dt.is_local {
            Self::from_utc_timestamp(dt.timestamp)
        } else {
            Self::from_naive_timestamp(dt.timestamp)
        }
    }
}

#[derive(Clone, Copy)]
enum DescriptionFormat {
    Plain,
    Html,
    Text,
    Other,
}

impl DescriptionFormat {
    fn of(content_type: &str) -> Self {
        let essence = content_type
            .split_once(';')
            .map_or(content_type, |(essence, _)| essence)
            .trim();
        hashify::map_ignore_case!(essence.as_bytes(), DescriptionFormat,
            "text/plain" => DescriptionFormat::Plain,
            "text/html" => DescriptionFormat::Html,
        )
        .copied()
        .unwrap_or_else(|| {
            if essence
                .get(..5)
                .is_some_and(|prefix| prefix.eq_ignore_ascii_case("text/"))
            {
                DescriptionFormat::Text
            } else {
                DescriptionFormat::Other
            }
        })
    }
}

impl ICalendarComponent {
    pub(super) fn settle_descriptions(&mut self, converted: usize) {
        let component_type = &self.component_type;
        if converted >= self.entries.len()
            || !self
                .entries
                .iter()
                .skip(converted)
                .any(|entry| entry.description_source(component_type).is_some())
        {
            return;
        }

        let mut preserved = self.entries.split_off(converted);
        let is_styled = self
            .entries
            .iter()
            .any(|entry| entry.name == ICalendarProperty::StyledDescription);
        let mut has_plain = false;
        preserved.retain(|entry| {
            let Some(source) = entry.description_source(component_type) else {
                return true;
            };
            let is_kept = is_styled && !source.is_derived();
            has_plain |= is_kept && source == DescriptionSource::Plain;
            is_kept
        });
        if has_plain {
            self.entries.retain(|entry| {
                entry.description_source(component_type) != Some(DescriptionSource::DerivedPlain)
            });
        }
        self.entries.append(&mut preserved);
    }

    pub(super) fn add_description<I: JSCalendarId, B: JSCalendarId>(
        &mut self,
        text: Cow<'_, str>,
        content_type: Option<Cow<'_, str>>,
        conversions: &mut Option<ConvertedComponent<'_, I, B>>,
        output: &mut OutputBudget,
    ) {
        let (content_type, derived) = match content_type
            .map(|content_type| (DescriptionFormat::of(&content_type), content_type))
        {
            plain @ (None | Some((DescriptionFormat::Plain, _))) => {
                let mut entry = ICalendarEntry::new(ICalendarProperty::Description)
                    .with_value(text.into_owned())
                    .import_converted(&[JSCalendarProperty::Description], conversions, output);
                if plain.is_some() {
                    entry.name = ICalendarProperty::Description;
                }
                self.entries.push(entry);
                return;
            }
            Some((DescriptionFormat::Html, content_type)) => {
                (content_type, Some(html_to_text(&text)))
            }
            Some((DescriptionFormat::Text, content_type)) => {
                (content_type, Some(text.as_ref().to_string()))
            }
            Some((DescriptionFormat::Other, content_type)) => (content_type, None),
        };

        let mut styled = ICalendarEntry::new(ICalendarProperty::StyledDescription)
            .with_param(ICalendarParameter::fmttype(content_type.into_owned()))
            .with_value(text.into_owned())
            .import_converted(&[JSCalendarProperty::Description], conversions, output);
        styled
            .params
            .retain(|param| param.name != ICalendarParameterName::Derived);
        self.entries.push(styled);
        if let Some(mut derived) = derived {
            derived.truncate(derived.trim_end().len());
            if derived.is_empty() {
                return;
            }
            self.entries.push(
                ICalendarEntry::new(ICalendarProperty::Description)
                    .with_param(ICalendarParameter::derived(true))
                    .with_value(derived),
            );
        }
    }
}
