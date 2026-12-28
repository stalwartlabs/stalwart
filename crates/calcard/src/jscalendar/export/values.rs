/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{
    common::{export::OutputBudget, timezone::ZonedDateTime},
    icalendar::{
        ICalendarClassification, ICalendarComponent, ICalendarEntry, ICalendarParameter,
        ICalendarParameterName, ICalendarParameterValue, ICalendarProperty, ICalendarValue,
        ICalendarValueType,
    },
    jscalendar::{
        JSCalendarId, JSCalendarPrivacy, JSCalendarProperty, JSCalendarValue,
        export::ConvertedComponent,
    },
};
use jmap_tools::{Key, Map, Value};
use std::{ops::RangeInclusive, slice};

impl ICalendarEntry {
    pub(super) fn with_value_type(mut self, value_type: ICalendarValueType) -> Self {
        if !self.has_parameter(&ICalendarParameterName::Value) {
            self.params.push(ICalendarParameter::value(value_type));
        }
        self
    }

    pub(super) fn with_uri_value_type(self) -> Self {
        if matches!(
            self.name,
            ICalendarProperty::Conference
                | ICalendarProperty::Coordinates
                | ICalendarProperty::Image
                | ICalendarProperty::Link
        ) && matches!(self.values.first(), Some(ICalendarValue::Uri(_)))
        {
            self.with_value_type(ICalendarValueType::Uri)
        } else {
            self
        }
    }

    pub(super) fn add_set_params<I: JSCalendarId, B: JSCalendarId>(
        &mut self,
        name: ICalendarParameterName,
        set: Map<'_, JSCalendarProperty<I>, JSCalendarValue<I, B>>,
        known_value: impl Fn(&JSCalendarProperty<I>) -> Option<ICalendarParameterValue>,
    ) -> Vec<Key<'static, JSCalendarProperty<I>>> {
        let mut vendor_values = Vec::new();
        for key in set.into_expanded_boolean_set() {
            let known = match &key {
                Key::Property(property) => known_value(property),
                _ => None,
            };
            let value = match known {
                Some(value) => value,
                None if key.to_string().is_param_token() => {
                    ICalendarParameterValue::Text(key.into_string())
                }
                None => {
                    vendor_values.push(key.into_owned());
                    continue;
                }
            };
            self.params
                .push(ICalendarParameter::new(name.clone(), value));
        }
        vendor_values
    }
}

impl ICalendarValue {
    pub(super) fn geo(text: &str) -> Option<[Self; 2]> {
        let (latitude, longitude) = text.strip_prefix("geo:")?.trim().split_once(',')?;
        let latitude = latitude.parse::<f64>().ok().filter(|v| v.is_finite())?;
        let longitude = longitude.parse::<f64>().ok().filter(|v| v.is_finite())?;
        Some([
            ICalendarValue::Float(latitude),
            ICalendarValue::Float(longitude),
        ])
    }
}

pub(super) trait ParameterText {
    fn is_param_token(&self) -> bool;
    fn is_data_uri(&self) -> bool;
    fn is_link_relation_type(&self) -> bool;
}

impl ParameterText for str {
    fn is_param_token(&self) -> bool {
        !self.is_empty()
            && self
                .bytes()
                .all(|ch| ch.is_ascii_alphanumeric() || ch == b'-')
    }

    fn is_data_uri(&self) -> bool {
        self.get(..5)
            .is_some_and(|scheme| scheme.eq_ignore_ascii_case("data:"))
    }

    fn is_link_relation_type(&self) -> bool {
        self.is_param_token()
            || self.split_once(':').is_some_and(|(scheme, _)| {
                scheme
                    .bytes()
                    .next()
                    .is_some_and(|first| first.is_ascii_alphabetic())
                    && scheme
                        .bytes()
                        .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, b'+' | b'-' | b'.'))
            })
    }
}

impl ICalendarComponent {
    pub(super) fn push_converted<I: JSCalendarId, B: JSCalendarId>(
        &mut self,
        entry: ICalendarEntry,
        property: &JSCalendarProperty<I>,
        conversions: &mut Option<ConvertedComponent<'_, I, B>>,
        output: &mut OutputBudget,
    ) {
        self.entries
            .push(entry.import_converted(slice::from_ref(property), conversions, output));
    }

    pub(super) fn push_date<I: JSCalendarId, B: JSCalendarId>(
        &mut self,
        name: ICalendarProperty,
        dt: ZonedDateTime,
        is_date: bool,
        property: &JSCalendarProperty<I>,
        conversions: &mut Option<ConvertedComponent<'_, I, B>>,
        output: &mut OutputBudget,
    ) {
        self.entries.push(
            ICalendarEntry::new(name)
                .import_converted(slice::from_ref(property), conversions, output)
                .with_date(dt, is_date),
        );
    }

    pub(super) fn import_integer<I: JSCalendarId, B: JSCalendarId>(
        &mut self,
        name: ICalendarProperty,
        number: Value<'_, JSCalendarProperty<I>, JSCalendarValue<I, B>>,
        range: RangeInclusive<i64>,
        property: &JSCalendarProperty<I>,
        conversions: &mut Option<ConvertedComponent<'_, I, B>>,
        output: &mut OutputBudget,
    ) {
        if let Some(integer) = number.as_i64().filter(|integer| range.contains(integer)) {
            self.push_converted(
                ICalendarEntry::new(name).with_value(integer),
                property,
                conversions,
                output,
            );
        } else {
            self.insert_jsprop(output, &[property.to_string().as_ref()], number);
        }
    }

    pub(super) fn import_privacy<I: JSCalendarId, B: JSCalendarId>(
        &mut self,
        privacy: Option<JSCalendarPrivacy>,
        is_unknown: bool,
        conversions: &mut Option<ConvertedComponent<'_, I, B>>,
        output: &mut OutputBudget,
    ) {
        let has_preserved_class = conversions.as_mut().is_some_and(|conversions| {
            conversions
                .retain_class_property(!is_unknown && privacy == Some(JSCalendarPrivacy::Private))
        });

        if !has_preserved_class && let Some(privacy) = privacy {
            let mut entry = ICalendarEntry::new(ICalendarProperty::Class)
                .with_value(ICalendarClassification::from(privacy));
            if is_unknown {
                entry.add_param(ICalendarParameter::derived(true));
            }
            self.push_converted(entry, &JSCalendarProperty::Privacy, conversions, output);
        }
    }
}
