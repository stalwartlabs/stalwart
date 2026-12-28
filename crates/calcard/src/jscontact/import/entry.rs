/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{
    common::IanaString,
    jscontact::{
        JSContactId, JSContactProperty, JSContactType, JSContactValue,
        import::{EntryState, ImportedValue},
    },
    vcard::{VCardEntry, VCardParameterName, VCardValue, VCardValueType},
};
use jmap_tools::{Key, Map, Value};
use smallvec::SmallVec;
use std::{borrow::Cow, iter, mem};

const MAX_HOUR_EAST: u8 = 14;
const MAX_HOUR_WEST: u8 = 12;

impl EntryState {
    pub(super) fn new(entry: VCardEntry, keep_converted_path: bool) -> Self {
        Self {
            entry,
            converted_to: None,
            map_name: false,
            keep_converted_path,
        }
    }

    pub(super) fn take_text_value_type(&mut self) -> bool {
        let len = self.entry.params.len();
        self.entry.params.retain(|param| {
            param.name != VCardParameterName::Value
                || !param.value.as_value_type().is_some_and(|value_type| {
                    value_type.is_iana_and(|v| *v == &VCardValueType::Text)
                })
        });
        self.entry.params.len() != len
    }

    pub(super) fn move_username_to_value(&mut self) -> bool {
        if !self
            .entry
            .values
            .iter()
            .all(|value| matches!(value, VCardValue::Text(text) if text.is_empty()))
        {
            return false;
        }
        let Some(position) = self
            .entry
            .params
            .iter()
            .position(|param| param.name == VCardParameterName::Username)
        else {
            return false;
        };
        let param = self.entry.params.remove(position);
        self.entry.values =
            SmallVec::from([VCardValue::Text(param.value.into_text().into_owned())]);
        true
    }

    pub(super) fn set_map_name(&mut self) {
        self.map_name = true;
    }

    fn take_value<T>(
        &mut self,
        convert: impl FnOnce(VCardValue) -> Result<T, VCardValue>,
    ) -> Option<T> {
        let mut values = mem::take(&mut self.entry.values).into_iter();
        match convert(values.next()?) {
            Ok(value) => Some(value),
            Err(value) => {
                self.entry.values = iter::once(value).chain(values).collect();
                None
            }
        }
    }

    pub(super) fn take_string(&mut self) -> Option<Cow<'static, str>> {
        self.take_value(|value| match value {
            VCardValue::Binary(data) => Ok(Cow::Owned(data.to_unwrapped_string())),
            VCardValue::Sex(sex) => Ok(sex.as_str().into()),
            VCardValue::GramGender(gender) => Ok(gender.as_str().into()),
            VCardValue::Kind(kind) => Ok(kind.as_str().into()),
            value => value.into_joined_text().map(Cow::Owned),
        })
    }

    pub(super) fn take_text<I: JSContactId, B: JSContactId>(
        &mut self,
    ) -> Option<ImportedValue<I, B>> {
        self.take_string().map(Value::Str)
    }

    pub(super) fn take_kind<I: JSContactId, B: JSContactId>(
        &mut self,
    ) -> Option<ImportedValue<I, B>> {
        self.take_value(|value| match value {
            VCardValue::Kind(kind) => Ok(Value::Element(JSContactValue::Kind(kind.into()))),
            value => value.into_joined_text().map(|text| Value::Str(text.into())),
        })
    }

    pub(super) fn take_gram_gender<I: JSContactId, B: JSContactId>(
        &mut self,
    ) -> Option<ImportedValue<I, B>> {
        self.take_value(|value| match value {
            VCardValue::GramGender(gender) => Ok(Value::Element(
                JSContactValue::GrammaticalGender(gender.into()),
            )),
            value => value.into_joined_text().map(|text| Value::Str(text.into())),
        })
    }

    pub(super) fn take_time_zone<I: JSContactId, B: JSContactId>(
        &mut self,
    ) -> Option<ImportedValue<I, B>> {
        self.take_value(|value| match value {
            VCardValue::PartialDateTime(offset) if offset.has_zone() => {
                let max_hour = if offset.tz_minus {
                    MAX_HOUR_WEST
                } else {
                    MAX_HOUR_EAST
                };
                let hour = offset.tz_hour.unwrap_or_default();
                if hour > max_hour || offset.tz_minute.is_some_and(|minute| minute != 0) {
                    return Err(VCardValue::PartialDateTime(offset));
                }
                let zone = match hour {
                    0 => Cow::Borrowed("Etc/UTC"),
                    hour => Cow::Owned(format!(
                        "Etc/GMT{}{hour}",
                        if offset.tz_minus { "+" } else { "-" }
                    )),
                };
                Ok(Value::Str(zone))
            }
            value => value.into_joined_text().map(|text| Value::Str(text.into())),
        })
    }

    pub(super) fn timestamp<I: JSContactId, B: JSContactId>(&self) -> Option<ImportedValue<I, B>> {
        match self.entry.values.first() {
            Some(VCardValue::PartialDateTime(date)) => date
                .to_timestamp()
                .map(|timestamp| Value::Element(JSContactValue::Timestamp(timestamp))),
            _ => None,
        }
    }

    pub(super) fn anniversary<I: JSContactId, B: JSContactId>(
        &self,
    ) -> Option<ImportedValue<I, B>> {
        let Some(VCardValue::PartialDateTime(date)) = self.entry.values.first() else {
            return None;
        };
        if let Some(timestamp) = date.to_timestamp() {
            return Some(Value::Object(Map::from(vec![
                (
                    Key::Property(JSContactProperty::Type),
                    Value::Element(JSContactValue::Type(JSContactType::Timestamp)),
                ),
                (
                    Key::Property(JSContactProperty::Utc),
                    Value::Element(JSContactValue::Timestamp(timestamp)),
                ),
            ])));
        }

        let parts = [
            (JSContactProperty::Year, date.year.map(u64::from)),
            (JSContactProperty::Month, date.month.map(u64::from)),
            (JSContactProperty::Day, date.day.map(u64::from)),
        ];
        if parts.iter().all(|(_, part)| part.is_none()) {
            return None;
        }
        let mut object = Vec::with_capacity(parts.len() + 1);
        object.push((
            Key::Property(JSContactProperty::Type),
            Value::Element(JSContactValue::Type(JSContactType::PartialDate)),
        ));
        object.extend(parts.into_iter().filter_map(|(property, part)| {
            part.map(|part| (Key::Property(property), Value::Number(part.into())))
        }));
        Some(Value::Object(Map::from(object)))
    }

    pub(super) fn non_default_language(&self, default_language: Option<&str>) -> Option<&str> {
        self.entry.language().filter(|lang| {
            default_language.is_none_or(|default| !default.eq_ignore_ascii_case(lang))
        })
    }
}

impl VCardValue {
    fn into_joined_text(self) -> Result<String, Self> {
        match self {
            VCardValue::Text(text) => Ok(text),
            VCardValue::Component(texts) => Ok(texts.join(",")),
            other => Err(other),
        }
    }
}
