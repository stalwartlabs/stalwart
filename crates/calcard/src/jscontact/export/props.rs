/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{
    common::{
        CalendarScale, IanaParse, IanaType, PartialDateTime, jsprop::patch::PatchIndex,
        parser::Integer,
    },
    icalendar::Uri,
    jscontact::{JSContactId, JSContactProperty, JSContactValue},
    vcard::{
        VCardGramGender, VCardKind, VCardLevel, VCardPhonetic, VCardSex, VCardValue,
        VCardValueType, ValueType,
    },
};
use jmap_tools::{JsonPointerItem, Key, Map, Value};
use std::{borrow::Cow, iter::Peekable, vec::IntoIter};

impl VCardValue {
    pub(super) fn from_components(components: Option<Vec<String>>) -> Self {
        match components {
            Some(components) if components.len() > 1 => VCardValue::Component(components),
            Some(components) => VCardValue::Text(components.into_iter().next().unwrap_or_default()),
            None => VCardValue::Text(String::new()),
        }
    }
}

const MAX_PATCHED_ITEMS: usize = 20;

pub(super) type AnniversaryDate = (PartialDateTime, Option<CalendarScale>);

pub(super) trait JSContactValueExt<I: JSContactId>: Sized {
    fn as_u32(&self) -> Option<u32>;
    fn as_pref(&self) -> Option<u32>;
    fn as_index(&self) -> Option<u32>;
    fn text_param(&self, name: &str) -> Option<Cow<'_, str>>;
    fn insert_at(
        &mut self,
        index: Option<&mut PatchIndex>,
        pointer: Peekable<IntoIter<JsonPointerItem<JSContactProperty<I>>>>,
        value: Self,
    ) -> Option<Self>;
    fn mark_own_separator(&mut self) -> bool;
    fn into_anniversary(self) -> Result<AnniversaryDate, Self>;
    fn into_vcard_value(self, value_type: &ValueType) -> Result<VCardValue, Self>;
}

impl<I, B> JSContactValueExt<I> for Value<'_, JSContactProperty<I>, JSContactValue<I, B>>
where
    I: JSContactId,
    B: JSContactId,
{
    fn as_u32(&self) -> Option<u32> {
        self.as_u64().and_then(|value| u32::try_from(value).ok())
    }

    fn as_pref(&self) -> Option<u32> {
        self.as_u32().filter(|pref| (1..=100).contains(pref))
    }

    fn as_index(&self) -> Option<u32> {
        self.as_u32().filter(|index| *index >= 1)
    }

    fn text_param(&self, name: &str) -> Option<Cow<'_, str>> {
        self.as_object_and_get(&Key::Property(JSContactProperty::Parameters))?
            .as_object()?
            .get_ignore_case(name)?
            .as_str()
    }

    fn insert_at(
        &mut self,
        index: Option<&mut PatchIndex>,
        mut pointer: Peekable<IntoIter<JsonPointerItem<JSContactProperty<I>>>>,
        value: Self,
    ) -> Option<Self> {
        let Some(item) = pointer.next() else {
            *self = value;
            return None;
        };
        let is_last = pointer.peek().is_none();

        match item {
            JsonPointerItem::Root | JsonPointerItem::Wildcard | JsonPointerItem::Invalid(_) => {}
            JsonPointerItem::Key(key) => match self {
                Value::Object(members) => {
                    let child = if matches!(pointer.peek(), Some(JsonPointerItem::Key(_))) {
                        Value::Object(Map::from(Vec::new()))
                    } else {
                        Value::Array(Vec::new())
                    };
                    let Some(index) = index else {
                        return members
                            .insert_or_get_mut(key, child)
                            .insert_at(None, pointer, value);
                    };
                    let position =
                        index
                            .key_position(members.as_vec(), &key)
                            .unwrap_or_else(|| {
                                members.insert_unchecked(key, child);
                                members.len() - 1
                            });
                    if let Some((_, item)) = members.as_mut_vec().get_mut(position) {
                        return item.insert_at(index.step(position, is_last), pointer, value);
                    }
                }
                Value::Null => {
                    let mut child = Value::Null;
                    let rejected = child.insert_at(
                        index.and_then(|index| index.step(0, is_last)),
                        pointer,
                        value,
                    );
                    *self = Value::Object(Map::from(vec![(key, child)]));
                    return rejected;
                }
                _ => {}
            },
            JsonPointerItem::Number(position) => {
                if let Some(items) = self.as_array_mut()
                    && let Ok(position) = usize::try_from(position)
                {
                    if position >= items.len() && position < MAX_PATCHED_ITEMS {
                        items.resize_with(position + 1, || Value::Null);
                    }
                    if let Some(item) = items.get_mut(position) {
                        return item.insert_at(
                            index.and_then(|index| index.step(position, is_last)),
                            pointer,
                            value,
                        );
                    }
                }
            }
        }

        Some(value)
    }

    fn mark_own_separator(&mut self) -> bool {
        let separator = Key::Property(JSContactProperty::DefaultSeparator);
        match self.as_object_mut() {
            Some(object) if !object.contains_key(&separator) => {
                object.insert_unchecked(separator, Value::Null);
                true
            }
            _ => false,
        }
    }

    fn into_anniversary(self) -> Result<AnniversaryDate, Self> {
        let mut date = PartialDateTime::default();
        let mut calendar_scale = None;
        let mut is_valid = true;
        let Some(object) = self.as_object() else {
            return Err(self);
        };

        for (key, value) in object.as_vec() {
            match key {
                Key::Property(JSContactProperty::Day) => {
                    if let Value::Number(day) = value {
                        date.day = day
                            .as_u64()
                            .filter(|day| (1..=31).contains(day))
                            .map(|day| day as u8);
                        is_valid &= date.day.is_some();
                    }
                }
                Key::Property(JSContactProperty::Month) => {
                    if let Value::Number(month) = value {
                        date.month = month
                            .as_u64()
                            .filter(|month| (1..=12).contains(month))
                            .map(|month| month as u8);
                        is_valid &= date.month.is_some();
                    }
                }
                Key::Property(JSContactProperty::Year) => {
                    if let Value::Number(year) = value {
                        date.year = year
                            .as_u64()
                            .filter(|year| *year <= 9999)
                            .map(|year| year as u16);
                        is_valid &= date.year.is_some();
                    }
                }
                Key::Property(JSContactProperty::CalendarScale) => {
                    if let Value::Element(JSContactValue::CalendarScale(scale)) = value {
                        calendar_scale = Some(scale.clone());
                    }
                }
                Key::Property(JSContactProperty::Utc) => {
                    if let Value::Element(JSContactValue::Timestamp(timestamp)) = value {
                        return Ok((PartialDateTime::from_utc_timestamp(*timestamp), None));
                    }
                }
                _ => {}
            }
        }

        if is_valid && (date.year.is_some() || date.month.is_some() || date.day.is_some()) {
            Ok((date, calendar_scale))
        } else {
            Err(self)
        }
    }

    fn into_vcard_value(self, value_type: &ValueType) -> Result<VCardValue, Self> {
        match self {
            Value::Element(e) => match e {
                JSContactValue::Timestamp(t) => Ok(VCardValue::PartialDateTime(
                    PartialDateTime::from_utc_timestamp(t),
                )),
                JSContactValue::GrammaticalGender(gender) => {
                    Ok(VCardValue::GramGender(gender.into()))
                }
                JSContactValue::Kind(kind) => VCardKind::try_from(kind)
                    .map(VCardValue::Kind)
                    .map_err(|kind| Value::Element(JSContactValue::Kind(kind))),
                JSContactValue::Level(_)
                | JSContactValue::Type(_)
                | JSContactValue::Relation(_)
                | JSContactValue::PhoneticSystem(_)
                | JSContactValue::CalendarScale(_)
                | JSContactValue::BlobId(_)
                | JSContactValue::Id(_)
                | JSContactValue::IdReference(_) => Err(Value::Element(e)),
            },
            Value::Str(s) => {
                match value_type {
                    ValueType::Kind => {
                        if let Some(kind) = VCardKind::parse(s.as_ref().as_bytes()) {
                            return Ok(VCardValue::Kind(kind));
                        }
                    }
                    ValueType::Sex => {
                        if let Some(sex) = VCardSex::parse(s.as_ref().as_bytes()) {
                            return Ok(VCardValue::Sex(sex));
                        }
                    }
                    ValueType::GramGender => {
                        if let Some(gender) = VCardGramGender::parse(s.as_ref().as_bytes()) {
                            return Ok(VCardValue::GramGender(gender));
                        }
                    }
                    ValueType::Vcard(typ) => match typ {
                        VCardValueType::Boolean => {
                            if s.eq_ignore_ascii_case("true") {
                                return Ok(VCardValue::Boolean(true));
                            } else if s.eq_ignore_ascii_case("false") {
                                return Ok(VCardValue::Boolean(false));
                            }
                        }
                        VCardValueType::Date => {
                            if let Some(dt) = PartialDateTime::parse_complete(
                                s.as_ref().as_bytes(),
                                PartialDateTime::parse_vcard_date,
                            ) {
                                return Ok(VCardValue::PartialDateTime(dt));
                            }
                        }
                        VCardValueType::DateAndOrTime => {
                            if let Some(dt) = PartialDateTime::parse_complete(
                                s.as_ref().as_bytes(),
                                PartialDateTime::parse_vcard_date_and_or_time,
                            ) {
                                return Ok(VCardValue::PartialDateTime(dt));
                            }
                        }
                        VCardValueType::DateTime => {
                            if let Some(dt) = PartialDateTime::parse_complete(
                                s.as_ref().as_bytes(),
                                PartialDateTime::parse_vcard_date_time,
                            ) {
                                return Ok(VCardValue::PartialDateTime(dt));
                            }
                        }
                        VCardValueType::Time => {
                            if let Some(dt) = PartialDateTime::parse_complete(
                                s.as_ref().as_bytes(),
                                |dt, iter| dt.parse_vcard_time(iter, false),
                            ) {
                                return Ok(VCardValue::PartialDateTime(dt));
                            }
                        }
                        VCardValueType::Timestamp => {
                            let mut dt = PartialDateTime::default();
                            if dt
                                .parse_timestamp(&mut s.as_ref().as_bytes().iter().peekable(), true)
                            {
                                return Ok(VCardValue::PartialDateTime(dt));
                            }
                        }
                        VCardValueType::UtcOffset => {
                            if let Some(dt) = PartialDateTime::parse_offset(s.as_ref().as_bytes()) {
                                return Ok(VCardValue::PartialDateTime(dt));
                            }
                        }
                        VCardValueType::Float => {
                            if let Ok(float) = s.as_ref().parse::<f64>()
                                && float.is_finite()
                            {
                                return Ok(VCardValue::Float(float));
                            }
                        }
                        VCardValueType::Integer => {
                            if let Some(integer) = Integer::parse(s.as_ref().as_bytes()) {
                                return Ok(VCardValue::Integer(integer.0));
                            }
                        }
                        VCardValueType::Uri => {
                            return Ok(match Uri::parse(s) {
                                Uri::Data(data) => VCardValue::Binary(data),
                                Uri::Location(text) => VCardValue::Text(text),
                            });
                        }
                        VCardValueType::LanguageTag | VCardValueType::Text => (),
                    },
                }

                Ok(VCardValue::Text(s.into_owned()))
            }
            Value::Bool(b) => Ok(VCardValue::Boolean(b)),
            Value::Number(n) => match n.as_i64() {
                Some(integer) => Ok(VCardValue::Integer(integer)),
                None => n
                    .as_f64()
                    .filter(|float| n.is_f64() && float.is_finite())
                    .map(VCardValue::Float)
                    .ok_or(Value::Number(n)),
            },
            value => Err(value),
        }
    }
}

impl<I, B> TryFrom<Value<'_, JSContactProperty<I>, JSContactValue<I, B>>>
    for IanaType<VCardPhonetic, String>
where
    I: JSContactId,
    B: JSContactId,
{
    type Error = ();
    fn try_from(
        value: Value<'_, JSContactProperty<I>, JSContactValue<I, B>>,
    ) -> Result<Self, Self::Error> {
        match value {
            Value::Element(JSContactValue::PhoneticSystem(system)) => {
                Ok(IanaType::Iana(system.into()))
            }
            Value::Str(text) => match VCardPhonetic::parse(text.as_ref().as_bytes()) {
                Some(phonetic) => Ok(IanaType::Iana(phonetic)),
                None => Ok(IanaType::Other(text.to_ascii_uppercase())),
            },
            _ => Err(()),
        }
    }
}

impl<I, B> TryFrom<Value<'_, JSContactProperty<I>, JSContactValue<I, B>>>
    for IanaType<VCardLevel, String>
where
    I: JSContactId,
    B: JSContactId,
{
    type Error = ();

    fn try_from(
        value: Value<'_, JSContactProperty<I>, JSContactValue<I, B>>,
    ) -> Result<Self, Self::Error> {
        match value {
            Value::Element(JSContactValue::Level(level)) => Ok(IanaType::Iana(level.into())),
            Value::Str(text) => match VCardLevel::parse(text.as_ref().as_bytes()) {
                Some(level) => Ok(IanaType::Iana(level)),
                None => Ok(IanaType::Other(text.to_ascii_uppercase())),
            },
            _ => Err(()),
        }
    }
}

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../../../stalwart-tests/unit/calcard/src/jscontact/export/props/tests.rs"]
mod tests;
