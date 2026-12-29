/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{
    common::{
        IanaString, IanaType,
        jsprop::text::{IntoAsciiLowercase, PointerString},
    },
    jscontact::{
        JSContactId, JSContactProperty, JSContactValue,
        import::{
            EntryState, ImportedMap, ImportedValue, State, VCardConvertedProperty, VCardParams,
        },
    },
    vcard::{VCardParameterName, VCardProperty, VCardValue, VCardValueType},
};
use jmap_tools::{Key, Map, Property, Value};
use smallvec::SmallVec;
use std::{borrow::Cow, mem};

impl EntryState {
    fn has_conversion_params(&self) -> bool {
        self.map_name || !self.entry.params.is_empty() || self.entry.group.is_some()
    }

    fn take_params<I: JSContactId, B: JSContactId>(
        &mut self,
        params: &mut VCardParams<I, B>,
        value_type: &mut Option<IanaType<VCardValueType, String>>,
    ) {
        if self.entry.params.is_empty() && self.entry.group.is_none() {
            return;
        }

        for param in mem::take(&mut self.entry.params) {
            let value = match &param.name {
                VCardParameterName::Value => {
                    if let Some(v) = param.value.into_value_type() {
                        *value_type = Some(v);
                    }
                    continue;
                }

                VCardParameterName::Created => {
                    let Some(IanaType::Iana(timestamp)) = param.value.into_timestamp() else {
                        continue;
                    };

                    Value::Element(JSContactValue::Timestamp(timestamp))
                }
                VCardParameterName::Group => continue,
                VCardParameterName::Other(name) if name.eq_ignore_ascii_case("group") => continue,
                _ => Value::Str(param.value.into_text()),
            };

            params.push(param.name, value);
        }

        if let Some(group) = self.entry.group.take() {
            params.set(VCardParameterName::Group, vec![group.into()]);
        }
    }

    pub(super) fn set_converted_to(&mut self, converted_to: impl FnOnce() -> String) {
        self.converted_to = Some(
            if self.keep_converted_path && self.has_conversion_params() {
                converted_to()
            } else {
                String::new()
            },
        );
    }

    pub(super) fn set_converted_to_path<I: JSContactId>(&mut self, path: &[JSContactProperty<I>]) {
        self.set_converted_to(|| {
            let path = path
                .iter()
                .map(Property::to_cow)
                .collect::<SmallVec<_, 4>>();
            String::from_pointer(path.iter().map(Cow::as_ref))
        });
    }

    pub(super) fn set_converted_to_member<I: JSContactId>(
        &mut self,
        collection: &JSContactProperty<I>,
        id: &str,
        path: &[JSContactProperty<I>],
    ) {
        self.set_converted_to(|| {
            let path = [collection.to_cow(), Cow::Borrowed(id)]
                .into_iter()
                .chain(path.iter().map(|property| property.to_cow()))
                .collect::<SmallVec<_, 4>>();
            String::from_pointer(path.iter().map(Cow::as_ref))
        });
    }

    pub(super) fn set_converted_to_localization<I: JSContactId>(
        &mut self,
        language: &str,
        path: &str,
    ) {
        self.set_converted_to(|| {
            String::from_pointer([
                JSContactProperty::Localizations::<I>.to_cow().as_ref(),
                language,
                path,
            ])
        });
    }
}

impl<I, B> State<I, B>
where
    I: JSContactId,
    B: JSContactId,
{
    pub(super) fn add_conversion_props(&mut self, mut entry: EntryState) {
        if !self.include_vcard_converted {
            return;
        }
        match entry.converted_to.take() {
            Some(converted_to) if entry.has_conversion_params() => {
                self.add_converted_property(converted_to, entry);
            }
            Some(_) => {}
            None => self.vcard_properties.push(entry.into_jcard()),
        }
    }

    fn add_converted_property(&mut self, converted_to: String, mut entry: EntryState) {
        let mut value_type = None;
        if let Some(property) = self.vcard_converted_properties.get_mut(&converted_to) {
            entry.take_params(&mut property.params, &mut value_type);
            return;
        }
        let mut params = VCardParams::default();
        entry.take_params(&mut params, &mut value_type);
        let default_type = entry.entry.name.default_types().0.unwrap_vcard();
        if let Some(value_type) = value_type.filter(|v| !v.is_iana_and(|v| *v == default_type)) {
            params.set(
                VCardParameterName::Value,
                vec![Value::Str(value_type.into_string())],
            );
        }
        if !params.0.is_empty() || entry.map_name {
            self.vcard_converted_properties.push(
                converted_to,
                VCardConvertedProperty {
                    name: entry.map_name.then_some(entry.entry.name),
                    params,
                },
            );
        }
    }
}

impl EntryState {
    fn into_jcard<I: JSContactId, B: JSContactId>(mut self) -> ImportedValue<I, B> {
        let mut value_type = None;
        let mut params = VCardParams::default();
        self.take_params(&mut params, &mut value_type);
        if matches!(self.entry.values.first(), Some(VCardValue::Binary(_))) {
            value_type = Some(IanaType::Iana(VCardValueType::Uri));
        }
        let default_type = self.entry.name.default_types().0.unwrap_vcard();
        let format_type = value_type
            .as_ref()
            .filter(|v| !v.is_iana_and(|v| *v == default_type));

        let mut values = self.entry.values.into_iter();
        let values = match (values.next(), values.len()) {
            (Some(value), 0) => value.into_jscontact_value(format_type),
            (first, _) => Value::Array(
                first
                    .into_iter()
                    .chain(values)
                    .map(|value| value.into_jscontact_value(format_type))
                    .collect(),
            ),
        };
        let value_type = value_type.or_else(|| {
            self.entry
                .name
                .jcard_type()
                .filter(|default_type| !default_type.is_date_or_time())
                .map(IanaType::Iana)
        });
        Value::Array(vec![
            Value::Str(self.entry.name.into_string().into_ascii_lowercase().into()),
            Value::Object(params.into_object().unwrap_or_else(Map::new)),
            Value::Str(value_type.map_or(Cow::Borrowed("unknown"), |value_type| {
                value_type.into_string().into_ascii_lowercase().into()
            })),
            values,
        ])
    }
}

impl<I: JSContactId, B: JSContactId> VCardConvertedProperty<I, B> {
    pub(super) fn into_object(self) -> ImportedMap<I, B> {
        let mut object = Map::from(Vec::with_capacity(2));
        if let Some(params) = self.params.into_object() {
            object.insert_unchecked(
                Key::Property(JSContactProperty::Parameters),
                Value::Object(params),
            );
        }
        if let Some(name) = self.name {
            object.insert_unchecked(
                Key::Property(JSContactProperty::Name),
                Value::Str(name.as_str().to_ascii_lowercase().into()),
            );
        }
        object
    }
}

impl<I: JSContactId, B: JSContactId> VCardParams<I, B> {
    fn push(&mut self, name: VCardParameterName, value: ImportedValue<I, B>) {
        match self.0.get_mut(&name) {
            Some(values) => values.push(value),
            None => self.0.push(name, vec![value]),
        }
    }

    fn set(&mut self, name: VCardParameterName, values: Vec<ImportedValue<I, B>>) {
        self.0.insert(name, values);
    }

    fn into_object(self) -> Option<ImportedMap<I, B>> {
        if self.0.is_empty() {
            return None;
        }
        let mut object = Map::from(Vec::with_capacity(self.0.len()));
        for (name, values) in self.0 {
            let value = match <[_; 1]>::try_from(values) {
                Ok([value]) => value,
                Err(values) => Value::Array(values),
            };
            object.insert_unchecked(Key::Owned(name.into_string().into_ascii_lowercase()), value);
        }
        Some(object)
    }
}

impl VCardProperty {
    pub(in crate::jscontact) fn jcard_type(&self) -> Option<VCardValueType> {
        match self {
            VCardProperty::Other(_) => None,
            VCardProperty::Tz => Some(VCardValueType::Text),
            VCardProperty::Lang => Some(VCardValueType::LanguageTag),
            name => Some(name.default_types().0.unwrap_vcard()),
        }
    }
}

impl VCardValueType {
    fn is_date_or_time(&self) -> bool {
        matches!(
            self,
            VCardValueType::Date
                | VCardValueType::DateAndOrTime
                | VCardValueType::DateTime
                | VCardValueType::Time
                | VCardValueType::Timestamp
                | VCardValueType::UtcOffset
        )
    }
}

impl VCardValue {
    fn into_jscontact_value<I: JSContactId, B: JSContactId>(
        self,
        value_type: Option<&IanaType<VCardValueType, String>>,
    ) -> ImportedValue<I, B> {
        match self {
            VCardValue::Text(v) => Value::Str(v.into()),
            VCardValue::Component(v) => Value::Str(v.join(",").into()),
            VCardValue::Integer(v) => Value::Number(v.into()),
            VCardValue::Float(v) => Value::Number(v.into()),
            VCardValue::Boolean(v) => Value::Bool(v),
            VCardValue::PartialDateTime(v) => {
                let mut out = String::new();
                let _ = v.format_as_vcard(
                    &mut out,
                    value_type
                        .and_then(|v| v.iana())
                        .unwrap_or(if v.has_date() && v.has_time() {
                            &VCardValueType::Timestamp
                        } else {
                            &VCardValueType::DateAndOrTime
                        }),
                );
                Value::Str(out.into())
            }
            VCardValue::Binary(v) => Value::Str(v.to_unwrapped_string().into()),
            VCardValue::Sex(v) => Value::Str(v.as_str().into()),
            VCardValue::GramGender(v) => Value::Str(v.as_str().into()),
            VCardValue::Kind(v) => Value::Str(v.as_str().into()),
        }
    }
}
