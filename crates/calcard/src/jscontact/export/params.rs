/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{
    common::{IanaParse, IanaType, jsprop::converted::ConvertedQuery},
    jscontact::{
        Context, Feature, JSContactId, JSContactProperty, JSContactValue,
        export::{State, props::JSContactValueExt},
    },
    vcard::{
        VCard, VCardEntry, VCardParameter, VCardProperty, VCardType, VCardValueType, ValueType,
    },
};
use jmap_tools::{Element, JsonPointer, Key, Property, Value};
use smallvec::SmallVec;
use std::{borrow::Cow, mem, str::FromStr};

impl<I: JSContactId> JSContactProperty<I> {
    fn is_label(&self) -> bool {
        matches!(self, JSContactProperty::Label)
    }
}

impl<'x, I, B> State<'x, I, B>
where
    I: JSContactId,
    B: JSContactId,
{
    pub(super) fn insert_vcard(&mut self, path: &[JSContactProperty<I>], mut entry: VCardEntry) {
        let id = if matches!(entry.name, VCardProperty::Member | VCardProperty::Related) {
            entry.values.first().and_then(|value| value.as_text())
        } else {
            entry.prop_id()
        };
        if let Some(converted) = self.take_converted(path, id) {
            entry.import_converted_properties(converted, &mut self.output);
        }
        self.push_entry(entry);
    }

    pub(super) fn insert_member(&mut self, position: usize, mut entry: VCardEntry) {
        if let Some((_, value)) = self.converted_props.get_mut(position)
            && !matches!(value, Value::Null)
        {
            entry.import_converted_properties(mem::take(value), &mut self.output);
            self.converted_props_count += 1;
        }
        self.push_entry(entry);
    }

    pub(super) fn push_entry(&mut self, mut entry: VCardEntry) {
        if let Some(lang) = &self.language {
            if !self.output.take(lang.len()) {
                return;
            }
            entry.params.push(VCardParameter::language(lang.clone()));
        }

        self.vcard.entries.push(entry);
    }

    fn take_converted(
        &mut self,
        path: &[JSContactProperty<I>],
        id: Option<&str>,
    ) -> Option<Value<'x, JSContactProperty<I>, JSContactValue<I, B>>> {
        if self.converted_props_count >= self.converted_props.len()
            || path
                .first()
                .is_some_and(|head| !self.converted_heads.contains_key(head))
        {
            return None;
        }

        let query = ConvertedQuery {
            language: self.language.as_deref(),
            path,
            id,
            id_position: match path.first() {
                Some(JSContactProperty::SpeakToAs) => 2,
                _ => 1,
            },
            excluded: Some(JSContactProperty::is_label),
        };
        let candidates = self.converted_lookup.candidates(
            &self.converted_props,
            Some(&JSContactProperty::Localizations),
            &query,
        );
        let mut matched_once = false;
        for (keys, value) in self.converted_props.get_mut(candidates).unwrap_or_default() {
            let is_localized_key = keys
                .first()
                .is_some_and(|k| matches!(k, Key::Property(JSContactProperty::Localizations)));

            if let Some(lang) = &self.language {
                if !is_localized_key || keys.get(1).is_none_or(|k| *k != lang.as_str()) {
                    continue;
                }
            } else if is_localized_key {
                continue;
            }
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
                self.converted_props_count += 1;
                return Some(mem::take(value));
            }
        }
        None
    }

    pub(super) fn insert_unknown_member(
        &mut self,
        collection: &JSContactProperty<I>,
        id: &Key<'_, JSContactProperty<I>>,
        member: &Key<'_, JSContactProperty<I>>,
        value: Value<'x, JSContactProperty<I>, JSContactValue<I, B>>,
    ) {
        let value = match (member, value) {
            (Key::Property(JSContactProperty::Label), Value::Str(label)) => {
                match self.insert_label(collection, id, label.into_owned()) {
                    Ok(()) => return,
                    Err(label) => Value::Str(label.into()),
                }
            }
            (_, value) => value,
        };
        self.insert_jsprop(
            &[
                collection.to_string().as_ref(),
                id.to_string().as_ref(),
                member.to_string().as_ref(),
            ],
            value,
        );
    }

    pub(super) fn insert_label(
        &mut self,
        collection: &JSContactProperty<I>,
        id: &Key<'_, JSContactProperty<I>>,
        label: String,
    ) -> Result<(), String> {
        let Some(position) = self
            .converted_position(collection.clone(), id, JSContactProperty::Label)
            .filter(|_| self.language.is_none())
        else {
            return Err(label);
        };
        self.insert_member(
            position,
            VCardEntry::new(VCardProperty::Other("X-ABLabel".into())).with_value(label),
        );
        Ok(())
    }

    pub(super) fn converted_position(
        &self,
        head: JSContactProperty<I>,
        id: &Key<'_, JSContactProperty<I>>,
        property: JSContactProperty<I>,
    ) -> Option<usize> {
        let path = [Key::Property(head), id.clone(), Key::Property(property)];
        self.converted_props
            .binary_search_by(|(keys, _)| keys.as_slice().cmp(path.as_slice()))
            .ok()
    }

    pub(super) fn convert_types(
        &mut self,
        vcard_property: &VCardProperty,
        [property, id]: [&str; 2],
        bucket: JSContactProperty<I>,
        value: Value<'x, JSContactProperty<I>, JSContactValue<I, B>>,
        params: &mut Vec<VCardParameter>,
    ) {
        let mut has_mapped = false;
        let mut has_unmapped = false;
        let mut has_unquotable_key = false;

        let is_mapped =
            |key: &Key<'_, JSContactProperty<I>>,
             value: &Value<'x, JSContactProperty<I>, JSContactValue<I, B>>| {
                value.as_bool() == Some(true)
                    && bucket
                        .vcard_type(vcard_property, key.to_string().as_ref())
                        .is_some()
            };

        for (key, item) in value.as_object().into_iter().flat_map(|obj| obj.iter()) {
            let key = key.to_string();
            match bucket
                .vcard_type(vcard_property, key.as_ref())
                .filter(|_| item.as_bool() == Some(true))
            {
                Some(typ) => {
                    params.push(VCardParameter::typ(typ));
                    has_mapped = true;
                }
                None => {
                    has_unmapped = true;
                    has_unquotable_key |= key
                        .chars()
                        .any(|ch| ch.is_control() || matches!(ch, '"' | '\\'));
                }
            }
        }

        if !has_unmapped {
            return;
        }

        let bucket_name = bucket.to_string();
        if has_mapped && !has_unquotable_key && self.language.is_none() {
            for (key, item) in value.into_expanded_object() {
                if !is_mapped(&key, &item) {
                    self.insert_jsprop(
                        &[property, id, bucket_name.as_ref(), key.to_string().as_ref()],
                        item,
                    );
                }
            }
        } else {
            self.insert_jsprop(
                &[property, id, bucket_name.as_ref()],
                Value::Object(value.into_expanded_object().collect()),
            );
        }
    }

    pub(super) fn insert_jsprop(
        &mut self,
        path: &[&str],
        value: Value<'x, JSContactProperty<I>, JSContactValue<I, B>>,
    ) {
        let path_len = path.iter().map(|item| item.len()).sum::<usize>()
            + self.language.as_ref().map_or(0, String::len);
        if !self.output.take(path_len) {
            return;
        }
        let pointer = JsonPointer::<JSContactProperty<I>>::encode(path);
        match self.language.clone() {
            Some(language) => self.insert_localized_jsprop(language, pointer, value),
            None => self.vcard.entries.push(VCardEntry::jsprop(pointer, &value)),
        }
    }

    pub(super) fn import_properties(
        &mut self,
        props: Vec<Value<'x, JSContactProperty<I>, JSContactValue<I, B>>>,
    ) {
        for prop in props.into_iter().flat_map(|prop| prop.into_array()) {
            let mut prop = prop.into_iter();
            let Some(name) = prop
                .next()
                .and_then(|v| v.into_string())
                .map(|name| {
                    VCardProperty::parse(name.as_bytes()).unwrap_or_else(|| {
                        let mut name = name.into_owned();
                        name.make_ascii_uppercase();
                        VCardProperty::Other(name)
                    })
                })
                .filter(|name| !matches!(name, VCardProperty::Begin | VCardProperty::End))
            else {
                continue;
            };
            let Some(params) = prop.next() else {
                continue;
            };
            let Some(value_type) = prop.next().and_then(|v| v.into_string()).map(|v| {
                match VCardValueType::parse(v.as_bytes()) {
                    Some(v) => (name.jcard_type() != Some(v)).then_some(IanaType::Iana(v)),
                    None if v.eq_ignore_ascii_case("unknown") => None,
                    None => Some(IanaType::Other(v.to_ascii_uppercase())),
                }
            }) else {
                continue;
            };

            let convert_type = match &value_type {
                Some(IanaType::Iana(value_type)) => ValueType::Vcard(*value_type),
                Some(IanaType::Other(_)) => ValueType::Vcard(VCardValueType::Text),
                None => name.default_types().0,
            };

            let Some(values) = prop.next().and_then(|v| match v {
                Value::Array(arr) => Some(
                    arr.into_iter()
                        .filter_map(|v| v.into_vcard_value(&convert_type).ok())
                        .collect::<SmallVec<_, 1>>(),
                ),
                v => v
                    .into_vcard_value(&convert_type)
                    .ok()
                    .map(|v| SmallVec::from([v])),
            }) else {
                continue;
            };

            let mut entry = VCardEntry::new(name);
            entry.import_jcard_params(params, &mut self.output);
            entry.values = values;
            if let Some(value_type) = value_type {
                entry.params.push(VCardParameter::value(value_type));
            }
            self.vcard.entries.push(entry);
        }
    }

    pub(super) fn into_vcard(self) -> VCard {
        self.vcard
    }
}

impl VCardEntry {
    pub(super) fn jsprop<I: JSContactId, B: JSContactId>(
        pointer: String,
        value: &Value<'_, JSContactProperty<I>, JSContactValue<I, B>>,
    ) -> Self {
        VCardEntry::new(VCardProperty::Jsprop)
            .with_param(VCardParameter::jsptr(pointer))
            .with_value(serde_json::to_string(value).unwrap_or_default())
    }
}

impl<I: JSContactId> JSContactProperty<I> {
    fn vcard_type(&self, property: &VCardProperty, key: &str) -> Option<VCardType> {
        match self {
            JSContactProperty::Features => match VCardType::parse(key.as_bytes()) {
                Some(typ) => Feature::from_vcard_type(property, &typ)
                    .is_some_and(|feature| feature.as_str() == key)
                    .then_some(typ),
                None => Feature::from_vcard_type(property, &VCardType::Cell)
                    .is_some_and(|feature| feature.as_str() == key)
                    .then_some(VCardType::Cell),
            },
            JSContactProperty::Contexts => match Context::from_str(key).ok()? {
                Context::Private => Some(VCardType::Home),
                Context::Work => Some(VCardType::Work),
                Context::Billing if property == &VCardProperty::Adr => Some(VCardType::Billing),
                Context::Delivery if property == &VCardProperty::Adr => Some(VCardType::Delivery),
                Context::Billing | Context::Delivery => None,
            },
            _ => None,
        }
    }
}

pub(crate) enum ParamValue<'x> {
    Text(Cow<'x, str>),
    Number(i64),
    Bool(bool),
}

impl<'x> ParamValue<'x> {
    pub(crate) fn try_from_value<P: Property, E: Element>(value: Value<'x, P, E>) -> Option<Self> {
        match value {
            Value::Str(s) => Some(Self::Text(s)),
            Value::Number(n) => Some(match n.as_i64() {
                Some(number) => Self::Number(number),
                None => Self::Text(Value::<P, E>::Number(n).to_string().into()),
            }),
            Value::Bool(b) => Some(Self::Bool(b)),
            Value::Element(e) => Some(Self::Text(e.to_cow().to_string().into())),
            _ => None,
        }
    }

    pub(crate) fn into_string(self) -> Cow<'x, str> {
        match self {
            Self::Text(s) => s,
            Self::Number(n) => n.to_string().into(),
            Self::Bool(b) => if b { "true" } else { "false" }.to_string().into(),
        }
    }

    pub(crate) fn into_number(self) -> Result<i64, Self> {
        match self {
            Self::Number(n) => Ok(n),
            Self::Text(s) => s.parse().map_err(|_| Self::Text(s)),
            _ => Err(self),
        }
    }
}

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../../../stalwart-tests/unit/calcard/src/jscontact/export/params/tests.rs"]
mod tests;
