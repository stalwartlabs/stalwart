/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{
    common::{IanaType, jsprop::MAX_ID_LENGTH},
    jscontact::{
        Context, Feature, JSContactId, JSContactKind, JSContactProperty, JSContactValue,
        import::{ExtractedParams, ImportedMember},
    },
    vcard::{
        VCardEntry, VCardParameter, VCardParameterName, VCardParameterValue, VCardProperty,
        VCardType,
    },
};
use jmap_tools::{Key, Map, Value};
use std::mem;

impl Feature {
    pub(crate) fn from_vcard_type(property: &VCardProperty, typ: &VCardType) -> Option<Self> {
        match (property, typ) {
            (VCardProperty::Tel, VCardType::Cell) => Some(Feature::Mobile),
            (VCardProperty::Tel, VCardType::Fax) => Some(Feature::Fax),
            (VCardProperty::Tel, VCardType::MainNumber) => Some(Feature::MainNumber),
            (VCardProperty::Tel, VCardType::Pager) => Some(Feature::Pager),
            (VCardProperty::Tel, VCardType::Text) => Some(Feature::Text),
            (VCardProperty::Tel, VCardType::Textphone) => Some(Feature::TextPhone),
            (VCardProperty::Tel, VCardType::Video) => Some(Feature::Video),
            (VCardProperty::Tel, VCardType::Voice) => Some(Feature::Voice),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum TypeConversion {
    Context(Context),
    Feature(Feature),
}

impl TypeConversion {
    pub(super) fn from_vcard_type(property: &VCardProperty, typ: &VCardType) -> Option<Self> {
        if let Some(feature) = Feature::from_vcard_type(property, typ) {
            return Some(TypeConversion::Feature(feature));
        }
        let context = match typ {
            VCardType::Home => Context::Private,
            VCardType::Work => Context::Work,
            VCardType::Billing if property == &VCardProperty::Adr => Context::Billing,
            VCardType::Delivery if property == &VCardProperty::Adr => Context::Delivery,
            _ => return None,
        };
        Some(TypeConversion::Context(context))
    }
}

impl VCardParameter {
    pub(super) fn take_value(&mut self) -> VCardParameterValue {
        mem::replace(&mut self.value, VCardParameterValue::Null)
    }

    pub(super) fn as_media_type(&self) -> Option<&str> {
        match (&self.name, &self.value) {
            (VCardParameterName::Mediatype, VCardParameterValue::Text(media_type))
                if !media_type.is_empty() =>
            {
                Some(media_type)
            }
            _ => None,
        }
    }
}

impl ExtractedParams {
    pub(super) fn extract(
        &mut self,
        entry: &mut VCardEntry,
        names: &[VCardParameterName],
        default_language: Option<&str>,
    ) {
        let property = &entry.name;
        entry
            .params
            .retain_mut(|param| !self.take(param, property, names, default_language));
    }

    fn take(
        &mut self,
        param: &mut VCardParameter,
        property: &VCardProperty,
        names: &[VCardParameterName],
        default_language: Option<&str>,
    ) -> bool {
        match &param.name {
            VCardParameterName::Language => {
                let language = param.take_value().into_text().to_ascii_lowercase();
                if self.language.is_none()
                    && default_language != Some(language.as_str())
                    && names.contains(&VCardParameterName::Language)
                {
                    self.language = Some(language);
                    return true;
                }
                param.value = VCardParameterValue::Text(language);
                return false;
            }
            VCardParameterName::Altid => {
                if self.alt_id.is_none() {
                    self.alt_id = param.value.as_text().map(str::to_string);
                }
                return false;
            }
            name if !names.contains(name) => return false,
            VCardParameterName::Pref if self.pref.is_none() => {
                self.pref = param.value.as_integer().and_then(IanaType::into_iana);
            }
            VCardParameterName::Index if self.index.is_none() => {
                self.index = param.value.as_integer().and_then(IanaType::into_iana);
            }
            VCardParameterName::Created if self.created.is_none() => {
                self.created = param
                    .take_value()
                    .into_timestamp()
                    .and_then(IanaType::into_iana);
            }
            VCardParameterName::Calscale if self.calscale.is_none() => {
                self.calscale = param.take_value().into_calscale();
            }
            VCardParameterName::Level if self.level.is_none() => {
                self.level = param.take_value().into_level();
            }
            VCardParameterName::Phonetic if self.phonetic_system.is_none() => {
                self.phonetic_system = param.take_value().into_phonetic();
            }
            VCardParameterName::PropId if self.prop_id.is_none() => {
                let prop_id = param.take_value().into_text();
                if prop_id.len() <= MAX_ID_LENGTH {
                    self.prop_id = Some(prop_id.into_owned());
                }
            }
            VCardParameterName::Jscomps => {
                if let Some(jscomps) = param.take_value().into_jscomps() {
                    self.jscomps = jscomps;
                }
            }
            VCardParameterName::Type => return self.take_type(param, property, names),
            name => {
                let Some(text @ None) = self.text_mut(name) else {
                    return false;
                };
                *text = Some(param.take_value().into_text().into_owned());
            }
        }
        true
    }

    fn text_mut(&mut self, name: &VCardParameterName) -> Option<&mut Option<String>> {
        Some(match name {
            VCardParameterName::Author => &mut self.author,
            VCardParameterName::AuthorName => &mut self.author_name,
            VCardParameterName::Mediatype => &mut self.media_type,
            VCardParameterName::SortAs => &mut self.sort_as,
            VCardParameterName::Geo => &mut self.geo,
            VCardParameterName::Tz => &mut self.tz,
            VCardParameterName::Cc => &mut self.country_code,
            VCardParameterName::Label => &mut self.label,
            VCardParameterName::Script => &mut self.phonetic_script,
            VCardParameterName::ServiceType => &mut self.service_type,
            VCardParameterName::Username => &mut self.username,
            _ => return None,
        })
    }

    fn take_type(
        &mut self,
        param: &mut VCardParameter,
        property: &VCardProperty,
        names: &[VCardParameterName],
    ) -> bool {
        if matches!(property, VCardProperty::Related) {
            self.types.extend(param.take_value().into_type());
            return true;
        }
        match &param.value {
            VCardParameterValue::Type(typ) => {
                let conversion = TypeConversion::from_vcard_type(property, typ);
                self.type_conversions.extend(conversion);
                conversion.is_some()
            }
            VCardParameterValue::Text(text)
                if self.pref.is_none()
                    && names.contains(&VCardParameterName::Pref)
                    && text.eq_ignore_ascii_case("pref") =>
            {
                self.pref = Some(1);
                true
            }
            _ => false,
        }
    }

    pub(super) fn members<I: JSContactId, B: JSContactId>(
        &mut self,
        property: &VCardProperty,
    ) -> ParamMembers<'_, I, B> {
        let mut contexts: Option<Vec<ImportedMember<I, B>>> = None;
        let mut features: Option<Vec<ImportedMember<I, B>>> = None;

        for conversion in mem::take(&mut self.type_conversions) {
            let (keys, key) = match conversion {
                TypeConversion::Context(context) => (
                    contexts.get_or_insert_default(),
                    Key::Property(JSContactProperty::Context(context)),
                ),
                TypeConversion::Feature(feature) => (
                    features.get_or_insert_default(),
                    Key::Property(JSContactProperty::Feature(feature)),
                ),
            };
            if keys.iter().all(|(existing, _)| existing != &key) {
                keys.push((key, Value::Bool(true)));
            }
        }

        ParamMembers {
            contexts,
            features,
            is_name: matches!(property, VCardProperty::N),
            is_address: matches!(property, VCardProperty::Adr),
            params: self,
        }
    }
}

pub(super) struct ParamMembers<'x, I: JSContactId, B: JSContactId> {
    contexts: Option<Vec<ImportedMember<I, B>>>,
    features: Option<Vec<ImportedMember<I, B>>>,
    is_name: bool,
    is_address: bool,
    params: &'x mut ExtractedParams,
}

impl<I: JSContactId, B: JSContactId> ParamMembers<'_, I, B> {
    pub(super) fn len(&self) -> usize {
        let p = &*self.params;
        [
            self.contexts.is_some(),
            self.features.is_some(),
            p.language.is_some(),
            p.pref.is_some(),
            p.author.is_some() || p.author_name.is_some(),
            p.media_type.is_some(),
            p.phonetic_system.is_some(),
            p.phonetic_script.is_some(),
            p.calscale.is_some(),
            p.sort_as.is_some(),
            p.geo.is_some(),
            p.tz.is_some(),
            p.index.is_some(),
            p.level.is_some(),
            p.country_code.is_some(),
            p.created.is_some(),
            p.label.is_some(),
            p.service_type.is_some(),
            p.username.is_some(),
        ]
        .into_iter()
        .filter(|&present| present)
        .count()
    }

    pub(super) fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn sort_as_member(kind: JSContactKind, text: String) -> ImportedMember<I, B> {
        (
            Key::Property(JSContactProperty::SortAsKind(kind)),
            Value::Str(text.into()),
        )
    }

    pub(super) fn append_to(self, members: &mut Vec<ImportedMember<I, B>>) {
        self.for_each(|key, value| members.push((key, value)));
    }

    pub(super) fn for_each(
        self,
        mut emit: impl FnMut(
            Key<'static, JSContactProperty<I>>,
            Value<'static, JSContactProperty<I>, JSContactValue<I, B>>,
        ),
    ) {
        let p = self.params;

        if let Some(contexts) = self.contexts {
            emit(
                Key::Property(JSContactProperty::Contexts),
                Value::Object(Map::from(contexts)),
            );
        }
        if let Some(features) = self.features {
            emit(
                Key::Property(JSContactProperty::Features),
                Value::Object(Map::from(features)),
            );
        }
        if let Some(language) = p.language.take() {
            emit(
                Key::Property(JSContactProperty::Language),
                Value::Str(language.into()),
            );
        }
        if let Some(pref) = p.pref.take() {
            emit(
                Key::Property(JSContactProperty::Pref),
                Value::Number((pref as u64).into()),
            );
        }
        if p.author.is_some() || p.author_name.is_some() {
            emit(
                Key::Property(JSContactProperty::Author),
                Value::Object(Map::from_iter(
                    [
                        p.author_name.take().map(|name| {
                            (
                                Key::Property(JSContactProperty::Name),
                                Value::Str(name.into()),
                            )
                        }),
                        p.author.take().map(|author| {
                            (
                                Key::Property(JSContactProperty::Uri),
                                Value::Str(author.into()),
                            )
                        }),
                    ]
                    .into_iter()
                    .flatten(),
                )),
            );
        }
        if let Some(media_type) = p.media_type.take() {
            emit(
                Key::Property(JSContactProperty::MediaType),
                Value::Str(media_type.into()),
            );
        }
        if let Some(phonetic_system) = p.phonetic_system.take() {
            emit(
                Key::Property(JSContactProperty::PhoneticSystem),
                match phonetic_system {
                    IanaType::Iana(value) => {
                        Value::Element(JSContactValue::PhoneticSystem(value.into()))
                    }
                    IanaType::Other(value) => Value::Str(value.into()),
                },
            );
        }
        if let Some(phonetic_script) = p.phonetic_script.take() {
            emit(
                Key::Property(JSContactProperty::PhoneticScript),
                Value::Str(phonetic_script.into()),
            );
        }
        if let Some(calscale) = p.calscale.take() {
            emit(
                Key::Property(JSContactProperty::CalendarScale),
                match calscale {
                    IanaType::Iana(value) => Value::Element(JSContactValue::CalendarScale(value)),
                    IanaType::Other(value) => Value::Str(value.into()),
                },
            );
        }
        if let Some(sort_as) = p.sort_as.take() {
            emit(
                Key::Property(JSContactProperty::SortAs),
                if self.is_name {
                    let names = sort_as
                        .split_once(',')
                        .map(|(surname, given)| (surname.trim(), given.trim()))
                        .filter(|(surname, given)| !surname.is_empty() && !given.is_empty());
                    Value::Object(Map::from(match names {
                        Some((surname, given)) => vec![
                            Self::sort_as_member(JSContactKind::Surname, surname.to_string()),
                            Self::sort_as_member(JSContactKind::Given, given.to_string()),
                        ],
                        None => vec![Self::sort_as_member(JSContactKind::Surname, sort_as)],
                    }))
                } else {
                    Value::Str(sort_as.into())
                },
            );
        }
        if let Some(geo) = p.geo.take() {
            emit(
                Key::Property(JSContactProperty::Coordinates),
                Value::Str(geo.into()),
            );
        }
        if let Some(tz) = p.tz.take() {
            emit(
                Key::Property(JSContactProperty::TimeZone),
                Value::Str(tz.into()),
            );
        }
        if let Some(index) = p.index.take() {
            emit(
                Key::Property(JSContactProperty::ListAs),
                Value::Number((index as u64).into()),
            );
        }
        if let Some(level) = p.level.take() {
            emit(
                Key::Property(JSContactProperty::Level),
                match level {
                    IanaType::Iana(value) => Value::Element(JSContactValue::Level(value.into())),
                    IanaType::Other(value) => Value::Str(value.into()),
                },
            );
        }
        if let Some(country_code) = p.country_code.take() {
            emit(
                Key::Property(JSContactProperty::CountryCode),
                Value::Str(country_code.into()),
            );
        }
        if let Some(created) = p.created.take() {
            emit(
                Key::Property(JSContactProperty::Created),
                Value::Element(JSContactValue::Timestamp(created)),
            );
        }
        if let Some(label) = p.label.take() {
            emit(
                Key::Property(if self.is_address {
                    JSContactProperty::Full
                } else {
                    JSContactProperty::Label
                }),
                Value::Str(label.into()),
            );
        }
        if let Some(service_type) = p.service_type.take() {
            emit(
                Key::Property(JSContactProperty::Service),
                Value::Str(service_type.into()),
            );
        }
        if let Some(username) = p.username.take() {
            emit(
                Key::Property(JSContactProperty::User),
                Value::Str(username.into()),
            );
        }
    }
}
