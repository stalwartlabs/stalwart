/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{
    common::{
        jsprop::{
            ordered::{MEMBER_SCAN_LIMIT, OrderedMap, PositionIndexes},
            text::IntoAsciiLowercase,
        },
        mailto::{Mailto, is_mailbox},
    },
    icalendar::{
        ICalendarEntry, ICalendarParameter, ICalendarParameterName, ICalendarParameterValue,
        ICalendarProperty,
    },
    jscalendar::{
        JSCalendarId, JSCalendarParticipantKind, JSCalendarParticipantRole, JSCalendarProperty,
        JSCalendarValue,
        ext::JSCalendarObjectExt,
        import::{
            ICalendarParams, ImportedMap, ImportedValue, ParamValues, PropertyMap, PropertyTag,
            members::IndexedMembers,
        },
    },
};
use jmap_tools::{Key, Value};
use std::{borrow::Cow, mem};

pub(super) trait ExtractParams<I: JSCalendarId, B: JSCalendarId> {
    fn extract_params(
        &mut self,
        entry: &mut ICalendarEntry,
        extract: &[ICalendarParameterName],
    ) -> Option<String>;
}

pub(super) trait ParamTarget<I: JSCalendarId, B: JSCalendarId> {
    fn set(&mut self, property: JSCalendarProperty<I>, value: ImportedValue<I, B>);

    fn set_flag(
        &mut self,
        property: JSCalendarProperty<I>,
        flag: Key<'static, JSCalendarProperty<I>>,
        indexes: &mut PositionIndexes<PropertyTag<I>>,
    );
}

impl<I: JSCalendarId, B: JSCalendarId> ParamTarget<I, B> for PropertyMap<I, B> {
    fn set(&mut self, property: JSCalendarProperty<I>, value: ImportedValue<I, B>) {
        self.insert(property, value);
    }

    fn set_flag(
        &mut self,
        property: JSCalendarProperty<I>,
        flag: Key<'static, JSCalendarProperty<I>>,
        indexes: &mut PositionIndexes<PropertyTag<I>>,
    ) {
        let tag = mem::discriminant(&property);
        if let Some(flags) = self.object_mut(property) {
            flags.indexed_upsert(indexes, tag, flag, Value::Bool(true));
        }
    }
}

impl<I: JSCalendarId, B: JSCalendarId> ParamTarget<I, B> for ImportedMap<I, B> {
    fn set(&mut self, property: JSCalendarProperty<I>, value: ImportedValue<I, B>) {
        self.upsert(Key::Property(property), value);
    }

    fn set_flag(
        &mut self,
        property: JSCalendarProperty<I>,
        flag: Key<'static, JSCalendarProperty<I>>,
        indexes: &mut PositionIndexes<PropertyTag<I>>,
    ) {
        let tag = mem::discriminant(&property);
        if let Some(flags) = self
            .upsert_or_get_mut(Key::Property(property), Value::new_object)
            .as_object_mut()
        {
            flags.indexed_upsert(indexes, tag, flag, Value::Bool(true));
        }
    }
}

impl<I: JSCalendarId, B: JSCalendarId, T: ParamTarget<I, B>> ExtractParams<I, B> for T {
    fn extract_params(
        &mut self,
        entry: &mut ICalendarEntry,
        extract: &[ICalendarParameterName],
    ) -> Option<String> {
        let mut jsid = None;
        let mut indexes = PositionIndexes::default();
        let is_styled_description = matches!(entry.name, ICalendarProperty::StyledDescription);
        let is_conference = matches!(entry.name, ICalendarProperty::Conference);
        let mut has_owner = false;
        let mut has_owner_role = false;
        let mut has_role = false;

        entry.params.retain_mut(|param| {
            if !extract.contains(&param.name) {
                return true;
            }

            match param.name {
                ICalendarParameterName::Cn => {
                    if let Some(text) = param.take_value().into_text() {
                        self.set(JSCalendarProperty::Name, Value::Str(text));
                    }
                }
                ICalendarParameterName::Cutype => {
                    let kind = match param.take_value() {
                        ICalendarParameterValue::Text(value) => Value::Str(value.into()),
                        ICalendarParameterValue::Cutype(value) => {
                            match JSCalendarParticipantKind::try_from(value) {
                                Ok(kind) => Value::Element(JSCalendarValue::ParticipantKind(kind)),
                                Err(other) => {
                                    param.value = ICalendarParameterValue::Cutype(other);
                                    return true;
                                }
                            }
                        }
                        _ => return false,
                    };
                    self.set(JSCalendarProperty::Kind, kind);
                }
                ICalendarParameterName::DelegatedFrom => {
                    if let Some(text) = param.take_value().into_text() {
                        self.set_flag(
                            JSCalendarProperty::DelegatedFrom,
                            Key::from(text),
                            &mut indexes,
                        );
                    }
                }
                ICalendarParameterName::DelegatedTo => {
                    if let Some(text) = param.take_value().into_text() {
                        self.set_flag(
                            JSCalendarProperty::DelegatedTo,
                            Key::from(text),
                            &mut indexes,
                        );
                    }
                }
                ICalendarParameterName::Email => {
                    if !param.value.as_text().is_some_and(is_mailbox) {
                        return true;
                    }
                    if let Some(text) = param.take_value().into_text() {
                        self.set(JSCalendarProperty::Email, Value::Str(text));
                    }
                }
                ICalendarParameterName::Rsvp => {
                    if let Some(boolean) = param.value.as_bool() {
                        self.set(JSCalendarProperty::ExpectReply, Value::Bool(boolean));
                    }
                }
                ICalendarParameterName::Member => {
                    if let Some(text) = param.take_value().into_text() {
                        self.set_flag(JSCalendarProperty::MemberOf, Key::from(text), &mut indexes);
                    }
                }
                ICalendarParameterName::Partstat => {
                    let status = match param.take_value() {
                        ICalendarParameterValue::Partstat(value) => {
                            Value::Element(JSCalendarValue::ParticipationStatus(value.into()))
                        }
                        ICalendarParameterValue::Text(value) => Value::Str(value.into()),
                        _ => return false,
                    };
                    self.set(JSCalendarProperty::ParticipationStatus, status);
                }
                ICalendarParameterName::Role if param.is_owner_role() => has_owner_role = true,
                ICalendarParameterName::Role => {
                    let role = match param.take_value() {
                        ICalendarParameterValue::Role(value) => {
                            match JSCalendarParticipantRole::try_from(value) {
                                Ok(JSCalendarParticipantRole::Required) if has_role => {
                                    return false;
                                }
                                Ok(role) => Value::Element(JSCalendarValue::ParticipantRole(role)),
                                Err(other) => {
                                    param.value = ICalendarParameterValue::Role(other);
                                    return true;
                                }
                            }
                        }
                        ICalendarParameterValue::Text(value) => Value::Str(value.into()),
                        _ => return false,
                    };
                    has_role = true;
                    self.set(JSCalendarProperty::Role, role);
                }
                ICalendarParameterName::Owner => match param.value.as_bool() {
                    Some(is_owner) => {
                        has_owner = true;
                        self.set(JSCalendarProperty::IsOwner, Value::Bool(is_owner));
                    }
                    None => return true,
                },
                ICalendarParameterName::SentBy => {
                    let Some(address) = param.value.to_mail_address() else {
                        return true;
                    };
                    self.set(JSCalendarProperty::SentBy, Value::Str(address.into()));
                }
                ICalendarParameterName::Fmttype => {
                    if let Some(text) = param.take_value().into_text() {
                        self.set(
                            if is_styled_description {
                                JSCalendarProperty::DescriptionContentType
                            } else {
                                JSCalendarProperty::ContentType
                            },
                            Value::Str(text),
                        );
                    }
                }
                ICalendarParameterName::Label | ICalendarParameterName::Filename => {
                    if let Some(text) = param.take_value().into_text() {
                        self.set(
                            if is_conference {
                                JSCalendarProperty::Name
                            } else {
                                JSCalendarProperty::Title
                            },
                            Value::Str(text),
                        );
                    }
                }
                ICalendarParameterName::Size => match param.value.as_integer() {
                    Some(number) => {
                        self.set(JSCalendarProperty::Size, Value::Number(number.into()));
                    }
                    None => return true,
                },
                ICalendarParameterName::Linkrel => match param.take_value() {
                    ICalendarParameterValue::Linkrel(linkrel) => {
                        self.set(
                            JSCalendarProperty::Rel,
                            Value::Element(JSCalendarValue::LinkRelation(linkrel)),
                        );
                    }
                    ICalendarParameterValue::Text(value) => {
                        self.set(JSCalendarProperty::Rel, Value::Str(value.into()));
                    }
                    value => {
                        param.value = value;
                        return true;
                    }
                },
                ICalendarParameterName::Related => match param.take_value() {
                    ICalendarParameterValue::Related(related) => {
                        self.set(
                            JSCalendarProperty::RelativeTo,
                            Value::Element(JSCalendarValue::RelativeTo(related.into())),
                        );
                    }
                    value => {
                        param.value = value;
                        return true;
                    }
                },
                ICalendarParameterName::Feature => {
                    let feature = match param.take_value() {
                        ICalendarParameterValue::Feature(value) => {
                            Key::Property(JSCalendarProperty::VirtualLocationFeature(value.into()))
                        }
                        ICalendarParameterValue::Text(value) => Key::Owned(value),
                        _ => return false,
                    };
                    self.set_flag(JSCalendarProperty::Features, feature, &mut indexes);
                }
                ICalendarParameterName::Language => {
                    if let Some(text) = param.take_value().into_text() {
                        self.set(JSCalendarProperty::Locale, Value::Str(text));
                    }
                }
                ICalendarParameterName::Display => {
                    let display = match param.take_value() {
                        ICalendarParameterValue::Display(value) => {
                            Key::Property(JSCalendarProperty::LinkDisplay(value.into()))
                        }
                        ICalendarParameterValue::Text(value) => Key::Owned(value),
                        value => {
                            param.value = value;
                            return true;
                        }
                    };
                    self.set_flag(JSCalendarProperty::Display, display, &mut indexes);
                }
                ICalendarParameterName::Jsid => {
                    jsid = param.take_value().into_text().map(Cow::into_owned);
                }
                ICalendarParameterName::Range
                | ICalendarParameterName::Reltype
                | ICalendarParameterName::Dir
                | ICalendarParameterName::Fbtype
                | ICalendarParameterName::ScheduleAgent
                | ICalendarParameterName::ScheduleForceSend
                | ICalendarParameterName::ScheduleStatus
                | ICalendarParameterName::Tzid
                | ICalendarParameterName::Value
                | ICalendarParameterName::ManagedId
                | ICalendarParameterName::Order
                | ICalendarParameterName::Schema
                | ICalendarParameterName::Derived
                | ICalendarParameterName::Gap
                | ICalendarParameterName::Jsptr
                | ICalendarParameterName::Other(_)
                | ICalendarParameterName::Altrep => {}
            }
            false
        });

        if has_owner_role && !has_owner {
            self.set(JSCalendarProperty::IsOwner, Value::Bool(true));
        }

        jsid
    }
}

impl ICalendarParameterValue {
    pub(super) fn to_mail_address(&self) -> Option<String> {
        self.as_text()
            .and_then(Mailto::parse)
            .and_then(Mailto::to_address)
    }
}

impl ICalendarParameter {
    fn take_value(&mut self) -> ICalendarParameterValue {
        mem::replace(&mut self.value, ICalendarParameterValue::Null)
    }
}

impl<I: JSCalendarId, B: JSCalendarId> ICalendarParams<I, B> {
    pub(super) fn push(&mut self, name: ICalendarParameterName, value: ImportedValue<I, B>) {
        let values = (self.0.len() <= MEMBER_SCAN_LIMIT)
            .then(|| self.0.iter_mut().find(|(param, _)| param == &name))
            .flatten();
        match values {
            Some((_, values)) => values.push(value),
            None => self.0.push((name, ParamValues::One(value))),
        }
    }

    fn merge(self) -> Self {
        if self.0.len() <= MEMBER_SCAN_LIMIT {
            return self;
        }
        let mut merged = OrderedMap::default();
        for (name, values) in self.0 {
            match merged.get_mut(&name) {
                Some(current) => ParamValues::append(current, values),
                None => merged.push(name, values),
            }
        }
        Self(merged.into_iter().collect())
    }

    pub(super) fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub(super) fn into_jscalendar_value(self) -> Option<ImportedMap<I, B>> {
        (!self.0.is_empty()).then(|| {
            self.merge()
                .0
                .into_iter()
                .map(|(param, values)| {
                    let value = match values {
                        ParamValues::One(value) => value,
                        ParamValues::Many(values) => Value::Array(values),
                    };
                    (
                        Key::Owned(param.into_string().into_ascii_lowercase()),
                        value,
                    )
                })
                .collect()
        })
    }
}

impl<I: JSCalendarId, B: JSCalendarId> ParamValues<I, B> {
    fn append(&mut self, values: Self) {
        match values {
            ParamValues::One(value) => self.push(value),
            ParamValues::Many(values) => values.into_iter().for_each(|value| self.push(value)),
        }
    }

    fn push(&mut self, value: ImportedValue<I, B>) {
        match self {
            ParamValues::Many(values) => values.push(value),
            ParamValues::One(first) => {
                let first = mem::replace(first, Value::Null);
                *self = ParamValues::Many(vec![first, value]);
            }
        }
    }
}

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../../../stalwart-tests/unit/calcard/src/jscalendar/import/params/tests.rs"]
mod tests;
