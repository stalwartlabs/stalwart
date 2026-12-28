/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{
    common::{Data, IanaParse, IanaType},
    jscontact::{
        JSContactId, JSContactKind, JSContactProperty, JSContactValue,
        export::{ExportContext, State, localizations::Members, props::JSContactValueExt},
    },
    vcard::{
        VCardEntry, VCardLevel, VCardParameter, VCardParameterValue, VCardProperty, VCardType,
        VCardValue, VCardValueType,
    },
};
use jmap_tools::{Key, Value};
use smallvec::SmallVec;
use std::slice;

enum MemberRole {
    Value,
    AppendedValue,
    FirstValue,
    DataUri,
    Units,
    Author,
    Contexts,
    Created,
    Kind,
    Label,
    Level,
    ListAs,
    MediaType,
    OrganizationId,
    PhoneTypes,
    Pref,
    Service,
    SortAs,
    User,
}

pub(super) struct ObjectPath<'a, 'x, I: JSContactId> {
    pub(super) property: &'a JSContactProperty<I>,
    pub(super) id: &'a Key<'x, JSContactProperty<I>>,
}

pub(super) struct ObjectEntry {
    pub(super) entry: VCardEntry,
    user: Option<String>,
    phone_types: Vec<VCardParameter>,
}

impl MemberRole {
    fn of<I: JSContactId>(
        object: &JSContactProperty<I>,
        member: &JSContactProperty<I>,
    ) -> Option<Self> {
        use JSContactProperty as Property;

        match (object, member) {
            (Property::Nicknames | Property::Titles, Property::Name)
            | (Property::Emails, Property::Address)
            | (Property::Phones, Property::Number)
            | (Property::PreferredLanguages, Property::Language)
            | (Property::Notes, Property::Note)
            | (Property::PersonalInfo, Property::Value)
            | (
                Property::OnlineServices
                | Property::Calendars
                | Property::SchedulingAddresses
                | Property::Links,
                Property::Uri,
            ) => Some(MemberRole::Value),
            (Property::Directories, Property::Uri) => Some(MemberRole::AppendedValue),
            (Property::Organizations, Property::Name) => Some(MemberRole::FirstValue),
            (Property::CryptoKeys, Property::Uri) => Some(MemberRole::DataUri),
            (Property::Organizations, Property::Units) => Some(MemberRole::Units),
            (Property::Notes, Property::Author) => Some(MemberRole::Author),
            (Property::Notes, Property::Created) => Some(MemberRole::Created),
            (Property::Phones, Property::Contexts | Property::Features) => {
                Some(MemberRole::PhoneTypes)
            }
            (
                Property::Directories
                | Property::Nicknames
                | Property::Organizations
                | Property::Emails
                | Property::OnlineServices
                | Property::PreferredLanguages
                | Property::Calendars
                | Property::SchedulingAddresses
                | Property::CryptoKeys
                | Property::Links,
                Property::Contexts,
            ) => Some(MemberRole::Contexts),
            (
                Property::Directories
                | Property::Media
                | Property::Titles
                | Property::Calendars
                | Property::SchedulingAddresses
                | Property::CryptoKeys
                | Property::Links
                | Property::PersonalInfo,
                Property::Kind,
            ) => Some(MemberRole::Kind),
            (
                Property::Directories
                | Property::Media
                | Property::Emails
                | Property::OnlineServices
                | Property::Phones
                | Property::PreferredLanguages
                | Property::Calendars
                | Property::SchedulingAddresses
                | Property::CryptoKeys
                | Property::Links
                | Property::PersonalInfo,
                Property::Label,
            ) => Some(MemberRole::Label),
            (Property::PersonalInfo, Property::Level) => Some(MemberRole::Level),
            (Property::Directories | Property::PersonalInfo, Property::ListAs) => {
                Some(MemberRole::ListAs)
            }
            (
                Property::Directories
                | Property::Media
                | Property::Calendars
                | Property::SchedulingAddresses
                | Property::CryptoKeys
                | Property::Links,
                Property::MediaType,
            ) => Some(MemberRole::MediaType),
            (Property::Titles, Property::OrganizationId) => Some(MemberRole::OrganizationId),
            (
                Property::Directories
                | Property::Nicknames
                | Property::Media
                | Property::Titles
                | Property::Emails
                | Property::OnlineServices
                | Property::Phones
                | Property::PreferredLanguages
                | Property::Calendars
                | Property::SchedulingAddresses
                | Property::CryptoKeys
                | Property::Links,
                Property::Pref,
            ) => Some(MemberRole::Pref),
            (Property::OnlineServices, Property::Service) => Some(MemberRole::Service),
            (Property::OnlineServices, Property::User) => Some(MemberRole::User),
            (Property::Organizations, Property::SortAs) => Some(MemberRole::SortAs),
            _ => None,
        }
    }

    fn has_value<I: JSContactId, B: JSContactId>(
        property: &JSContactProperty<I>,
        object: &Value<'_, JSContactProperty<I>, JSContactValue<I, B>>,
    ) -> bool {
        use JSContactProperty as Property;

        object.as_object().is_some_and(|object| {
            object.iter().any(|(member, value)| match member {
                Key::Property(member) if !value.is_null() => match (property, member) {
                    (Property::Media, Property::Uri | Property::BlobId)
                    | (Property::Anniversaries, Property::Date) => true,
                    _ => matches!(
                        Self::of(property, member),
                        Some(
                            MemberRole::Value
                                | MemberRole::AppendedValue
                                | MemberRole::FirstValue
                                | MemberRole::DataUri
                                | MemberRole::Units
                                | MemberRole::User
                        )
                    ),
                },
                _ => false,
            })
        })
    }
}

impl<I: JSContactId> JSContactProperty<I> {
    fn object_entry(&self, kind: Option<JSContactKind>) -> Option<VCardProperty> {
        match self {
            JSContactProperty::Directories => Some(match kind {
                Some(JSContactKind::Entry) => VCardProperty::Source,
                _ => VCardProperty::OrgDirectory,
            }),
            JSContactProperty::Titles => Some(match kind {
                Some(JSContactKind::Role) => VCardProperty::Role,
                _ => VCardProperty::Title,
            }),
            JSContactProperty::Calendars => kind?.select([
                (JSContactKind::FreeBusy, VCardProperty::Fburl),
                (JSContactKind::Calendar, VCardProperty::Caluri),
            ]),
            JSContactProperty::PersonalInfo => kind?.select([
                (JSContactKind::Expertise, VCardProperty::Expertise),
                (JSContactKind::Hobby, VCardProperty::Hobby),
                (JSContactKind::Interest, VCardProperty::Interest),
            ]),
            JSContactProperty::SchedulingAddresses
            | JSContactProperty::CryptoKeys
            | JSContactProperty::Links
                if kind == Some(JSContactKind::Contact) =>
            {
                Some(VCardProperty::ContactUri)
            }
            JSContactProperty::Nicknames => Some(VCardProperty::Nickname),
            JSContactProperty::Organizations => Some(VCardProperty::Org),
            JSContactProperty::Emails => Some(VCardProperty::Email),
            JSContactProperty::OnlineServices => Some(VCardProperty::Socialprofile),
            JSContactProperty::Phones => Some(VCardProperty::Tel),
            JSContactProperty::PreferredLanguages => Some(VCardProperty::Lang),
            JSContactProperty::SchedulingAddresses => Some(VCardProperty::Caladruri),
            JSContactProperty::CryptoKeys => Some(VCardProperty::Key),
            JSContactProperty::Links => Some(VCardProperty::Url),
            JSContactProperty::Notes => Some(VCardProperty::Note),
            _ => None,
        }
    }
}

impl VCardLevel {
    fn into_expertise(self) -> Self {
        match self {
            VCardLevel::High => VCardLevel::Expert,
            VCardLevel::Medium => VCardLevel::Average,
            VCardLevel::Low => VCardLevel::Beginner,
            level => level,
        }
    }
}

impl ObjectEntry {
    pub(super) fn new(property: VCardProperty) -> Self {
        Self {
            entry: VCardEntry::new(property),
            user: None,
            phone_types: Vec::new(),
        }
    }

    fn into_entry(self) -> VCardEntry {
        let mut entry = self.entry;
        if let Some(user) = self.user {
            if entry.values.is_empty() {
                entry.values = SmallVec::from([VCardValue::Text(user)]);
                entry.add_param(VCardParameter::value(VCardValueType::Text));
            } else {
                entry.add_param(VCardParameter::username(user));
            }
        }
        entry.params.extend(self.phone_types);
        entry
    }
}

impl<'x, I: JSContactId, B: JSContactId> State<'x, I, B> {
    pub(super) fn export_objects(
        &mut self,
        property: &JSContactProperty<I>,
        objects: Value<'x, JSContactProperty<I>, JSContactValue<I, B>>,
        context: &mut ExportContext<'_, B>,
    ) {
        for (id, object) in objects.into_expanded_object() {
            if self.language.is_some() && !MemberRole::has_value(property, &object) {
                self.insert_members(property, &id, object);
                continue;
            }
            let kind = self.object_kind(property, &id, &object);
            let Some(vcard_property) = property.object_entry(kind) else {
                self.insert_jsprop(
                    &[property.to_string().as_ref(), id.to_string().as_ref()],
                    object,
                );
                continue;
            };
            self.track_kind(property, &id, kind);
            let path = ObjectPath { property, id: &id };
            let mut entry = ObjectEntry::new(vcard_property);
            if matches!(property, JSContactProperty::Organizations)
                && object
                    .as_object_and_get(&Key::Property(JSContactProperty::Units))
                    .is_some()
                && object
                    .as_object_and_get(&Key::Property(JSContactProperty::Name))
                    .and_then(Value::as_str)
                    .is_none()
            {
                entry.entry.values.push(VCardValue::Text(String::new()));
            }
            for (member, value) in object.into_expanded_object() {
                self.import_member(&path, &mut entry, member, value, context);
            }
            self.insert_vcard(
                slice::from_ref(property),
                entry
                    .into_entry()
                    .with_param(VCardParameter::prop_id(id.into_string())),
            );
        }
    }

    fn insert_members(
        &mut self,
        property: &JSContactProperty<I>,
        id: &Key<'x, JSContactProperty<I>>,
        object: Value<'x, JSContactProperty<I>, JSContactValue<I, B>>,
    ) {
        if object.as_object().is_none_or(|object| object.is_empty()) {
            self.insert_jsprop(
                &[property.to_string().as_ref(), id.to_string().as_ref()],
                object,
            );
            return;
        }
        for (member, value) in object.into_expanded_object() {
            self.insert_unknown_member(property, id, &member, value);
        }
    }

    pub(super) fn import_member(
        &mut self,
        path: &ObjectPath<'_, '_, I>,
        object: &mut ObjectEntry,
        member: Key<'x, JSContactProperty<I>>,
        value: Value<'x, JSContactProperty<I>, JSContactValue<I, B>>,
        context: &mut ExportContext<'_, B>,
    ) {
        let ObjectEntry {
            entry,
            user,
            phone_types,
        } = object;
        let role = match &member {
            Key::Property(member) => MemberRole::of(path.property, member),
            _ => None,
        };

        match (role, member) {
            (Some(MemberRole::Value), _) => {
                if let Some(text) = value.into_owned_string() {
                    entry.values = SmallVec::from([VCardValue::Text(text)]);
                }
            }
            (Some(MemberRole::AppendedValue), _) => {
                if let Some(text) = value.into_owned_string() {
                    entry.values.push(VCardValue::Text(text));
                }
            }
            (Some(MemberRole::FirstValue), _) => {
                if let Some(text) = value.into_owned_string() {
                    entry.values.insert(0, VCardValue::Text(text));
                }
            }
            (Some(MemberRole::DataUri), _) => {
                if let Some(uri) = value.into_string() {
                    let data =
                        Data::try_parse(uri.as_bytes()).filter(|data| context.embed(&data.data));
                    entry.values = SmallVec::from([match data {
                        Some(data) => VCardValue::Binary(Box::new(data)),
                        None => VCardValue::Text(uri.into_owned()),
                    }]);
                }
            }
            (Some(MemberRole::Units), member) => self.import_units(path, entry, &member, value),
            (Some(MemberRole::Author), member) => self.import_author(path, entry, &member, value),
            (Some(MemberRole::Created), _) => {
                if let Value::Element(JSContactValue::Timestamp(timestamp)) = value {
                    entry.add_param(VCardParameter::created(VCardParameterValue::Timestamp(
                        timestamp,
                    )));
                }
            }
            (Some(MemberRole::Contexts), Key::Property(bucket))
                if !matches!(
                    (path.property, &entry.name),
                    (JSContactProperty::Directories, VCardProperty::Source)
                ) =>
            {
                self.convert_types(
                    &entry.name,
                    [
                        path.property.to_string().as_ref(),
                        path.id.to_string().as_ref(),
                    ],
                    bucket,
                    value,
                    &mut entry.params,
                );
            }
            (Some(MemberRole::PhoneTypes), Key::Property(bucket)) => {
                self.convert_types(
                    &entry.name,
                    [
                        path.property.to_string().as_ref(),
                        path.id.to_string().as_ref(),
                    ],
                    bucket,
                    value,
                    phone_types,
                );
            }
            (Some(MemberRole::Kind), _) => {}
            (Some(MemberRole::OrganizationId), _)
                if self
                    .mapped_titles
                    .contains_key(path.id.to_string().as_ref()) => {}
            (Some(MemberRole::Label), _) => {
                if let Some(label) = value.into_owned_string()
                    && let Err(label) = self.insert_label(path.property, path.id, label)
                {
                    entry.add_param(VCardParameter::label(label));
                }
            }
            (Some(MemberRole::MediaType), _) => {
                if let Some(media_type) = value.into_owned_string() {
                    entry.add_param(VCardParameter::mediatype(media_type));
                }
            }
            (Some(MemberRole::Service), _) => {
                if let Some(service) = value.into_owned_string() {
                    entry.add_param(VCardParameter::service_type(service));
                }
            }
            (Some(MemberRole::SortAs), _) => {
                if let Some(sort_as) = value.into_owned_string() {
                    entry.add_param(VCardParameter::sort_as(sort_as));
                }
            }
            (Some(MemberRole::User), _) => {
                if let Some(name) = value.into_owned_string() {
                    *user = Some(name);
                }
            }
            (Some(MemberRole::Level), _) => {
                if let Ok(level) = IanaType::<VCardLevel, String>::try_from(value) {
                    entry.add_param(VCardParameter::level(match level {
                        IanaType::Iana(level) if entry.name == VCardProperty::Expertise => {
                            IanaType::Iana(level.into_expertise())
                        }
                        level => level,
                    }));
                }
            }
            (role, member) => {
                let param = match role {
                    Some(MemberRole::Pref) => value.as_pref().map(VCardParameter::pref),
                    Some(MemberRole::ListAs) => value.as_index().map(VCardParameter::index),
                    _ => None,
                };
                match param {
                    Some(param) => entry.add_param(param),
                    None => self.insert_unknown_member(path.property, path.id, &member, value),
                }
            }
        }
    }

    fn import_units(
        &mut self,
        path: &ObjectPath<'_, '_, I>,
        entry: &mut VCardEntry,
        member: &Key<'x, JSContactProperty<I>>,
        units: Value<'x, JSContactProperty<I>, JSContactValue<I, B>>,
    ) {
        for (index, unit) in units
            .into_array()
            .unwrap_or_default()
            .into_iter()
            .enumerate()
        {
            for (key, value) in unit.into_expanded_object() {
                if let Key::Property(JSContactProperty::Name) = key {
                    if let Some(name) = value.into_owned_string() {
                        entry.values.push(VCardValue::Text(name));
                    }
                } else {
                    self.insert_jsprop(
                        &[
                            path.property.to_string().as_ref(),
                            path.id.to_string().as_ref(),
                            member.to_string().as_ref(),
                            index.to_string().as_ref(),
                            key.to_string().as_ref(),
                        ],
                        value,
                    );
                }
            }
        }
    }

    fn import_author(
        &mut self,
        path: &ObjectPath<'_, '_, I>,
        entry: &mut VCardEntry,
        member: &Key<'x, JSContactProperty<I>>,
        author: Value<'x, JSContactProperty<I>, JSContactValue<I, B>>,
    ) {
        for (key, value) in author.into_expanded_object() {
            match key {
                Key::Property(JSContactProperty::Name) => {
                    if let Some(name) = value.into_owned_string() {
                        entry.add_param(VCardParameter::author_name(name));
                    }
                }
                Key::Property(JSContactProperty::Uri) => {
                    if let Some(uri) = value.into_owned_string() {
                        entry.add_param(VCardParameter::author(uri));
                    }
                }
                key => {
                    self.insert_jsprop(
                        &[
                            path.property.to_string().as_ref(),
                            path.id.to_string().as_ref(),
                            member.to_string().as_ref(),
                            key.to_string().as_ref(),
                        ],
                        value,
                    );
                }
            }
        }
    }

    pub(super) fn export_relations(
        &mut self,
        relations: Value<'x, JSContactProperty<I>, JSContactValue<I, B>>,
    ) {
        for (id, relation) in relations.into_expanded_object() {
            let mut entry =
                VCardEntry::new(VCardProperty::Related).with_value(id.to_string().into_owned());

            for (member, value) in relation.into_expanded_object() {
                if let Key::Property(JSContactProperty::Relation) = member {
                    for typ in value.into_expanded_boolean_set() {
                        let typ = typ.to_string();
                        entry.add_param(match VCardType::parse(typ.as_bytes()) {
                            Some(typ) => VCardParameter::typ(typ),
                            None => VCardParameter::typ(typ.into_owned()),
                        });
                    }
                } else {
                    self.insert_unknown_member(&JSContactProperty::RelatedTo, &id, &member, value);
                }
            }

            self.insert_vcard(&[JSContactProperty::RelatedTo], entry);
        }
    }

    pub(super) fn insert_unconverted(
        &mut self,
        property: &JSContactProperty<I>,
        objects: Members<'x, I, B>,
        has_converted: bool,
    ) {
        if has_converted || self.language.is_some() {
            for (id, object) in objects {
                if self.language.is_some() && !MemberRole::has_value(property, &object) {
                    self.insert_members(property, &id, object);
                    continue;
                }
                self.insert_jsprop(
                    &[property.to_string().as_ref(), id.to_string().as_ref()],
                    object,
                );
            }
        } else if !objects.is_empty() {
            self.insert_jsprop(
                &[property.to_string().as_ref()],
                Value::Object(objects.into_iter().collect()),
            );
        }
    }
}
