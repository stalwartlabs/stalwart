/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{
    common::{
        Data,
        blob::{BlobIds, sniff_media_type},
        jsprop::text::PointerString,
    },
    jscontact::{
        JSContactId, JSContactKind, JSContactProperty, JSContactValue,
        import::{
            EntryState, ExtractedParams, ImportedMember, ImportedValue, State, params::ParamMembers,
        },
    },
    vcard::{VCardEntry, VCardParameter, VCardParameterName, VCardProperty, VCardValue},
};
use jmap_tools::{Key, Map, Property, Value};
use smallvec::SmallVec;
use std::{borrow::Cow, iter, mem};

pub(super) struct NamedProperty<I: JSContactId> {
    collection: JSContactProperty<I>,
    member: JSContactProperty<I>,
    kind: Option<JSContactKind>,
    params: &'static [VCardParameterName],
}

const CONTACT_PARAMS: &[VCardParameterName] = &[
    VCardParameterName::Type,
    VCardParameterName::Pref,
    VCardParameterName::PropId,
    VCardParameterName::Label,
];

const RESOURCE_PARAMS: &[VCardParameterName] = &[
    VCardParameterName::Type,
    VCardParameterName::Pref,
    VCardParameterName::PropId,
    VCardParameterName::Label,
    VCardParameterName::Mediatype,
];

const MEDIA_PARAMS: &[VCardParameterName] = &[
    VCardParameterName::Mediatype,
    VCardParameterName::Pref,
    VCardParameterName::PropId,
    VCardParameterName::Label,
];

const DIRECTORY_PARAMS: &[VCardParameterName] = &[
    VCardParameterName::PropId,
    VCardParameterName::Pref,
    VCardParameterName::Index,
    VCardParameterName::Label,
    VCardParameterName::Type,
];

const SERVICE_PARAMS: &[VCardParameterName] = &[
    VCardParameterName::Type,
    VCardParameterName::Pref,
    VCardParameterName::PropId,
    VCardParameterName::Label,
    VCardParameterName::ServiceType,
    VCardParameterName::Username,
];

const SERVICE_USER_PARAMS: &[VCardParameterName] = &[
    VCardParameterName::Type,
    VCardParameterName::Pref,
    VCardParameterName::PropId,
    VCardParameterName::Label,
    VCardParameterName::ServiceType,
];

const NICKNAME_PARAMS: &[VCardParameterName] = &[
    VCardParameterName::Type,
    VCardParameterName::Pref,
    VCardParameterName::PropId,
    VCardParameterName::Altid,
    VCardParameterName::Language,
];

const PRONOUN_PARAMS: &[VCardParameterName] = &[
    VCardParameterName::Language,
    VCardParameterName::PropId,
    VCardParameterName::Altid,
    VCardParameterName::Pref,
];

const TITLE_PARAMS: &[VCardParameterName] = &[
    VCardParameterName::PropId,
    VCardParameterName::Altid,
    VCardParameterName::Language,
];

const PERSONAL_INFO_PARAMS: &[VCardParameterName] = &[
    VCardParameterName::Level,
    VCardParameterName::Index,
    VCardParameterName::Label,
    VCardParameterName::PropId,
    VCardParameterName::Altid,
    VCardParameterName::Language,
];

const ORGANIZATION_PARAMS: &[VCardParameterName] = &[
    VCardParameterName::Type,
    VCardParameterName::PropId,
    VCardParameterName::SortAs,
];

const NOTE_PARAMS: &[VCardParameterName] = &[
    VCardParameterName::Author,
    VCardParameterName::AuthorName,
    VCardParameterName::Created,
    VCardParameterName::Language,
    VCardParameterName::PropId,
];

const ANNIVERSARY_PARAMS: &[VCardParameterName] =
    &[VCardParameterName::PropId, VCardParameterName::Calscale];

impl<I: JSContactId> NamedProperty<I> {
    fn new(
        collection: JSContactProperty<I>,
        member: JSContactProperty<I>,
        kind: impl Into<Option<JSContactKind>>,
        params: &'static [VCardParameterName],
    ) -> Self {
        Self {
            collection,
            member,
            kind: kind.into(),
            params,
        }
    }

    pub(super) fn of(property: &VCardProperty) -> Option<Self> {
        Some(match property {
            VCardProperty::Source => Self::new(
                JSContactProperty::Directories,
                JSContactProperty::Uri,
                JSContactKind::Entry,
                MEDIA_PARAMS,
            ),
            VCardProperty::OrgDirectory => Self::new(
                JSContactProperty::Directories,
                JSContactProperty::Uri,
                JSContactKind::Directory,
                DIRECTORY_PARAMS,
            ),
            VCardProperty::Anniversary => Self::anniversary(JSContactKind::Wedding),
            VCardProperty::Bday => Self::anniversary(JSContactKind::Birth),
            VCardProperty::Deathdate => Self::anniversary(JSContactKind::Death),
            VCardProperty::Pronouns => Self::new(
                JSContactProperty::SpeakToAs,
                JSContactProperty::Pronouns,
                None,
                PRONOUN_PARAMS,
            ),
            VCardProperty::Nickname => Self::new(
                JSContactProperty::Nicknames,
                JSContactProperty::Name,
                None,
                NICKNAME_PARAMS,
            ),
            VCardProperty::Photo => Self::media(JSContactKind::Photo),
            VCardProperty::Logo => Self::media(JSContactKind::Logo),
            VCardProperty::Sound => Self::media(JSContactKind::Sound),
            VCardProperty::Email => Self::new(
                JSContactProperty::Emails,
                JSContactProperty::Address,
                None,
                CONTACT_PARAMS,
            ),
            VCardProperty::Lang => Self::new(
                JSContactProperty::PreferredLanguages,
                JSContactProperty::Language,
                None,
                CONTACT_PARAMS,
            ),
            VCardProperty::Tel => Self::new(
                JSContactProperty::Phones,
                JSContactProperty::Number,
                None,
                CONTACT_PARAMS,
            ),
            VCardProperty::Impp | VCardProperty::Socialprofile => Self::new(
                JSContactProperty::OnlineServices,
                JSContactProperty::Uri,
                None,
                SERVICE_PARAMS,
            ),
            VCardProperty::ContactUri => Self::new(
                JSContactProperty::Links,
                JSContactProperty::Uri,
                JSContactKind::Contact,
                RESOURCE_PARAMS,
            ),
            VCardProperty::Url => Self::new(
                JSContactProperty::Links,
                JSContactProperty::Uri,
                None,
                RESOURCE_PARAMS,
            ),
            VCardProperty::Key => Self::new(
                JSContactProperty::CryptoKeys,
                JSContactProperty::Uri,
                None,
                RESOURCE_PARAMS,
            ),
            VCardProperty::Caladruri => Self::new(
                JSContactProperty::SchedulingAddresses,
                JSContactProperty::Uri,
                None,
                RESOURCE_PARAMS,
            ),
            VCardProperty::Fburl => Self::new(
                JSContactProperty::Calendars,
                JSContactProperty::Uri,
                JSContactKind::FreeBusy,
                RESOURCE_PARAMS,
            ),
            VCardProperty::Caluri => Self::new(
                JSContactProperty::Calendars,
                JSContactProperty::Uri,
                JSContactKind::Calendar,
                RESOURCE_PARAMS,
            ),
            VCardProperty::Title => Self::title(JSContactKind::Title),
            VCardProperty::Role => Self::title(JSContactKind::Role),
            VCardProperty::Expertise => Self::personal_info(JSContactKind::Expertise),
            VCardProperty::Hobby => Self::personal_info(JSContactKind::Hobby),
            VCardProperty::Interest => Self::personal_info(JSContactKind::Interest),
            VCardProperty::Org => Self::new(
                JSContactProperty::Organizations,
                JSContactProperty::Name,
                None,
                ORGANIZATION_PARAMS,
            ),
            VCardProperty::Note => Self::new(
                JSContactProperty::Notes,
                JSContactProperty::Note,
                None,
                NOTE_PARAMS,
            ),
            _ => return None,
        })
    }

    pub(super) fn service_user() -> Self {
        Self::new(
            JSContactProperty::OnlineServices,
            JSContactProperty::User,
            None,
            SERVICE_USER_PARAMS,
        )
    }

    fn anniversary(kind: JSContactKind) -> Self {
        Self::new(
            JSContactProperty::Anniversaries,
            JSContactProperty::Date,
            kind,
            ANNIVERSARY_PARAMS,
        )
    }

    fn media(kind: JSContactKind) -> Self {
        Self::new(
            JSContactProperty::Media,
            JSContactProperty::Uri,
            kind,
            MEDIA_PARAMS,
        )
    }

    fn title(kind: JSContactKind) -> Self {
        Self::new(
            JSContactProperty::Titles,
            JSContactProperty::Name,
            kind,
            TITLE_PARAMS,
        )
    }

    fn personal_info(kind: JSContactKind) -> Self {
        Self::new(
            JSContactProperty::PersonalInfo,
            JSContactProperty::Value,
            kind,
            PERSONAL_INFO_PARAMS,
        )
    }

    fn sub_collection(&self) -> Option<JSContactProperty<I>> {
        matches!(self.collection, JSContactProperty::SpeakToAs)
            .then_some(JSContactProperty::Pronouns)
    }

    fn path(&self, id: &str) -> String {
        let collection = self.collection.to_cow();
        let member = self.member.to_cow();
        match self.sub_collection() {
            Some(sub_collection) => String::from_pointer([
                collection.as_ref(),
                sub_collection.to_cow().as_ref(),
                id,
                member.as_ref(),
            ]),
            None => String::from_pointer([collection.as_ref(), id, member.as_ref()]),
        }
    }
}

impl<I, B> State<I, B>
where
    I: JSContactId,
    B: JSContactId,
{
    pub(super) fn import_named(
        &mut self,
        entry: &mut EntryState,
        extra: Option<ImportedMember<I, B>>,
    ) {
        if let Some(property) = NamedProperty::of(&entry.entry.name) {
            self.import_named_as(entry, property, extra);
        }
    }

    pub(super) fn import_named_as(
        &mut self,
        entry: &mut EntryState,
        property: NamedProperty<I>,
        extra: Option<ImportedMember<I, B>>,
    ) {
        let value = if matches!(property.collection, JSContactProperty::Anniversaries) {
            entry.anniversary()
        } else {
            entry.take_text()
        };
        if let Some(value) = value {
            self.import_named_value(entry, property, value, extra);
        }
    }

    fn import_named_value(
        &mut self,
        entry: &mut EntryState,
        property: NamedProperty<I>,
        value: ImportedValue<I, B>,
        extra: Option<ImportedMember<I, B>>,
    ) {
        let is_unnamed_organization =
            matches!(property.collection, JSContactProperty::Organizations)
                && extra.is_some()
                && value.as_str().is_some_and(|name| name.is_empty());
        let value = (!is_unnamed_organization).then_some(value);
        let mut params = ExtractedParams::default();
        params.extract(
            &mut entry.entry,
            property.params,
            self.default_language.as_deref(),
        );
        let prop_id = params.prop_id.take();
        let alt_id = params.alt_id.take();

        if !property.params.contains(&VCardParameterName::Language)
            && let Some(language) = entry.entry.language().map(str::to_ascii_lowercase)
            && self.default_language.as_ref() != Some(&language)
            && let Some((path, original_id)) = self
                .find_translated_id(&entry.entry, prop_id.as_deref(), alt_id.as_deref())
                .map(|prop_id| (property.path(prop_id), prop_id.to_string()))
            && self.translated.insert((language.clone(), path.clone()))
        {
            entry
                .entry
                .params
                .retain(|param| param.name != VCardParameterName::Language);
            entry.set_converted_to_localization::<I>(&language, &path);
            let kind = property.kind.map(|kind| {
                (
                    JSContactProperty::Kind,
                    Value::Element(JSContactValue::Kind(kind)),
                )
            });
            let extra = extra.and_then(|(member, value)| match member {
                Key::Property(member) => Some((member, value)),
                _ => None,
            });
            let replaced = self
                .replaced_media_member(&property, &original_id)
                .map(|member| (member, Value::Null));
            self.localize(
                language,
                path,
                value,
                params.members(&entry.entry.name),
                kind.into_iter().chain(extra).chain(replaced),
            );
            return;
        }

        if let Some(language) = params.language.take() {
            if let Some(path) = self
                .find_patched_id(
                    &entry.entry.name,
                    &entry.entry,
                    prop_id.as_deref(),
                    alt_id.as_deref(),
                )
                .map(|prop_id| property.path(prop_id))
            {
                entry.set_converted_to_localization::<I>(&language, &path);
                self.localize(language, path, value, params.members(&entry.entry.name), []);
                return;
            }
            entry.entry.params.push(VCardParameter::language(language));
        }

        let sub_collection = property.sub_collection();
        let NamedProperty {
            collection,
            member,
            kind,
            ..
        } = property;
        let mut objects = self.entries.get_mut_object_or_insert(collection.clone());
        if let Some(sub_collection) = &sub_collection {
            let Some(sub_objects) = objects
                .insert_or_get_mut(sub_collection.clone(), Value::Object(Map::from(vec![])))
                .as_object_mut()
            else {
                return;
            };
            objects = sub_objects;
        }

        let members = params.members(&entry.entry.name);
        let mut object = Vec::with_capacity(
            1 + usize::from(kind.is_some()) + usize::from(extra.is_some()) + members.len(),
        );
        object.extend(value.map(|value| (Key::Property(member.clone()), value)));
        object.extend(kind.map(|kind| {
            (
                Key::Property(JSContactProperty::Kind),
                Value::Element(JSContactValue::Kind(kind)),
            )
        }));
        object.extend(extra);
        members.append_to(&mut object);

        let is_own_id = prop_id.is_some();
        let prop_id = self.named_keys.next_key(&collection, objects, prop_id);
        entry.set_converted_to(|| {
            let (collection, member) = (collection.to_cow(), member.to_cow());
            match &sub_collection {
                Some(sub_collection) => String::from_pointer([
                    collection.as_ref(),
                    sub_collection.to_cow().as_ref(),
                    prop_id.as_str(),
                    member.as_ref(),
                ]),
                None => {
                    String::from_pointer([collection.as_ref(), prop_id.as_str(), member.as_ref()])
                }
            }
        });
        self.prop_ids
            .track(&entry.entry, collection, alt_id, &prop_id, is_own_id);
        objects.insert_unchecked(Key::Owned(prop_id), Value::Object(Map::from(object)));
    }

    pub(super) fn find_patched_id<'x>(
        &'x mut self,
        property: &VCardProperty,
        entry: &VCardEntry,
        prop_id: Option<&'x str>,
        alt_id: Option<&str>,
    ) -> Option<&'x str> {
        match prop_id {
            Some(prop_id) if self.has_prop_id(property, prop_id) => Some(prop_id),
            _ => {
                let is_sibling = prop_id.is_some() && alt_id.is_none() && *property == entry.name;
                self.find_prop_key(property, entry.group.as_deref(), alt_id)
                    .filter(|key| !(is_sibling && key.is_own_id))
                    .map(|key| key.prop_id.as_str())
            }
        }
    }

    fn replaced_media_member(
        &mut self,
        property: &NamedProperty<I>,
        id: &str,
    ) -> Option<JSContactProperty<I>> {
        let other = match (&property.collection, &property.member) {
            (JSContactProperty::Media, JSContactProperty::BlobId) => JSContactProperty::Uri,
            (JSContactProperty::Media, JSContactProperty::Uri) => JSContactProperty::BlobId,
            _ => return None,
        };
        let media = self
            .entries
            .get_mut_object_or_insert(JSContactProperty::Media);
        let position = self
            .named_keys
            .position(&JSContactProperty::Media, media, id)?;
        let (_, original) = media.as_vec().get(position)?;
        original
            .as_object()?
            .contains_key(&Key::Property(other.clone()))
            .then_some(other)
    }

    fn find_translated_id<'x>(
        &'x mut self,
        entry: &VCardEntry,
        prop_id: Option<&'x str>,
        alt_id: Option<&str>,
    ) -> Option<&'x str> {
        match prop_id {
            Some(prop_id) if self.has_own_prop_id(&entry.name, prop_id) => Some(prop_id),
            _ => self
                .find_prop_key(&entry.name, entry.group.as_deref(), Some(alt_id?))
                .map(|key| key.prop_id.as_str()),
        }
    }

    pub(super) fn localize(
        &mut self,
        language: String,
        path: String,
        value: Option<ImportedValue<I, B>>,
        members: ParamMembers<'_, I, B>,
        siblings: impl IntoIterator<Item = (JSContactProperty<I>, ImportedValue<I, B>)>,
    ) {
        self.localizations.upsert(language, Vec::new, |patches| {
            let object = path
                .rsplit_once('/')
                .map_or(path.as_str(), |(object, _)| object);
            members.for_each(|member, value| {
                patches.push((format!("{object}/{}", member.to_string()), value));
            });
            patches.extend(
                siblings
                    .into_iter()
                    .map(|(member, value)| (format!("{object}/{}", member.to_cow()), value)),
            );
            if let Some(value) = value {
                patches.push((path, value));
            }
        });
    }

    pub(super) fn import_nicknames(&mut self, mut entry: EntryState) {
        let mut values = mem::take(&mut entry.entry.values);
        let last = values.pop();
        for value in values {
            let entry = self.copy_parameters(&entry);
            self.import_nickname(entry, value);
        }
        if let Some(value) = last {
            self.import_nickname(entry, value);
        }
    }

    fn import_nickname(&mut self, mut entry: EntryState, value: VCardValue) {
        entry.entry.values = SmallVec::from([value]);
        self.import_named(&mut entry, None);
        self.add_conversion_props(entry);
    }

    fn copy_parameters(&mut self, entry: &EntryState) -> EntryState {
        if self.copy_budget.take(entry.entry.size()) {
            entry.clone()
        } else {
            EntryState::new(
                VCardEntry::new(entry.entry.name.clone()),
                entry.keep_converted_path,
            )
        }
    }

    pub(super) fn import_media(
        &mut self,
        entry: &mut EntryState,
        blob_ids: Option<&mut BlobIds<'_, B>>,
    ) {
        let Some(mut property) = NamedProperty::of(&entry.entry.name) else {
            return;
        };
        let Some(blob_ids) = blob_ids else {
            self.import_named_as(entry, property, None);
            return;
        };
        let mut values = mem::take(&mut entry.entry.values).into_iter();
        let data = match values.next() {
            Some(VCardValue::Binary(data)) if !data.data.is_empty() => data,
            first => {
                entry.entry.values = first.into_iter().chain(values).collect();
                self.import_named_as(entry, property, None);
                return;
            }
        };

        let media_type_param = entry
            .entry
            .params
            .iter()
            .find_map(VCardParameter::as_media_type);
        let media_type = match media_type_param.or(data
            .content_type
            .as_deref()
            .filter(|media_type| !media_type.is_empty()))
        {
            Some(media_type) => Cow::Owned(media_type.to_string()),
            None => Cow::Borrowed(sniff_media_type(&data.data)),
        };
        let has_media_type_param = media_type_param.is_some();

        match blob_ids.blob_id(data.data, Some(media_type.as_ref())) {
            Ok(blob) => {
                entry.entry.params.retain(|param| {
                    param.name != VCardParameterName::Mediatype || param.as_media_type().is_some()
                });
                property.member = JSContactProperty::BlobId;
                self.import_named_value(
                    entry,
                    property,
                    Value::Element(JSContactValue::BlobId(blob.blob_id)),
                    (!has_media_type_param).then(|| {
                        (
                            Key::Property(JSContactProperty::MediaType),
                            Value::Str(media_type.into_owned().into()),
                        )
                    }),
                );
            }
            Err(bytes) => {
                entry.entry.values = iter::once(VCardValue::Binary(Box::new(Data {
                    content_type: data.content_type,
                    data: bytes,
                })))
                .chain(values)
                .collect();
                self.import_named_as(entry, property, None);
            }
        }
    }
}
