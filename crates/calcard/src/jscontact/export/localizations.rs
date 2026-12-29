/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{
    common::jsprop::{
        ordered::{MEMBER_SCAN_LIMIT, OrderedMap},
        patch::PatchIndex,
    },
    jscontact::{
        JSContactId, JSContactKind, JSContactProperty, JSContactValue,
        export::{State, anniversaries::AnniversaryEntries, props::JSContactValueExt},
    },
    vcard::{VCardEntry, VCardProperty},
};
use jmap_tools::{Element, JsonPointer, JsonPointerItem, Key, Map, Value};
use std::{borrow::Cow, mem};

const MAX_POSITIONS: usize = 20;

pub(super) type Positions = [Option<u8>; MAX_POSITIONS];

pub(super) type Members<'x, I, B> = Vec<(
    Key<'x, JSContactProperty<I>>,
    Value<'x, JSContactProperty<I>, JSContactValue<I, B>>,
)>;

#[derive(Default)]
pub(super) struct DefaultComponents {
    pub(super) positions: Positions,
    pub(super) separator: Option<String>,
}

#[derive(Default)]
pub(super) struct DefaultObjects {
    pub(super) is_tracked: bool,
    pub(super) name: DefaultComponents,
    pub(super) addresses: OrderedMap<String, DefaultComponents>,
    pub(super) anniversaries: OrderedMap<String, AnniversaryEntries>,
    pub(super) kinds: OrderedMap<(Cow<'static, str>, String), JSContactKind>,
}

pub(super) struct LocalizedJsprop<'x, I, B>
where
    I: JSContactId,
    B: JSContactId,
{
    entry: usize,
    language: String,
    path: String,
    value: Value<'x, JSContactProperty<I>, JSContactValue<I, B>>,
}

impl JSContactKind {
    pub(super) fn select<T>(self, types: impl IntoIterator<Item = (Self, T)>) -> Option<T> {
        types
            .into_iter()
            .find_map(|(kind, selected)| (kind == self).then_some(selected))
    }
}

impl<'x, I: JSContactId, B: JSContactId> State<'x, I, B> {
    pub(super) fn object_kind(
        &self,
        collection: &JSContactProperty<I>,
        id: &Key<'_, JSContactProperty<I>>,
        object: &Value<'_, JSContactProperty<I>, JSContactValue<I, B>>,
    ) -> Option<JSContactKind> {
        match object.as_object_and_get(&Key::Property(JSContactProperty::Kind)) {
            Some(Value::Element(JSContactValue::Kind(kind))) => Some(*kind),
            None if self.language.is_some() => self
                .defaults
                .kinds
                .get(&(collection.to_string(), id.to_string().into_owned()))
                .copied(),
            _ => None,
        }
    }

    pub(super) fn track_kind(
        &mut self,
        collection: &JSContactProperty<I>,
        id: &Key<'_, JSContactProperty<I>>,
        kind: Option<JSContactKind>,
    ) {
        if let Some(kind) = kind
            && self.defaults.is_tracked
            && self.language.is_none()
        {
            self.defaults
                .kinds
                .push((collection.to_string(), id.to_string().into_owned()), kind);
        }
    }

    pub(super) fn import_localizations(
        &mut self,
        localizations: Members<'x, I, B>,
        localized: &mut OrderedMap<String, Members<'x, I, B>>,
    ) {
        for (lang, patches) in localizations {
            let mut members = Value::Object(Map::from(Vec::with_capacity(3)));
            let mut index = patches
                .as_object()
                .filter(|patches| patches.len() > 2 * MEMBER_SCAN_LIMIT)
                .map(|_| PatchIndex::default());
            for (key, mut value) in patches.into_expanded_object() {
                let pointer = match key {
                    Key::Property(JSContactProperty::Pointer(pointer)) => pointer,
                    _ => JsonPointer::parse(key.to_string().as_ref()),
                };
                if let Value::Str(text) = &value
                    && let Some(JsonPointerItem::Key(key @ Key::Property(property))) =
                        pointer.last()
                    && !matches!(property, JSContactProperty::Id)
                    && !pointer.as_slice().iter().any(|item| {
                        item.as_string_key()
                            .is_some_and(|member| member.contains(':'))
                    })
                    && let Some(element) =
                        JSContactValue::try_parse::<JSContactProperty<I>>(key, text)
                {
                    value = Value::Element(element);
                }

                let is_marked = match pointer.as_slice() {
                    [JsonPointerItem::Key(Key::Property(JSContactProperty::Name))]
                    | [
                        JsonPointerItem::Key(Key::Property(JSContactProperty::Addresses)),
                        _,
                    ] => value.mark_own_separator(),
                    [JsonPointerItem::Key(Key::Property(JSContactProperty::Addresses))] => {
                        for (_, address) in value
                            .as_object_mut()
                            .into_iter()
                            .flat_map(|addresses| addresses.as_mut_vec())
                        {
                            address.mark_own_separator();
                        }
                        false
                    }
                    _ => false,
                };

                let path = pointer.to_string();
                if let Some(mut value) = members.insert_at(
                    index.as_mut(),
                    pointer.into_inner().into_iter().peekable(),
                    value,
                ) {
                    if is_marked && let Some(object) = value.as_object_mut() {
                        object.as_mut_vec().pop();
                    }
                    let language = lang.to_string().into_owned();
                    if self.output.take(language.len() + path.len()) {
                        self.insert_localized_jsprop(language, path, value);
                    }
                }
            }
            if let Some(members) = members.into_object().filter(|members| !members.is_empty()) {
                localized.insert(lang.into_string(), members.into_vec());
            }
        }
    }

    pub(super) fn insert_localized_jsprop(
        &mut self,
        language: String,
        path: String,
        value: Value<'x, JSContactProperty<I>, JSContactValue<I, B>>,
    ) {
        self.localized_jsprops.push(LocalizedJsprop {
            entry: self.vcard.entries.len(),
            language,
            path,
            value,
        });
        self.vcard
            .entries
            .push(VCardEntry::new(VCardProperty::Jsprop));
    }

    pub(super) fn write_localized_jsprops(&mut self) {
        if self.localized_jsprops.is_empty() {
            return;
        }
        let card_language = self.vcard.declared_language();
        let mut line_languages = OrderedMap::<String, ()>::default();
        for language in self.vcard.entries.iter().filter_map(VCardEntry::language) {
            if card_language
                .as_deref()
                .is_none_or(|card_language| !card_language.eq_ignore_ascii_case(language))
            {
                line_languages.insert_if_absent(language.to_ascii_lowercase(), ());
            }
        }

        let localizations = JSContactProperty::Localizations::<I>.to_string();
        let mut grouped = OrderedMap::<String, (usize, OrderedMap<String, _>)>::default();
        let mut vacated = Vec::new();
        for jsprop in mem::take(&mut self.localized_jsprops) {
            if line_languages.contains_key(&jsprop.language.to_ascii_lowercase()) {
                self.write_jsprop(
                    jsprop.entry,
                    &[&localizations, &jsprop.language, &jsprop.path],
                    &jsprop.value,
                );
            } else if let Some((_, patches)) = grouped.get_mut(&jsprop.language) {
                patches.insert(jsprop.path, jsprop.value);
                vacated.push(jsprop.entry);
            } else {
                let mut patches = OrderedMap::default();
                patches.push(jsprop.path, jsprop.value);
                grouped.push(jsprop.language, (jsprop.entry, patches));
            }
        }

        let mut languages = grouped.into_iter().map(|(language, (entry, patches))| {
            let patches = patches
                .into_iter()
                .map(|(path, value)| (Key::Owned(path), value))
                .collect();
            (language, entry, Value::Object(patches))
        });
        if !line_languages.is_empty() {
            for (language, entry, patches) in languages {
                self.write_jsprop(entry, &[&localizations, &language], &patches);
            }
        } else if let Some((language, entry, patches)) = languages.next() {
            let mut members = vec![(Key::Owned(language), patches)];
            members.extend(languages.map(|(language, entry, patches)| {
                vacated.push(entry);
                (Key::Owned(language), patches)
            }));
            self.write_jsprop(entry, &[&localizations], &Value::Object(Map::from(members)));
        }

        if !vacated.is_empty() {
            vacated.sort_unstable();
            let mut vacated = vacated.into_iter().peekable();
            let mut position = 0;
            self.vcard.entries.retain(|_| {
                let is_vacated = vacated.next_if_eq(&position).is_some();
                position += 1;
                !is_vacated
            });
        }
    }

    fn write_jsprop(
        &mut self,
        entry: usize,
        pointer: &[&str],
        value: &Value<'x, JSContactProperty<I>, JSContactValue<I, B>>,
    ) {
        if let Some(entry) = self.vcard.entries.get_mut(entry) {
            *entry =
                VCardEntry::jsprop(JsonPointer::<JSContactProperty<I>>::encode(pointer), value);
        }
    }

    pub(super) fn index_converted_properties(&mut self) {
        let mut organizations: OrderedMap<String, (String, bool)> = OrderedMap::default();

        for (keys, value) in &self.converted_props {
            for key in keys {
                if let Key::Property(property) = key
                    && !self.converted_heads.contains_key(property)
                {
                    self.converted_heads.push(property.clone(), ());
                }
            }

            match keys.as_slice() {
                [
                    Key::Property(JSContactProperty::Titles),
                    id,
                    Key::Property(JSContactProperty::Name),
                    ..,
                ] => {
                    if let Some(group) = value.text_param("group") {
                        organizations.upsert(group.into_owned(), Default::default, |(title, _)| {
                            *title = id.to_string().into_owned();
                        });
                    }
                }
                [Key::Property(JSContactProperty::Organizations), ..] => {
                    if let Some(group) = value.text_param("group") {
                        organizations.upsert(
                            group.into_owned(),
                            Default::default,
                            |(_, has_organization)| *has_organization = true,
                        );
                    }
                }
                _ => {}
            }
        }

        for (_, (title, has_organization)) in organizations {
            if has_organization {
                self.mapped_titles.push(title, ());
            }
        }
    }
}
