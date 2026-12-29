/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{
    common::export::OutputBudget,
    jscontact::{
        JSContactId, JSContactKind, JSContactProperty, JSContactValue,
        export::{
            State,
            localizations::{DefaultComponents, Positions},
        },
    },
    vcard::{Jscomp, VCardEntry, VCardParameter, VCardProperty, VCardValue},
};
use jmap_tools::{Key, Value};
use smallvec::SmallVec;

pub(super) struct StructuredValue {
    parts: Vec<Option<Vec<String>>>,
    components: Vec<Jscomp>,
    inherits_separator: bool,
}

pub(super) struct ComponentsPath<'a, 'x, I: JSContactId> {
    pub(super) object: &'a [&'a Key<'x, JSContactProperty<I>>],
    pub(super) position_of: fn(&JSContactKind) -> Option<usize>,
}

impl StructuredValue {
    pub(super) fn new(parts: usize) -> Self {
        Self {
            parts: vec![None; parts],
            components: vec![Jscomp::Separator(String::new())],
            inherits_separator: true,
        }
    }

    pub(super) fn is_empty(&self) -> bool {
        self.parts.iter().all(Option::is_none)
    }

    pub(super) fn keep_own_separator(&mut self) {
        self.inherits_separator = false;
    }

    pub(super) fn set_default_separator(&mut self, separator: String) {
        if let Some(first) = self.components.first_mut() {
            *first = Jscomp::Separator(separator);
        }
    }

    pub(super) fn inherit_separator(
        &mut self,
        default: &DefaultComponents,
        output: &mut OutputBudget,
    ) {
        if self.inherits_separator
            && self.components.len() > 1
            && let Some(separator) = &default.separator
            && output.take(separator.len())
        {
            self.set_default_separator(separator.clone());
        }
    }

    pub(super) fn default_separator(&self) -> Option<&str> {
        match self.components.first() {
            Some(Jscomp::Separator(separator)) if !separator.is_empty() => Some(separator),
            _ => None,
        }
    }

    fn push(&mut self, position: usize, text: String) {
        let Some(part) = self.parts.get_mut(position) else {
            return;
        };
        let value = if let Some(values) = part {
            values.push(text);
            values.len() - 1
        } else {
            *part = Some(vec![text]);
            0
        };
        self.components.push(Jscomp::Entry {
            position: position as u32,
            value: value as u32,
        });
    }

    pub(super) fn full_text(&self, output: &mut OutputBudget) -> String {
        let default_separator = self.default_separator().unwrap_or(" ");
        let mut full = String::new();
        let mut follows_value = false;
        for component in self.components.iter().skip(1) {
            match component {
                Jscomp::Entry { position, value } => {
                    if let Some(text) = self
                        .parts
                        .get(*position as usize)
                        .and_then(|part| part.as_ref())
                        .and_then(|part| part.get(*value as usize))
                    {
                        if follows_value {
                            if !output.take(default_separator.len()) {
                                break;
                            }
                            full.push_str(default_separator);
                        }
                        full.push_str(text);
                        follows_value = true;
                    }
                }
                Jscomp::Separator(separator) => {
                    full.push_str(separator);
                    follows_value = false;
                }
            }
        }
        full
    }

    pub(super) fn append_part(&mut self, from: usize, to: usize) {
        if let Some(values) = self.parts.get(from).cloned().flatten()
            && let Some(part) = self.parts.get_mut(to)
        {
            match part {
                Some(part) => part.extend(values),
                None => *part = Some(values),
            }
        }
    }

    pub(super) fn combine_parts(&mut self, sources: &[usize], to: usize) {
        let values = sources
            .iter()
            .filter_map(|source| self.parts.get(*source)?.as_ref())
            .flatten()
            .cloned()
            .collect::<Vec<_>>();
        if !values.is_empty()
            && let Some(part) = self.parts.get_mut(to)
        {
            *part = Some(values);
        }
    }

    pub(super) fn into_entry(
        self,
        property: VCardProperty,
        mut params: Vec<VCardParameter>,
    ) -> VCardEntry {
        if self.components.len() > 1 {
            params.push(VCardParameter::jscomps(self.components));
        }
        VCardEntry::new(property)
            .with_params(params)
            .with_values(self.parts.into_iter().map(VCardValue::from_components))
    }
}

impl<'x, I: JSContactId, B: JSContactId> State<'x, I, B> {
    pub(super) fn import_components(
        &mut self,
        structured: &mut StructuredValue,
        components: Value<'x, JSContactProperty<I>, JSContactValue<I, B>>,
        path: ComponentsPath<'_, 'x, I>,
        positions: &mut Positions,
    ) {
        let is_localized = self.language.is_some();
        let components = components.into_array().unwrap_or_default();
        structured.components.reserve(components.len());

        for (index, component) in components.into_iter().enumerate() {
            let mut text = None;
            let mut phonetic = None;
            let mut position = None;
            let mut is_separator = false;

            for (key, value) in component.into_expanded_object() {
                match (key, value) {
                    (
                        Key::Property(JSContactProperty::Kind),
                        Value::Element(JSContactValue::Kind(JSContactKind::Separator)),
                    ) => {
                        is_separator = true;
                    }
                    (
                        Key::Property(JSContactProperty::Kind),
                        Value::Element(JSContactValue::Kind(kind)),
                    ) => {
                        position = (path.position_of)(&kind);
                    }
                    (Key::Property(JSContactProperty::Value), value) => {
                        text = value.into_string();
                    }
                    (Key::Property(JSContactProperty::Phonetic), value) if is_localized => {
                        phonetic = value.into_string();
                    }
                    (key, value) => {
                        let pointer = path
                            .object
                            .iter()
                            .map(|key| key.to_string())
                            .chain([
                                JSContactProperty::Components::<I>.to_string(),
                                index.to_string().into(),
                                key.to_string(),
                            ])
                            .collect::<SmallVec<_, 5>>();
                        let pointer = pointer
                            .iter()
                            .map(AsRef::as_ref)
                            .collect::<SmallVec<&str, 5>>();
                        self.insert_jsprop(&pointer, value);
                    }
                }
            }

            if let Some(known) = positions.get_mut(index) {
                if !is_localized {
                    *known = position.and_then(|position| u8::try_from(position).ok());
                } else if !is_separator {
                    position = position.or(known.map(usize::from));
                }
            }

            if let Some(text) = text.or(phonetic) {
                if let Some(position) = position {
                    structured.push(position, text.into_owned());
                } else if is_separator {
                    structured
                        .components
                        .push(Jscomp::Separator(text.into_owned()));
                }
            }
        }
    }
}
