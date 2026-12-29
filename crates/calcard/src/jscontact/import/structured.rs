/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{
    common::jsprop::ordered::MEMBER_SCAN_LIMIT,
    jscontact::{
        JSContactId, JSContactKind, JSContactProperty, JSContactValue,
        import::{EntryState, ImportedMap, ImportedValue},
    },
    vcard::{Jscomp, VCardValue},
};
use ahash::AHashSet;
use jmap_tools::{Key, Map, Value};
use smallvec::SmallVec;
use std::mem;

pub(super) struct StructuredValue<I: JSContactId, B: JSContactId> {
    components: Vec<ImportedValue<I, B>>,
    default_separator: Option<String>,
    is_ordered: bool,
}

trait Components {
    fn has_repeated_parts(&self) -> bool;
}

impl Components for [Jscomp] {
    fn has_repeated_parts(&self) -> bool {
        let mut parts = self
            .iter()
            .filter_map(|component| match component {
                Jscomp::Entry { position, value } => Some((*position, *value)),
                Jscomp::Separator(_) => None,
            })
            .collect::<SmallVec<_, 16>>();
        parts.sort_unstable();
        parts
            .windows(2)
            .any(|pair| matches!(pair, [first, second] if first == second))
    }
}

impl EntryState {
    fn component(&self, position: u32, value: u32) -> Option<&str> {
        match self.entry.values.get(position as usize)? {
            VCardValue::Text(text) if value == 0 => Some(text.as_str()),
            VCardValue::Component(values) => values.get(value as usize).map(String::as_str),
            _ => None,
        }
    }

    fn take_parts(
        &mut self,
        kind_at: impl Fn(usize) -> Option<JSContactKind>,
    ) -> Vec<(JSContactKind, String)> {
        let mut parts = Vec::with_capacity(self.entry.values.len());
        for (position, value) in mem::take(&mut self.entry.values).into_iter().enumerate() {
            let Some(kind) = kind_at(position) else {
                continue;
            };
            match value {
                VCardValue::Text(text) if !text.is_empty() => parts.push((kind, text)),
                VCardValue::Component(texts) => {
                    parts.extend(texts.into_iter().map(|text| (kind, text)));
                }
                _ => {}
            }
        }
        parts
    }
}

impl<I: JSContactId, B: JSContactId> StructuredValue<I, B> {
    pub(super) fn name(entry: &mut EntryState, components: Vec<Jscomp>) -> Self {
        Self::ordered(entry, components, JSContactKind::from_vcard_n_pos).unwrap_or_else(|| {
            let mut parts = entry.take_parts(JSContactKind::from_vcard_n_pos);
            let secondary = parts.split_off(parts.partition_point(|(kind, _)| {
                !matches!(kind, JSContactKind::Surname2 | JSContactKind::Generation)
            }));
            if !secondary.is_empty() {
                let index = (parts.len() + secondary.len() > MEMBER_SCAN_LIMIT)
                    .then(|| secondary.iter().collect::<AHashSet<_>>());
                parts.retain_mut(|part| {
                    let kind = part.0;
                    part.0 = match kind {
                        JSContactKind::Credential => JSContactKind::Generation,
                        JSContactKind::Surname => JSContactKind::Surname2,
                        _ => return true,
                    };
                    let is_secondary = match &index {
                        Some(index) => index.contains(&*part),
                        None => secondary.contains(part),
                    };
                    part.0 = kind;
                    !is_secondary
                });
                parts.extend(secondary);
            }
            Self::unordered(parts)
        })
    }

    pub(super) fn address(entry: &mut EntryState, components: Vec<Jscomp>) -> Self {
        Self::ordered(entry, components, JSContactKind::from_vcard_adr_pos).unwrap_or_else(|| {
            let is_rfc9554 = entry.entry.values.iter().skip(7).any(|value| match value {
                VCardValue::Text(text) => !text.is_empty(),
                VCardValue::Component(texts) => !texts.is_empty(),
                _ => false,
            });
            Self::unordered(entry.take_parts(|position| match position {
                1 | 2 if is_rfc9554 => None,
                _ => JSContactKind::from_vcard_adr_pos(position),
            }))
        })
    }

    fn ordered(
        entry: &EntryState,
        components: Vec<Jscomp>,
        kind_at: fn(usize) -> Option<JSContactKind>,
    ) -> Option<Self> {
        if components.is_empty() || components.has_repeated_parts() {
            return None;
        }
        let mut structured = Self {
            components: Vec::with_capacity(components.len()),
            default_separator: None,
            is_ordered: true,
        };
        let mut has_entry = false;
        for (index, component) in components.into_iter().enumerate() {
            match component {
                Jscomp::Entry { position, value } => {
                    let kind = kind_at(position as usize)?;
                    let text = entry.component(position, value)?;
                    structured
                        .components
                        .push(Self::component(kind, text.to_string()));
                    has_entry = true;
                }
                Jscomp::Separator(separator) if separator.is_empty() => {}
                Jscomp::Separator(separator) if index > 0 => {
                    structured
                        .components
                        .push(Self::component(JSContactKind::Separator, separator));
                }
                Jscomp::Separator(separator) => structured.default_separator = Some(separator),
            }
        }
        has_entry.then_some(structured)
    }

    fn unordered(parts: Vec<(JSContactKind, String)>) -> Self {
        Self {
            components: parts
                .into_iter()
                .map(|(kind, text)| Self::component(kind, text))
                .collect(),
            default_separator: None,
            is_ordered: false,
        }
    }

    fn component(kind: JSContactKind, text: String) -> ImportedValue<I, B> {
        Value::Object(Map::from(vec![
            (
                Key::Property(JSContactProperty::Kind),
                Value::Element(JSContactValue::Kind(kind)),
            ),
            (
                Key::Property(JSContactProperty::Value),
                Value::Str(text.into()),
            ),
        ]))
    }

    pub(super) fn is_empty(&self) -> bool {
        self.components.is_empty()
    }

    pub(super) fn members_len(&self) -> usize {
        usize::from(!self.components.is_empty())
            + usize::from(self.is_ordered)
            + usize::from(self.default_separator.is_some())
    }

    pub(super) fn take_order_patches(
        &mut self,
        default: Option<&ImportedMap<I, B>>,
    ) -> impl Iterator<Item = (JSContactProperty<I>, ImportedValue<I, B>)> + use<I, B> {
        let default_member = |property| default?.get(&Key::Property(property));
        let has_components = !self.components.is_empty();
        let is_ordered = self.is_ordered;
        let is_default_ordered = matches!(
            default_member(JSContactProperty::IsOrdered),
            Some(Value::Bool(true))
        );
        let separator = self.default_separator.take();
        let default_separator =
            default_member(JSContactProperty::DefaultSeparator).and_then(Value::as_str);
        let is_same_separator = separator.as_deref() == default_separator.as_deref();

        [
            (has_components && is_ordered != is_default_ordered)
                .then_some((JSContactProperty::IsOrdered, Value::Bool(is_ordered))),
            (has_components && !is_same_separator).then(|| {
                (
                    JSContactProperty::DefaultSeparator,
                    separator.map_or(Value::Null, |separator| Value::Str(separator.into())),
                )
            }),
        ]
        .into_iter()
        .flatten()
    }

    pub(super) fn into_components(self) -> Option<ImportedValue<I, B>> {
        (!self.components.is_empty()).then_some(Value::Array(self.components))
    }

    pub(super) fn append_to(self, object: &mut ImportedMap<I, B>) {
        if !self.components.is_empty() {
            object.insert(
                Key::Property(JSContactProperty::Components),
                Value::Array(self.components),
            );
        }
        if let Some(separator) = self.default_separator {
            object.insert_unchecked(
                Key::Property(JSContactProperty::DefaultSeparator),
                Value::Str(separator.into()),
            );
        }
        if self.is_ordered {
            object.insert_unchecked(
                Key::Property(JSContactProperty::IsOrdered),
                Value::Bool(true),
            );
        }
    }
}
