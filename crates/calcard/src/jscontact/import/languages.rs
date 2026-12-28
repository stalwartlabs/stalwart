/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{
    common::jsprop::ordered::OrderedMap,
    vcard::{VCard, VCardEntry, VCardProperty, VCardValue},
};
use std::hash::{Hash, Hasher};

#[derive(Clone, Copy)]
struct LanguageTag<'x>(&'x str);

#[derive(Default)]
struct LanguageUsage<'x> {
    counts: OrderedMap<LanguageTag<'x>, usize>,
    first: Option<&'x str>,
    total: usize,
    properties: OrderedMap<&'x VCardProperty, ()>,
}

impl VCard {
    pub(crate) fn declared_language(&self) -> Option<String> {
        self.entries
            .iter()
            .rev()
            .find_map(|entry| match (&entry.name, entry.values.first()) {
                (VCardProperty::Language, Some(VCardValue::Text(language))) => {
                    Some(language.to_ascii_lowercase())
                }
                _ => None,
            })
    }

    pub(super) fn predominant_language(&self) -> Option<String> {
        let mut usage = LanguageUsage::default();
        for entry in &self.entries {
            if let Some(language) = entry.language() {
                usage.add(language, &entry.name);
            }
        }
        usage.predominant(&self.entries)
    }
}

impl<'x> LanguageUsage<'x> {
    fn add(&mut self, language: &'x str, property: &'x VCardProperty) {
        self.counts
            .upsert(LanguageTag(language), || 0, |count| *count += 1);
        self.first.get_or_insert(language);
        self.total += 1;
        self.properties.insert_if_absent(property, ());
    }

    fn predominant(self, entries: &[VCardEntry]) -> Option<String> {
        if self.total <= 1 {
            return None;
        }
        let min_count = self.counts.iter().map(|(_, &count)| count).min()?;
        let (LanguageTag(most_used), max_count) =
            self.counts.into_iter().max_by_key(|&(_, count)| count)?;
        let untagged = entries
            .iter()
            .filter(|entry| entry.language().is_none() && self.properties.contains_key(&entry.name))
            .count();
        (max_count > untagged).then(|| {
            self.first
                .filter(|_| max_count == min_count)
                .unwrap_or(most_used)
                .to_ascii_lowercase()
        })
    }
}

impl PartialEq for LanguageTag<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.0.eq_ignore_ascii_case(other.0)
    }
}

impl Eq for LanguageTag<'_> {}

impl Hash for LanguageTag<'_> {
    fn hash<H: Hasher>(&self, state: &mut H) {
        for byte in self.0.bytes() {
            state.write_u8(byte.to_ascii_lowercase());
        }
        state.write_usize(self.0.len());
    }
}

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../../../stalwart-tests/unit/calcard/src/jscontact/import/languages/tests.rs"]
mod tests;
