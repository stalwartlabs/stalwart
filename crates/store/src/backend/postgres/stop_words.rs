/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::search::{SearchField, SearchFilter, TextMatch};
use nlp::language::Language;

const MAX_SCANNED_FILTERS: usize = 512;
const MAX_WORDS_LEN: usize = 1024;

pub(super) struct WordGroup<'x> {
    value: &'x str,
    language: Language,
    is_whole_word: bool,
}

pub(super) trait WordFilters {
    fn word_group(&self) -> Option<WordGroup<'_>>;
    fn word_language(&self) -> Option<Language>;
    fn branch_word(&self) -> Option<&str>;
    fn conjunction_words(&self) -> Option<String>;
}

impl WordFilters for [SearchFilter] {
    fn word_group(&self) -> Option<WordGroup<'_>> {
        let mut group: Option<WordGroup<'_>> = None;
        let mut num_fields = 0;
        for filter in self {
            match filter {
                SearchFilter::Text {
                    field,
                    op,
                    value,
                    language,
                } if field.is_text() && !matches!(field, SearchField::Contact(_)) => {
                    let group = group.get_or_insert(WordGroup {
                        value,
                        language: Language::None,
                        is_whole_word: true,
                    });
                    if group.value != value {
                        return None;
                    }
                    num_fields += 1;
                    group.is_whole_word &= matches!(op, TextMatch::Standard);
                    if !matches!(language, Language::None) {
                        group.language = *language;
                    }
                }
                SearchFilter::End => {
                    return group.filter(|group| {
                        num_fields > 1 && !matches!(group.language, Language::None)
                    });
                }
                _ => return None,
            }
        }
        None
    }

    fn word_language(&self) -> Option<Language> {
        self.word_group()
            .filter(|group| group.is_whole_word)
            .map(|group| group.language)
    }

    fn branch_word(&self) -> Option<&str> {
        let mut word = None;
        let mut depth = 0usize;
        let mut filters = self.iter();
        while let Some(filter) = filters.next() {
            match filter {
                SearchFilter::Or => {
                    word.get_or_insert(filters.as_slice().word_group()?.value);
                    filters.find(|filter| matches!(filter, SearchFilter::End))?;
                }
                SearchFilter::And => depth += 1,
                SearchFilter::End if depth > 0 => depth -= 1,
                SearchFilter::End => return word,
                _ => return None,
            }
        }
        None
    }

    fn conjunction_words(&self) -> Option<String> {
        let mut words = String::new();
        let mut num_words = 0;
        let mut words_language = None;
        let mut has_word_group = false;
        let mut depth = 0usize;
        let mut skipped = 0usize;
        let mut filters = self.get(..MAX_SCANNED_FILTERS).unwrap_or(self).iter();
        while let Some(filter) = filters.next() {
            match filter {
                SearchFilter::And if skipped == 0 => depth += 1,
                SearchFilter::Or if skipped == 0 => {
                    skipped = 1;
                    let nested = filters.as_slice();
                    let word = if let Some(group) = nested.word_group() {
                        if group.is_whole_word {
                            if *words_language.get_or_insert(group.language) != group.language {
                                return None;
                            }
                            has_word_group |= depth == 0;
                        }
                        group.value
                    } else if let Some(word) = nested.branch_word() {
                        word
                    } else {
                        continue;
                    };
                    num_words += 1;
                    if words.len() + word.len() < MAX_WORDS_LEN {
                        if !words.is_empty() {
                            words.push(' ');
                        }
                        words.push_str(word);
                    }
                }
                SearchFilter::And | SearchFilter::Or | SearchFilter::Not => skipped += 1,
                SearchFilter::End if skipped > 0 => skipped -= 1,
                SearchFilter::End => match depth.checked_sub(1) {
                    Some(parent) => depth = parent,
                    None => break,
                },
                _ => {}
            }
        }
        (has_word_group && num_words > 1).then_some(words)
    }
}

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../../../stalwart-tests/unit/store/src/backend/postgres/stop_words/tests.rs"]
mod tests;
