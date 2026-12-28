/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{backend::MAX_TOKEN_LENGTH, search::TextMatch};
use mysql_async::Value;
use nlp::tokenizers::word::{WordTokenizer, has_alnum_run};
use std::fmt::Write;

const MAX_SHORT_WORD_CHARS: usize = 3;
const MAX_JOINED_CONDITIONS: usize = 32;

pub(super) struct BooleanQuery {
    words: WordGroup,
    joined: Vec<JoinedWord>,
    is_prefix: bool,
}

#[derive(Default)]
struct WordGroup {
    required: String,
    conditional: Vec<(IndexCondition, String)>,
}

struct JoinedWord {
    word: String,
    parts: WordGroup,
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct IndexCondition {
    short_chars: Option<usize>,
    is_stopword: bool,
}

#[derive(Clone, Copy)]
enum Unindexed {
    Optional,
    Omitted,
}

impl BooleanQuery {
    pub(super) fn new(text: &str, op: TextMatch) -> Self {
        let (suffix, is_prefix) = match op {
            TextMatch::Exact => {
                return BooleanQuery {
                    words: WordGroup {
                        required: format!("{text:?}"),
                        conditional: Vec::new(),
                    },
                    joined: Vec::new(),
                    is_prefix: false,
                };
            }
            TextMatch::Standard => ("", false),
            TextMatch::Prefix => ("*", true),
        };
        let mut query = BooleanQuery {
            words: WordGroup {
                required: String::with_capacity(text.len() + 2),
                conditional: Vec::new(),
            },
            joined: Vec::new(),
            is_prefix,
        };
        let mut words = index_words(text).peekable();
        while let Some(word) = words.next() {
            let is_last_prefix = is_prefix && words.peek().is_none();
            if !word.contains(['_', '\'']) {
                query.words.push_tokens(word, suffix, is_last_prefix);
                continue;
            }
            let mut parts = WordGroup::default();
            parts.push_tokens(word, suffix, is_last_prefix);
            if parts.is_empty() {
                continue;
            }
            let mut word = word.to_lowercase();
            word.push_str(suffix);
            if parts.conditional.is_empty() {
                let required = &mut query.words.required;
                if !required.is_empty() {
                    required.push(' ');
                }
                let _ = write!(required, "+({word} ({}))", parts.required);
            } else if query.joined.len() < MAX_JOINED_CONDITIONS {
                query.joined.push(JoinedWord { word, parts });
            }
        }
        query
    }

    pub(super) fn write_match(self, column: &str, query: &mut String, values: &mut Vec<Value>) {
        let _ = write!(query, "MATCH({column}) AGAINST(");
        values.push(Value::Bytes(self.words.required.into_bytes()));
        if self.words.conditional.is_empty() && self.joined.is_empty() {
            query.push('?');
        } else {
            let unindexed = if self.is_prefix {
                Unindexed::Omitted
            } else {
                Unindexed::Optional
            };
            query.push_str("CONCAT_WS(' ',?");
            write_conditional(self.words.conditional, unindexed, query, values);
            for joined in self.joined {
                joined.write(unindexed, query, values);
            }
            query.push(')');
        }
        query.push_str(" IN BOOLEAN MODE)");
    }
}

impl WordGroup {
    fn is_empty(&self) -> bool {
        self.required.is_empty() && self.conditional.is_empty()
    }

    fn push_tokens(&mut self, text: &str, suffix: &str, is_last_prefix: bool) {
        let mut tokens = WordTokenizer::new(text, MAX_TOKEN_LENGTH).peekable();
        while let Some(token) = tokens.next() {
            let is_word_start = is_last_prefix && tokens.peek().is_none();
            let words = match IndexCondition::of(&token.word) {
                Some(condition) if !is_word_start => self.conditional_words(condition),
                _ => &mut self.required,
            };
            if !words.is_empty() {
                words.push(' ');
            }
            words.push('+');
            words.push_str(&token.word);
            words.push_str(suffix);
        }
    }

    fn conditional_words(&mut self, condition: IndexCondition) -> &mut String {
        let pos = self
            .conditional
            .iter()
            .position(|(other, _)| *other == condition)
            .unwrap_or_else(|| {
                self.conditional.push((condition, String::new()));
                self.conditional.len() - 1
            });
        &mut self.conditional[pos].1
    }
}

impl JoinedWord {
    fn write(self, unindexed: Unindexed, query: &mut String, values: &mut Vec<Value>) {
        let JoinedWord { word, parts } = self;
        values.push(Value::Bytes(
            format!("+({word} ({}", parts.required).into_bytes(),
        ));
        let unindexed = if parts.required.is_empty() {
            query.push_str(",REPLACE(?,'+',IF(");
            for (pos, (condition, _)) in parts.conditional.iter().enumerate() {
                query.push_str(if pos > 0 { " AND (" } else { "(" });
                condition.write_unindexed(query);
                query.push(')');
            }
            query.push_str(",'','+'))");
            Unindexed::Optional
        } else {
            query.push_str(",?");
            unindexed
        };
        write_conditional(parts.conditional, unindexed, query, values);
        query.push_str(",'))'");
    }
}

fn write_conditional(
    conditional: Vec<(IndexCondition, String)>,
    unindexed: Unindexed,
    query: &mut String,
    values: &mut Vec<Value>,
) {
    let (open, close) = match unindexed {
        Unindexed::Optional => (",REPLACE(?,'+',IF(", ",'','+'))"),
        Unindexed::Omitted => (",IF(", ",'',?)"),
    };
    for (condition, words) in conditional {
        query.push_str(open);
        condition.write_unindexed(query);
        query.push_str(close);
        values.push(Value::Bytes(words.into_bytes()));
    }
}

fn index_words(text: &str) -> impl Iterator<Item = &str> {
    text.split(|ch: char| !ch.is_alphanumeric() && !matches!(ch, '_' | '\''))
        .flat_map(|run| run.split("''"))
        .map(|word| word.trim_matches('\''))
        .filter(|word| has_alnum_run(word))
}

impl IndexCondition {
    fn of(word: &str) -> Option<Self> {
        let chars = word.chars().take(MAX_SHORT_WORD_CHARS + 1).count();
        let condition = IndexCondition {
            short_chars: (chars <= MAX_SHORT_WORD_CHARS).then_some(chars),
            is_stopword: is_default_stopword(word),
        };
        (condition.is_stopword || condition.short_chars.is_some()).then_some(condition)
    }

    fn write_unindexed(self, query: &mut String) {
        if let Some(chars) = self.short_chars {
            let _ = write!(query, "@@innodb_ft_min_token_size>{chars}");
        }
        if self.is_stopword {
            if self.short_chars.is_some() {
                query.push_str(" OR ");
            }
            query.push_str("@@innodb_ft_enable_stopword");
        }
    }
}

fn is_default_stopword(word: &str) -> bool {
    hashify::set!(
        word.as_bytes(),
        "a",
        "about",
        "an",
        "are",
        "as",
        "at",
        "be",
        "by",
        "com",
        "de",
        "en",
        "for",
        "from",
        "how",
        "i",
        "in",
        "is",
        "it",
        "la",
        "of",
        "on",
        "or",
        "that",
        "the",
        "this",
        "to",
        "und",
        "was",
        "what",
        "when",
        "where",
        "who",
        "will",
        "with",
        "www",
    )
}

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../../../stalwart-tests/unit/store/src/backend/mysql/fulltext/tests.rs"]
mod tests;
