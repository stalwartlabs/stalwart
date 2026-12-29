/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{
    language::{
        Language,
        detect::{LanguageDetector, MIN_LANGUAGE_SCORE},
        stemmer::STEMMER_MAP,
        stopwords::{STOP_WORDS, StopwordFnc},
    },
    tokenizers::{chinese::JIEBA, japanese},
};
use std::{borrow::Cow, cell::OnceCell};

pub struct WordStemTokenizer<'t> {
    text: &'t str,
    language: OnceCell<LanguageStemmer>,
}

struct LanguageStemmer {
    language: Language,
    stemmer: Stemmer,
    stop_words: Option<StopwordFnc>,
}

enum Stemmer {
    IndoEuropean(rust_stemmers::Stemmer),
    Mandarin,
    Japanese,
    None,
}

impl LanguageStemmer {
    fn detect(text: &str) -> Self {
        let (mut language, score) =
            LanguageDetector::detect_single(text).unwrap_or((Language::English, 1.0));
        if score < MIN_LANGUAGE_SCORE {
            language = Language::English;
        }

        Self {
            language,
            stemmer: match language {
                Language::Mandarin => Stemmer::Mandarin,
                Language::Japanese => Stemmer::Japanese,
                _ => STEMMER_MAP[language as usize]
                    .map(|algo| Stemmer::IndoEuropean(rust_stemmers::Stemmer::create(algo)))
                    .unwrap_or(Stemmer::None),
            },
            stop_words: STOP_WORDS[language as usize],
        }
    }
}

impl<'t> WordStemTokenizer<'t> {
    pub fn new(text: &'t str) -> Self {
        WordStemTokenizer {
            text,
            language: OnceCell::new(),
        }
    }

    pub fn language(&self) -> Language {
        self.stemmer().language
    }

    pub fn used_language(&self) -> Option<Language> {
        self.language.get().map(|stemmer| stemmer.language)
    }

    fn stemmer(&self) -> &LanguageStemmer {
        self.language
            .get_or_init(|| LanguageStemmer::detect(self.text))
    }

    pub fn tokenize<'x>(&self, word: &'x str, mut cb: impl FnMut(Cow<'x, str>)) {
        let language = self.stemmer();
        if language.stop_words.is_some_and(|sw| sw(word)) {
            return;
        }
        match &language.stemmer {
            Stemmer::IndoEuropean(stemmer) => {
                cb(stemmer.stem(word));
            }
            Stemmer::Mandarin => {
                for token in JIEBA.cut(word, false) {
                    cb(Cow::from(token.word));
                }
            }
            Stemmer::Japanese => {
                for word in japanese::tokenize(word) {
                    cb(Cow::from(word));
                }
            }
            Stemmer::None => {
                cb(Cow::from(word));
            }
        }
    }
}

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../../stalwart-tests/unit/nlp/src/tokenizers/stream/tests.rs"]
pub mod tests;
