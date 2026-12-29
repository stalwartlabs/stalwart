/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::{
    lang::Lang,
    tables::{ARABIC, CYRILLIC, DEVANAGARI, HEBREW, LATIN, SCRIPTS, script_index},
    trigram::LanguageGroup,
};
use std::cmp::Reverse;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Script {
    Latin,
    Cyrillic,
    Arabic,
    Mandarin,
    Devanagari,
    Hebrew,
    Ethiopic,
    Georgian,
    Bengali,
    Hangul,
    Hiragana,
    Katakana,
    Greek,
    Kannada,
    Tamil,
    Thai,
    Gujarati,
    Gurmukhi,
    Telugu,
    Malayalam,
    Oriya,
    Myanmar,
    Sinhala,
    Khmer,
    Armenian,
}

pub(super) enum ScriptLanguages {
    One(Lang),
    Han,
    Group(&'static LanguageGroup),
}

pub(super) const NO_SCRIPT: usize = SCRIPTS.len();
const LATIN_AND_CYRILLIC: usize = NO_SCRIPT + 1;

const _: () = {
    let mut index = 0;
    while index < SCRIPTS.len() {
        assert!(SCRIPTS[index] as usize == index);
        index += 1;
    }
};

pub(super) struct ScriptCounts([usize; LATIN_AND_CYRILLIC + 1]);

impl Script {
    pub fn languages(self) -> ScriptLanguages {
        ScriptLanguages::One(match self {
            Script::Latin => return ScriptLanguages::Group(&LATIN),
            Script::Cyrillic => return ScriptLanguages::Group(&CYRILLIC),
            Script::Arabic => return ScriptLanguages::Group(&ARABIC),
            Script::Devanagari => return ScriptLanguages::Group(&DEVANAGARI),
            Script::Hebrew => return ScriptLanguages::Group(&HEBREW),
            Script::Mandarin => return ScriptLanguages::Han,
            Script::Hiragana | Script::Katakana => Lang::Jpn,
            Script::Ethiopic => Lang::Amh,
            Script::Georgian => Lang::Kat,
            Script::Bengali => Lang::Ben,
            Script::Hangul => Lang::Kor,
            Script::Greek => Lang::Ell,
            Script::Kannada => Lang::Kan,
            Script::Tamil => Lang::Tam,
            Script::Thai => Lang::Tha,
            Script::Gujarati => Lang::Guj,
            Script::Gurmukhi => Lang::Pan,
            Script::Telugu => Lang::Tel,
            Script::Malayalam => Lang::Mal,
            Script::Oriya => Lang::Ori,
            Script::Myanmar => Lang::Mya,
            Script::Sinhala => Lang::Sin,
            Script::Khmer => Lang::Khm,
            Script::Armenian => Lang::Hye,
        })
    }

    fn contains(self, ch: char) -> bool {
        match script_index(ch) {
            LATIN_AND_CYRILLIC => matches!(self, Script::Latin | Script::Cyrillic),
            index => index == self as usize,
        }
    }
}

impl ScriptCounts {
    pub fn new(text: &str) -> Self {
        let mut counts = [0; LATIN_AND_CYRILLIC + 1];
        let mut ascii_letters = 0;
        if text.is_ascii() {
            ascii_letters = usize::from(text.bytes().any(|byte| byte.is_ascii_alphabetic()));
        } else {
            for ch in text.chars() {
                if ch.is_ascii() {
                    ascii_letters += usize::from(ch.is_ascii_alphabetic());
                } else {
                    counts[script_index(ch)] += 1;
                }
            }
        }
        counts[Script::Latin as usize] += ascii_letters;
        ScriptCounts(counts)
    }

    pub fn main_script(&self, text: &str) -> Option<Script> {
        let (mut main, mut most, mut is_shared) = (Script::Latin, 0, false);
        for (script, count) in SCRIPTS.into_iter().zip(self.0) {
            if count > most {
                (main, most, is_shared) = (script, count, false);
            } else {
                is_shared |= count == most;
            }
        }
        if self.0[LATIN_AND_CYRILLIC] > 0 || (is_shared && most > 0) {
            first_of_shared_scripts(text)
        } else {
            (most > 0).then_some(main)
        }
    }

    pub fn han_language(&self) -> (Lang, f64) {
        let count = |script: Script| self.0[script as usize];
        let japanese = count(Script::Katakana) + count(Script::Hiragana);
        let ratio = japanese as f64 / (count(Script::Mandarin) + japanese) as f64;
        if ratio > 0.2 {
            (Lang::Jpn, 1.0)
        } else if ratio > 0.05 {
            (Lang::Jpn, 0.5)
        } else if ratio > 0.02 {
            (Lang::Cmn, 0.5)
        } else {
            (Lang::Cmn, 1.0)
        }
    }
}

#[cold]
#[inline(never)]
fn first_of_shared_scripts(text: &str) -> Option<Script> {
    let mut counts = SCRIPTS.map(|script| (script, 0usize));
    for ch in text.chars() {
        if let Some(index) = counts.iter().position(|(script, _)| script.contains(ch)) {
            counts[index].1 += 1;
            if index > 0 {
                counts.swap(index - 1, index);
            }
        }
    }
    counts.sort_unstable_by_key(|(_, count)| Reverse(*count));
    counts
        .first()
        .filter(|(_, count)| *count > 0)
        .map(|(script, _)| *script)
}
