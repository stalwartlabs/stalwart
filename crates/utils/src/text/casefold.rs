/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::case::lowercase;
use icu_casemap::CaseMapper;
use std::borrow::Cow;
use writeable::Writeable;

pub trait PushFolded {
    fn push_folded(&mut self, char: char);
}

impl PushFolded for String {
    #[inline]
    fn push_folded(&mut self, char: char) {
        if char.is_ascii() {
            self.push(char.to_ascii_lowercase());
        } else {
            let _ = CaseMapper::new()
                .fold(char.encode_utf8(&mut [0; 4]))
                .write_to(self);
        }
    }
}

pub fn casefold(text: &str) -> Cow<'_, str> {
    if text.is_ascii() {
        return lowercase(text);
    }
    let mut folded = String::with_capacity(text.len());
    for char in text.chars() {
        folded.push_folded(char);
    }
    Cow::Owned(folded)
}

pub fn simple_casefold(c: &char) -> char {
    CaseMapper::new().simple_fold(*c)
}
