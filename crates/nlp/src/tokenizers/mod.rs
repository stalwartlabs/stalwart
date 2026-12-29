/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

pub mod chinese;
pub mod japanese;
pub mod space;
pub mod stream;
pub mod types;
pub(crate) mod unicode;
pub mod word;

use std::{borrow::Cow, ops::Range, str::Chars};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Token<T> {
    pub word: T,
    pub from: usize,
    pub to: usize,
}

struct SourceOffsets<'x> {
    source: Chars<'x>,
    position: usize,
    lowercase_ahead: usize,
}

pub trait InnerToken<'x>: Sized {
    fn new_alphabetic(value: impl Into<Cow<'x, str>>) -> Self;
    fn unwrap_alphabetic(self) -> Cow<'x, str>;
    fn is_alphabetic(&self) -> bool;
    fn is_alphabetic_8bit(&self) -> bool;
}

impl<'x> InnerToken<'x> for Cow<'x, str> {
    fn new_alphabetic(value: impl Into<Cow<'x, str>>) -> Self {
        value.into()
    }

    fn is_alphabetic(&self) -> bool {
        true
    }

    fn is_alphabetic_8bit(&self) -> bool {
        !self.is_ascii()
    }

    fn unwrap_alphabetic(self) -> Cow<'x, str> {
        self
    }
}

impl<T> Token<T> {
    pub fn new(offset: usize, len: usize, word: T) -> Token<T> {
        debug_assert!(offset <= u32::MAX as usize);
        Token {
            from: offset,
            to: offset + len,
            word,
        }
    }
}

fn has_same_char_starts(source: &str, lowercase: &str) -> bool {
    let is_start = |byte: u8| byte & 0xc0 != 0x80;
    source.len() == lowercase.len()
        && source
            .bytes()
            .zip(lowercase.bytes())
            .fold(true, |is_same, (left, right)| {
                is_same & (is_start(left) == is_start(right))
            })
}

impl<'x> SourceOffsets<'x> {
    #[inline(never)]
    fn new(text: &'x str, token: Range<usize>, lowercase: &str) -> Option<Self> {
        let position = token.start;
        let source = text.get(token)?;
        (!has_same_char_starts(source, lowercase)).then(|| SourceOffsets {
            source: source.chars(),
            position,
            lowercase_ahead: 0,
        })
    }

    #[inline(never)]
    fn advance(&mut self, len: usize) -> Range<usize> {
        let from = self.position;
        while self.lowercase_ahead < len
            && let Some(ch) = self.source.next()
        {
            self.lowercase_ahead += ch.to_lowercase().map(char::len_utf8).sum::<usize>();
            self.position += ch.len_utf8();
        }
        self.lowercase_ahead = self.lowercase_ahead.saturating_sub(len);
        from..self.position
    }
}
