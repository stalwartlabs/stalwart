/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use std::{borrow::Cow, sync::LazyLock, vec::IntoIter};

use jieba_rs::Jieba;

use super::{InnerToken, SourceOffsets, Token};

pub(crate) static JIEBA: LazyLock<Jieba> = LazyLock::new(Jieba::new);

pub struct ChineseTokenizer<'x, T, I>
where
    T: Iterator<Item = Token<I>>,
    I: InnerToken<'x>,
{
    text: &'x str,
    tokenizer: T,
    tokens: IntoIter<Token<I>>,
}

impl<'x, T, I> ChineseTokenizer<'x, T, I>
where
    T: Iterator<Item = Token<I>>,
    I: InnerToken<'x>,
{
    pub fn new(text: &'x str, tokenizer: T) -> Self {
        ChineseTokenizer {
            text,
            tokenizer,
            tokens: Vec::new().into_iter(),
        }
    }
}

impl<'x, T, I> Iterator for ChineseTokenizer<'x, T, I>
where
    T: Iterator<Item = Token<I>>,
    I: InnerToken<'x>,
{
    type Item = Token<I>;

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            if let Some(token) = self.tokens.next() {
                return Some(token);
            } else {
                let token = self.tokenizer.next()?;
                if token.word.is_alphabetic_8bit() {
                    let mut token_to = token.from;
                    match token.word.unwrap_alphabetic() {
                        Cow::Borrowed(word) => {
                            self.tokens = JIEBA
                                .cut(word, false)
                                .into_iter()
                                .map(|cut| {
                                    let token_from = token_to;
                                    token_to += cut.word.len();
                                    Token {
                                        word: I::new_alphabetic(cut.word),
                                        from: token_from,
                                        to: token_to,
                                    }
                                })
                                .collect::<Vec<_>>()
                                .into_iter();
                        }
                        Cow::Owned(word) => {
                            let mut tokens = JIEBA
                                .cut(&word, false)
                                .into_iter()
                                .map(|cut| {
                                    let token_from = token_to;
                                    token_to += cut.word.len();
                                    Token {
                                        word: I::new_alphabetic(cut.word.to_string()),
                                        from: token_from,
                                        to: token_to,
                                    }
                                })
                                .collect::<Vec<_>>();
                            if let Some(mut offsets) =
                                SourceOffsets::new(self.text, token.from..token.to, &word)
                            {
                                for token in &mut tokens {
                                    let source = offsets.advance(token.to - token.from);
                                    token.from = source.start;
                                    token.to = source.end;
                                }
                            }
                            self.tokens = tokens.into_iter();
                        }
                    }
                } else {
                    return token.into();
                }
            }
        }
    }
}

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../../stalwart-tests/unit/nlp/src/tokenizers/chinese/tests.rs"]
mod tests;
