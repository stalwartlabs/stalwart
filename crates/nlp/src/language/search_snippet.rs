/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::Language;
use crate::tokenizers::unicode::is_alphanumeric;
use memchr::{memchr2_iter, memmem};
use std::collections::VecDeque;

fn escape_char(c: char, string: &mut String) {
    match c {
        '&' => string.push_str("&amp;"),
        '<' => string.push_str("&lt;"),
        '>' => string.push_str("&gt;"),
        '"' => string.push_str("&quot;"),
        '\n' | '\r' => string.push(' '),
        _ => string.push(c),
    }
}

fn escape_char_len(c: char) -> usize {
    match c {
        '&' => "&amp;".len(),
        '<' => "&lt;".len(),
        '>' => "&gt;".len(),
        '"' => "&quot;".len(),
        '\r' | '\n' => 1,
        _ => c.len_utf8(),
    }
}

const MAX_SNIPPET_LEN: usize = 255;
const MARK_LEN: usize = "<mark>".len() * 2;
const LEADING_CONTEXT_THRESHOLD: usize = 240;
const LEADING_CONTEXT_CHARS: usize = 40;
const LEADING_CONTEXT_WORDS: usize = 3;
const MAX_TOKEN_LEN: usize = 200;
const MIN_SEARCHED_LEN: usize = 1024;
const SEARCH_START: usize = 512;
const FIRST_SEARCH_CHUNK: usize = 256;
const MAX_SEARCH_CHUNK: usize = 4 << 10;
const MIN_SKIPPED_LEN: usize = 64;
const ASCII_LOWERCASED: [&[u8]; 2] = ["\u{130}".as_bytes(), "\u{212a}".as_bytes()];

#[derive(Clone, Copy)]
struct Term {
    offset: usize,
    len: usize,
}

struct SnippetWriter<'x> {
    text: &'x str,
    snippet: String,
    last_end: Option<usize>,
    scan_start: usize,
    stop_offset: usize,
}

enum Flow {
    Continue,
    Full,
}

fn search_start(text: &str, needles: &[impl AsRef<str>]) -> usize {
    let is_searchable = text.len() >= MIN_SEARCHED_LEN
        && needles.iter().all(|needle| {
            let needle = needle.as_ref();
            needle.len() <= MAX_TOKEN_LEN && needle.is_ascii()
        });
    if is_searchable {
        SEARCH_START
    } else {
        usize::MAX
    }
}

#[inline(never)]
fn first_candidate(text: &str, needles: &[impl AsRef<str>], from: usize) -> Option<usize> {
    let ahead = text.get(from..text.floor_char_boundary(from + MAX_TOKEN_LEN))?;
    if ahead.chars().all(is_alphanumeric) {
        return Some(from);
    }
    let bytes = text.as_bytes();
    let needles = needles.iter().map(|needle| needle.as_ref().as_bytes());
    let overlap = needles
        .clone()
        .chain(ASCII_LOWERCASED)
        .map(<[u8]>::len)
        .max()?;
    let [dotted_i, kelvin] = ASCII_LOWERCASED;
    let mut lowercase = Vec::new();
    let mut start = from;
    let mut chunk_len = FIRST_SEARCH_CHUNK;

    while start < bytes.len() {
        let end = bytes.len().min(start + chunk_len + overlap);
        lowercase.clear();
        lowercase.extend(bytes.get(start..end)?.iter().map(u8::to_ascii_lowercase));
        let special = memchr2_iter(dotted_i[0], kelvin[0], &lowercase).find(|at| {
            lowercase
                .get(*at..)
                .is_some_and(|rest| rest.starts_with(dotted_i) || rest.starts_with(kelvin))
        });
        if let Some(candidate) = needles
            .clone()
            .filter_map(|needle| memmem::find(&lowercase, needle))
            .chain(special)
            .min()
        {
            return Some(start + candidate);
        }
        start += chunk_len;
        chunk_len = (chunk_len * 4).min(MAX_SEARCH_CHUNK);
    }
    None
}

#[inline(never)]
fn skipped_start(text: &str, token_from: usize, candidate: usize) -> Option<usize> {
    if candidate < token_from + MIN_SKIPPED_LEN {
        return None;
    }
    let from = text.floor_char_boundary(token_from.max(candidate.saturating_sub(MAX_TOKEN_LEN)));
    text.get(from..candidate)?
        .char_indices()
        .rfind(|(_, ch)| !is_alphanumeric(*ch))
        .map(|(separator, ch)| from + separator + ch.len_utf8())
}

fn phrase_restarts(needles: &[impl AsRef<str>]) -> Option<Vec<usize>> {
    let mut restarts = Vec::with_capacity(needles.len());
    let mut len = 0;
    restarts.push(len);
    for needle in needles.get(1..)? {
        while len > 0 && needles.get(len)?.as_ref() != needle.as_ref() {
            len = *restarts.get(len - 1)?;
        }
        if needles.get(len)?.as_ref() == needle.as_ref() {
            len += 1;
        }
        restarts.push(len);
    }
    Some(restarts)
}

pub fn generate_snippet(
    text: &str,
    needles: &[impl AsRef<str>],
    language: Language,
    is_exact: bool,
) -> Option<String> {
    let mut writer = SnippetWriter {
        text,
        snippet: String::new(),
        last_end: None,
        scan_start: 0,
        stop_offset: usize::MAX,
    };
    let mut tokens = language.tokenize_text(text, MAX_TOKEN_LEN);
    if is_exact {
        let restarts = phrase_restarts(needles)?;
        let first_needle = needles.get(..1)?;
        writer.stop_offset = search_start(text, first_needle);
        let mut matched: VecDeque<Term> = VecDeque::new();
        while let Some(token) = tokens.next() {
            let is_next = loop {
                if needles.get(matched.len())?.as_ref() == token.word.as_ref() {
                    break true;
                }
                let Some(last) = matched.len().checked_sub(1) else {
                    break false;
                };
                matched.drain(..matched.len() - restarts.get(last)?);
            };
            if is_next {
                matched.push_back(Term {
                    offset: token.from,
                    len: token.to - token.from,
                });
                if matched.len() == needles.len() {
                    for &term in &matched {
                        if let Flow::Full = writer.push(term)? {
                            return Some(writer.snippet);
                        }
                    }
                    matched.drain(..matched.len() - restarts.last()?);
                }
            }
            let next_start = matched.front().map_or(token.to, |term| term.offset);
            if next_start < writer.stop_offset {
                continue;
            }
            if writer.last_end.is_some() {
                break;
            }
            if matched.is_empty() {
                writer.stop_offset = usize::MAX;
                let candidate = first_candidate(text, first_needle, token.to)?;
                if let Some(start) = skipped_start(text, token.to, candidate) {
                    writer.scan_start = start;
                    tokens = language.tokenize_text(text.get(start..)?, MAX_TOKEN_LEN);
                }
            }
        }
    } else {
        writer.stop_offset = search_start(text, needles);
        while let Some(token) = tokens.next() {
            if token.from >= writer.stop_offset {
                if writer.last_end.is_some() {
                    break;
                }
                writer.stop_offset = usize::MAX;
                let candidate = first_candidate(text, needles, token.from)?;
                if let Some(start) = skipped_start(text, token.from, candidate) {
                    writer.scan_start = start;
                    tokens = language.tokenize_text(text.get(start..)?, MAX_TOKEN_LEN);
                    continue;
                }
            }
            let word = token.word.as_ref();
            if needles.iter().map(AsRef::as_ref).any(|needle: &str| {
                needle.len() <= word.len()
                    && (needle == word || needle.len() > 2 && word.contains(needle))
            }) && let Flow::Full = writer.push(Term {
                offset: token.from,
                len: token.to - token.from,
            })? {
                return Some(writer.snippet);
            }
        }
    }

    writer.finish()
}

impl SnippetWriter<'_> {
    fn push(&mut self, term: Term) -> Option<Flow> {
        let start = self.scan_start + term.offset;
        let flow = match self.last_end {
            Some(end) if start < end => return Some(Flow::Continue),
            Some(end) => self.write_gap(end, start)?,
            None => self.write_leading_context(start)?,
        };
        if let Flow::Full = flow {
            return Some(Flow::Full);
        }

        if self.snippet.len() + MARK_LEN + term.len + 1 > MAX_SNIPPET_LEN {
            return Some(Flow::Full);
        }

        let end = start + term.len;
        self.snippet.push_str("<mark>");
        self.snippet.push_str(self.text.get(start..end)?);
        self.snippet.push_str("</mark>");
        self.last_end = Some(end);
        self.stop_offset = self.overflow_offset(end) - self.scan_start;

        Some(Flow::Continue)
    }

    fn finish(mut self) -> Option<String> {
        let end = self.last_end?;
        self.write_gap(end, self.text.len())?;
        Some(self.snippet)
    }

    fn write_leading_context(&mut self, start_offset: usize) -> Option<Flow> {
        self.snippet
            .reserve(self.text.len().min(MAX_SNIPPET_LEN + 1));

        if start_offset > 0 {
            let mut word_count = 0;
            let mut from_offset = 0;
            let mut last_is_space = false;

            if self.text.len() > LEADING_CONTEXT_THRESHOLD {
                for (pos, char) in self.text.get(0..start_offset)?.char_indices().rev() {
                    if char.is_whitespace() {
                        if !last_is_space {
                            word_count += 1;
                            if word_count == LEADING_CONTEXT_WORDS {
                                break;
                            }
                            last_is_space = true;
                        }
                    } else {
                        last_is_space = false;
                    }
                    from_offset = pos;
                    if start_offset - from_offset >= LEADING_CONTEXT_CHARS {
                        break;
                    }
                }
            }

            return self.write_gap(from_offset, start_offset);
        }

        Some(Flow::Continue)
    }

    fn write_gap(&mut self, from: usize, to: usize) -> Option<Flow> {
        let mut last_is_space = false;
        for char in self.text.get(from..to)?.chars() {
            if !char.is_whitespace() {
                last_is_space = false;
            } else {
                if last_is_space {
                    continue;
                }
                last_is_space = true;
            }

            if self.snippet.len() + escape_char_len(char) <= MAX_SNIPPET_LEN {
                escape_char(char, &mut self.snippet);
            } else {
                return Some(Flow::Full);
            }
        }

        Some(Flow::Continue)
    }

    fn overflow_offset(&self, from: usize) -> usize {
        let Some(rest) = self.text.get(from..) else {
            return usize::MAX;
        };
        let mut len = self.snippet.len();
        let mut last_is_space = false;
        for (pos, char) in rest.char_indices() {
            if !char.is_whitespace() {
                last_is_space = false;
            } else {
                if last_is_space {
                    continue;
                }
                last_is_space = true;
            }
            len += escape_char_len(char);
            if len > MAX_SNIPPET_LEN {
                return from + pos;
            }
        }
        usize::MAX
    }
}

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../../stalwart-tests/unit/nlp/src/language/search_snippet/tests.rs"]
mod tests;
