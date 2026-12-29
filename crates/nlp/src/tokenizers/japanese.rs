/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::{InnerToken, SourceOffsets, Token};
use std::{borrow::Cow, ops::Range};

include!(concat!(env!("OUT_DIR"), "/segmenter.rs"));

const BLOCK_CHARS: usize = 16;
const CLASS_BITS: u32 = 3;
const WINDOW_CLASSES: u32 = 6;
const SCORED_CLASSES: u32 = 4;
const DECISION_BITS: u32 = 2;
const DECISIONS: u32 = 3;
const DECISION_MASK: usize = (1 << DECISION_BITS) - 1;
const INSIDE: usize = 1;
const BOUNDARY: usize = 2;

pub struct JapaneseTokenizer<'x, T> {
    text: &'x str,
    tokenizer: T,
    word: Option<SegmentedWord<'x>>,
}

struct SegmentedWord<'x> {
    text: Cow<'x, str>,
    from: usize,
    offsets: Option<Box<SourceOffsets<'x>>>,
    segmenter: Segmenter,
}

pub struct Words<'x> {
    text: &'x str,
    segmenter: Segmenter,
}

struct Symbol {
    scores: [i16; 6],
    first: u8,
    second: u8,
}

struct PairRow {
    seconds: u128,
    start: u16,
}

struct Pair {
    scores: [i16; 3],
    triples: [u8; 2],
}

struct Triple {
    scores: [i16; 4],
    third: u16,
}

struct Segmenter {
    window: Window,
    start: usize,
    position: usize,
    ends: usize,
    candidates: [usize; 2],
}

struct Window {
    scores: [i32; 6],
    classes: usize,
    decisions: usize,
    first: u8,
    pair: &'static Pair,
}

impl<'x, T> JapaneseTokenizer<'x, T> {
    pub fn new(text: &'x str, tokenizer: T) -> Self {
        JapaneseTokenizer {
            text,
            tokenizer,
            word: None,
        }
    }
}

impl<'x, T, I> Iterator for JapaneseTokenizer<'x, T>
where
    T: Iterator<Item = Token<I>>,
    I: InnerToken<'x>,
{
    type Item = Token<I>;

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            if let Some(token) = self.word.as_mut().and_then(SegmentedWord::next) {
                return Some(token);
            }
            self.word = None;
            let token = self.tokenizer.next()?;
            if !token.word.is_alphabetic_8bit() {
                return Some(token);
            }
            let text = token.word.unwrap_alphabetic();
            let offsets = match &text {
                Cow::Borrowed(_) => None,
                Cow::Owned(text) => {
                    SourceOffsets::new(self.text, token.from..token.to, text).map(Box::new)
                }
            };
            self.word = Some(SegmentedWord {
                text,
                from: token.from,
                offsets,
                segmenter: Segmenter::new(),
            });
        }
    }
}

impl<'x> SegmentedWord<'x> {
    fn next<I: InnerToken<'x>>(&mut self) -> Option<Token<I>> {
        let range = self.segmenter.next(&self.text)?;
        let (mut from, mut to) = (self.from + range.start, self.from + range.end);
        let word = match &self.text {
            Cow::Borrowed(text) => I::new_alphabetic(text.get(range)?),
            Cow::Owned(text) => {
                if let Some(offsets) = &mut self.offsets {
                    Range {
                        start: from,
                        end: to,
                    } = offsets.advance(range.len());
                }
                I::new_alphabetic(text.get(range)?.to_string())
            }
        };
        Some(Token { word, from, to })
    }
}

// Ported from https://github.com/woxtu/rust-tinysegmenter, MIT license

pub fn tokenize(text: &str) -> Words<'_> {
    Words {
        text,
        segmenter: Segmenter::new(),
    }
}

impl<'x> Iterator for Words<'x> {
    type Item = &'x str;

    fn next(&mut self) -> Option<Self::Item> {
        let range = self.segmenter.next(self.text)?;
        self.text.get(range)
    }
}

impl Segmenter {
    fn new() -> Self {
        let mut window = Window {
            scores: [0; 6],
            classes: 0,
            decisions: 0,
            first: 0,
            pair: &PAIRS[0],
        };
        window.push(BEGIN.1);
        Segmenter {
            window,
            start: 0,
            position: 0,
            ends: 0,
            candidates: [0; 2],
        }
    }

    fn next(&mut self, text: &str) -> Option<Range<usize>> {
        let start = self.start;
        if start == text.len() {
            return None;
        }
        self.start = self.next_boundary(text).unwrap_or(text.len());
        Some(start..self.start)
    }

    fn next_boundary(&mut self, text: &str) -> Option<usize> {
        for ch in text.get(self.position..)?.chars() {
            let offset = self.position;
            self.position += ch.len_utf8();
            if let Some(boundary) = self.push(char_code(ch), offset) {
                return Some(boundary);
            }
        }
        while let Some(&(_, code)) = END.get(self.ends) {
            self.ends += 1;
            if let Some(boundary) = self.push(code, text.len()) {
                return Some(boundary);
            }
        }
        None
    }

    #[inline(always)]
    fn push(&mut self, code: u16, offset: usize) -> Option<usize> {
        self.window.push(code);
        let [candidate, next] = self.candidates;
        self.candidates = [next, offset];
        (candidate > 0 && self.window.is_boundary()).then_some(candidate)
    }
}

impl Window {
    #[inline(always)]
    fn push(&mut self, code: u16) {
        let index = code >> CLASS_BITS;
        let symbol = &SYMBOLS[usize::from(index)];
        let [_, scores @ ..] = self.scores;
        self.scores[..5].copy_from_slice(&scores);
        self.scores[5] = 0;
        add_scores(&mut self.scores, &symbol.scores);

        let [start, end] = self.pair.triples;
        if start != end {
            for triple in &TRIPLES[usize::from(start)..usize::from(end)] {
                if triple.third == index {
                    add_scores(&mut self.scores, &triple.scores);
                }
            }
        }
        self.pair = pair(self.first, symbol.second);
        add_scores(&mut self.scores[1..], &self.pair.scores);
        self.first = symbol.first;

        self.classes = ((self.classes << CLASS_BITS) | (usize::from(code) % (1 << CLASS_BITS)))
            % (1 << (WINDOW_CLASSES * CLASS_BITS));
    }

    #[inline(always)]
    fn is_boundary(&mut self) -> bool {
        let scored_bits = SCORED_CLASSES * CLASS_BITS;
        let before = self.classes >> ((WINDOW_CLASSES - SCORED_CLASSES) * CLASS_BITS);
        let after = self.classes % (1 << scored_bits);
        let before_scores = &BEFORE_SCORES[before];
        let decision = |index: u32| self.decisions >> (index * DECISION_BITS) & DECISION_MASK;
        let score = self.scores[0]
            + i32::from(before_scores[decision(1)])
            + i32::from(before_scores[1 << DECISION_BITS | decision(0)])
            + i32::from(AFTER_SCORES[after])
            + i32::from(DECISION_SCORES[self.decisions][before >> (scored_bits - CLASS_BITS)]);
        let decision = if score < 0 { INSIDE } else { BOUNDARY };
        self.decisions =
            (self.decisions << DECISION_BITS | decision) % (1 << (DECISIONS * DECISION_BITS));
        score > 0
    }
}

#[inline(always)]
fn char_code(ch: char) -> u16 {
    let code = ch as usize;
    match CHAR_BLOCKS.get(code / BLOCK_CHARS) {
        Some(&block) => CHAR_PATTERNS[usize::from(block)][code % BLOCK_CHARS],
        None => [BEGIN]
            .iter()
            .chain(&END)
            .find(|(marker, _)| *marker == ch)
            .map_or(0, |(_, code)| *code),
    }
}

#[inline(always)]
fn pair(first: u8, second: u8) -> &'static Pair {
    let row = &PAIR_ROWS[usize::from(first)];
    let bit = 1u128 << (second % u128::BITS as u8);
    if row.seconds & bit == 0 {
        &PAIRS[0]
    } else {
        let before = (row.seconds & (bit - 1)).count_ones();
        &PAIRS[usize::from(row.start) + before as usize]
    }
}

#[inline(always)]
fn add_scores(totals: &mut [i32], scores: &[i16]) {
    for (total, &score) in totals.iter_mut().zip(scores) {
        *total += i32::from(score);
    }
}

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../../stalwart-tests/unit/nlp/src/tokenizers/japanese/tests.rs"]
mod tests;
