/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::{
    lang::Lang,
    symbols::{MAX_SYMBOLS, SymbolText, Unsupported},
    tables::{MAX_LANGUAGES, POSITION_BITS},
};
use ahash::AHashMap;
use std::cmp::{Ordering, Reverse};

pub(super) const FOREIGN: u8 = u8::MAX;

const MAX_TRIGRAM_DISTANCE: i32 = 300;
const MAX_TOTAL_DISTANCE: i32 = MAX_TRIGRAM_DISTANCE * MAX_TRIGRAM_DISTANCE;
const TEXT_TRIGRAMS: usize = 600;
const EXPECTED_PAIRS: usize = 256;
const MAX_COUNTED_TEXT: usize = u16::MAX as usize;

type SymbolSet = [u64; MAX_SYMBOLS / u64::BITS as usize];

pub(super) struct LanguageGroup {
    pub languages: &'static [Lang],
    pub has_alphabets: bool,
    pub characters: &'static [Character],
    pub symbols: usize,
    pub pairs: &'static [u16],
    pub rows: &'static [TrigramRow],
    pub starts: &'static [u16],
    pub entries: &'static [u16],
}

pub(super) struct Character {
    pub ch: char,
    pub symbol: u8,
    pub languages: u64,
}

pub(super) struct TrigramRow {
    pub thirds: SymbolSet,
    pub start: u16,
}

struct LanguageScores {
    group: &'static LanguageGroup,
    characters: usize,
    common: usize,
    known: [usize; MAX_LANGUAGES],
    trigrams: usize,
    saved_distance: [i32; MAX_LANGUAGES],
}

struct TrigramCount {
    count: u16,
    symbols: [u8; 3],
}

impl LanguageGroup {
    pub fn detect(&'static self, text: &str) -> (Lang, f64) {
        let mut scores = LanguageScores::new(self);
        let symbols = if text.len() <= MAX_COUNTED_TEXT {
            SymbolText::new(text)
        } else {
            Err(Unsupported::TooManySymbols)
        };
        match symbols {
            Ok(symbols) => scores.add_symbols(&symbols),
            Err(Unsupported::ContextualLowercase) => {
                let text = text.to_lowercase();
                match SymbolText::new(&text) {
                    Ok(symbols) => scores.add_symbols(&symbols),
                    Err(_) => scores.add_lowercase(&text),
                }
            }
            Err(Unsupported::TooManySymbols) => scores.add_lowercase(&text.to_lowercase()),
        }
        scores.best()
    }

    fn character(&self, ch: char) -> Option<&'static Character> {
        self.characters
            .binary_search_by_key(&ch, |character| character.ch)
            .ok()
            .and_then(|index| self.characters.get(index))
    }

    #[inline(always)]
    fn positions(&self, [first, second, third]: [u8; 3]) -> &'static [u16] {
        if first == FOREIGN || second == FOREIGN || third == FOREIGN {
            return &[];
        }
        let pair = self.pairs[usize::from(first) * self.symbols + usize::from(second)];
        let row = &self.rows[usize::from(pair)];
        let (word, bit) = symbol_bit(usize::from(third));
        let thirds = row.thirds[word];
        if thirds & bit == 0 {
            return &[];
        }
        let before = row.thirds[..word]
            .iter()
            .map(|thirds| thirds.count_ones())
            .sum::<u32>()
            + (thirds & (bit - 1)).count_ones();
        let index = usize::from(row.start) + before as usize;
        &self.entries[usize::from(self.starts[index])..usize::from(self.starts[index + 1])]
    }
}

#[inline(always)]
fn symbol_bit(symbol: usize) -> (usize, u64) {
    (
        symbol / u64::BITS as usize % (MAX_SYMBOLS / u64::BITS as usize),
        1 << (symbol % u64::BITS as usize),
    )
}

#[inline(always)]
fn for_each_descending(set: &SymbolSet, mut visit: impl FnMut(usize)) {
    for (word, &bits) in set.iter().enumerate().rev() {
        let mut bits = bits;
        while bits != 0 {
            let bit = u64::BITS - 1 - bits.leading_zeros();
            bits ^= 1 << bit;
            visit(word * u64::BITS as usize + bit as usize);
        }
    }
}

fn count_trigrams(codes: &[u8], symbols: usize) -> Vec<TrigramCount> {
    let mut pairs = vec![0u16; symbols * symbols];
    let mut seconds = vec![SymbolSet::default(); symbols];
    let expected_pairs = codes.len().min(EXPECTED_PAIRS);
    let mut thirds = Vec::with_capacity(expected_pairs + 2);
    let mut counts = Vec::with_capacity((expected_pairs + 2) * symbols);
    thirds.push(SymbolSet::default());
    counts.resize(symbols, 0u16);

    let mut codes = codes.iter().map(|&code| usize::from(code)).chain([0]);
    let mut first = 0;
    let mut second = codes.next().unwrap_or_default();
    for third in codes {
        let pair = &mut pairs[first * symbols + second];
        if *pair == 0 {
            *pair = thirds.len() as u16;
            thirds.push(SymbolSet::default());
            counts.resize(counts.len() + symbols, 0);
            let (word, bit) = symbol_bit(second);
            seconds[first][word] |= bit;
        }
        let row = usize::from(*pair);
        counts[row * symbols + third] += 1;
        let (word, bit) = symbol_bit(third);
        thirds[row][word] |= bit;
        (first, second) = (second, third);
    }

    seconds[0][0] &= !1;
    let mut trigrams = Vec::with_capacity(thirds.len() * 4);
    for (first, seconds) in seconds.iter().enumerate().rev() {
        for_each_descending(seconds, |second| {
            let row = usize::from(pairs[first * symbols + second]);
            let mut thirds = thirds[row];
            if second == 0 {
                thirds[0] &= !1;
            }
            let counts = &counts[row * symbols..][..symbols];
            for_each_descending(&thirds, |third| {
                trigrams.push(TrigramCount {
                    count: counts[third],
                    symbols: [first as u8, second as u8, third as u8],
                });
            });
        });
    }
    trigrams
}

impl LanguageScores {
    fn new(group: &'static LanguageGroup) -> Self {
        LanguageScores {
            group,
            characters: 0,
            common: 0,
            known: [0; MAX_LANGUAGES],
            trigrams: 0,
            saved_distance: [0; MAX_LANGUAGES],
        }
    }

    fn add_symbols(&mut self, text: &SymbolText) {
        let trigrams = count_trigrams(&text.codes, text.symbols.len());
        self.trigrams = trigrams.len().min(TEXT_TRIGRAMS);

        let mut occurrences = [0usize; MAX_SYMBOLS];
        let mut most = 0;
        for trigram in &trigrams {
            occurrences[usize::from(trigram.symbols[1])] += usize::from(trigram.count);
            most = most.max(trigram.count);
        }

        let mut known = [FOREIGN; MAX_SYMBOLS];
        for ((&ch, occurrences), known) in text.symbols.iter().zip(occurrences).zip(&mut known) {
            let character = self.group.character(ch);
            if ch != ' ' {
                self.add_character(character, occurrences);
            }
            if let Some(character) = character {
                *known = character.symbol;
            }
        }

        let mut ranks = vec![0u32; usize::from(most) + 1];
        for trigram in &trigrams {
            ranks[usize::from(trigram.count)] += 1;
        }
        let mut more_frequent = 0;
        for rank in ranks.iter_mut().rev() {
            more_frequent += std::mem::replace(rank, more_frequent);
        }
        for trigram in &trigrams {
            let next = &mut ranks[usize::from(trigram.count)];
            let rank = *next as usize;
            *next += 1;
            if rank < TEXT_TRIGRAMS {
                self.add_trigram(
                    rank,
                    trigram
                        .symbols
                        .map(|symbol| known[usize::from(symbol) % MAX_SYMBOLS]),
                );
            }
        }
    }

    fn add_lowercase(&mut self, text: &str) {
        let mut trigrams: AHashMap<[char; 3], u32> = AHashMap::new();
        let mut chars = text
            .chars()
            .map(|ch| {
                if ch.is_ascii() && !ch.is_ascii_alphabetic() && ch != '\u{7f}' {
                    ' '
                } else {
                    ch
                }
            })
            .chain([' ']);
        let mut first = ' ';
        let mut second = chars.next().unwrap_or(' ');
        for third in chars {
            if second != ' ' || (first != ' ' && third != ' ') {
                *trigrams.entry([first, second, third]).or_default() += 1;
            }
            (first, second) = (second, third);
        }

        let mut occurrences: AHashMap<char, usize> = AHashMap::new();
        for ([_, second, _], count) in &trigrams {
            if *second != ' ' {
                *occurrences.entry(*second).or_default() += *count as usize;
            }
        }
        for (ch, occurrences) in occurrences {
            self.add_character(self.group.character(ch), occurrences);
        }

        let mut trigrams = trigrams
            .into_iter()
            .map(|(trigram, count)| (count, trigram))
            .collect::<Vec<_>>();
        if trigrams.len() > TEXT_TRIGRAMS {
            trigrams.select_nth_unstable_by(TEXT_TRIGRAMS, |a, b| b.cmp(a));
            trigrams.truncate(TEXT_TRIGRAMS);
        }
        trigrams.sort_unstable_by(|a, b| b.cmp(a));
        self.trigrams = trigrams.len();
        for (rank, (_, trigram)) in trigrams.into_iter().enumerate() {
            self.add_trigram(
                rank,
                trigram.map(|ch| {
                    self.group
                        .character(ch)
                        .map_or(FOREIGN, |character| character.symbol)
                }),
            );
        }
    }

    fn add_character(&mut self, character: Option<&Character>, occurrences: usize) {
        self.characters += occurrences;
        let Some(character) = character else {
            return;
        };
        let missing = !character.languages & ((1 << self.group.languages.len()) - 1);
        if missing == 0 {
            self.common += occurrences;
        } else {
            let mut languages = character.languages;
            while languages != 0 {
                self.known[languages.trailing_zeros() as usize] += occurrences;
                languages &= languages - 1;
            }
        }
    }

    #[inline(always)]
    fn add_trigram(&mut self, rank: usize, symbols: [u8; 3]) {
        for &entry in self.group.positions(symbols) {
            let position = usize::from(entry & ((1 << POSITION_BITS) - 1));
            self.saved_distance[usize::from(entry >> POSITION_BITS)] +=
                MAX_TRIGRAM_DISTANCE - rank.abs_diff(position) as i32;
        }
    }

    fn alphabet_score(&self, language: usize) -> usize {
        (2 * (self.common + self.known[language])).saturating_sub(self.characters)
    }

    fn trigram_score(&self, language: usize) -> f64 {
        let trigrams = self.trigrams as i32;
        let max_distance = trigrams * MAX_TRIGRAM_DISTANCE;
        let missing_trigrams = (MAX_TRIGRAM_DISTANCE - trigrams).max(0);
        let distance = (MAX_TOTAL_DISTANCE
            - self.saved_distance[language]
            - missing_trigrams * MAX_TRIGRAM_DISTANCE)
            .clamp(0, MAX_TOTAL_DISTANCE);
        f64::from(max_distance - distance) / f64::from(max_distance)
    }

    fn best(&self) -> (Lang, f64) {
        let has_alphabets = self.group.has_alphabets;
        let characters = if has_alphabets { self.characters } else { 1 };
        let alphabet_weight =
            (-(characters as f64 / 300.0) + 2.0 / 3.0).clamp(1.0 / 3.0, 2.0 / 3.0);
        let trigram_weight = 1.0 - alphabet_weight;
        let score = |language: usize| {
            let alphabet_score = if has_alphabets {
                self.alphabet_score(language) as f64 / characters as f64
            } else {
                1.0
            };
            alphabet_score * alphabet_weight + self.trigram_score(language) * trigram_weight
        };

        let (mut best, mut highest, mut second) = (Lang::Eng, f64::MIN, f64::MIN);
        for (language, &lang) in self.group.languages.iter().enumerate() {
            let score = score(language);
            if score > highest {
                second = highest;
                (best, highest) = (lang, score);
            } else {
                second = second.max(score);
            }
        }
        if highest == second {
            best = self.first_of_equal_scores(score);
        }
        (best, confidence(highest, second, self.trigrams))
    }

    #[cold]
    #[inline(never)]
    fn first_of_equal_scores(&self, score: impl Fn(usize) -> f64) -> Lang {
        let mut alphabets = self
            .group
            .languages
            .iter()
            .enumerate()
            .map(|(language, _)| (language as u8, self.alphabet_score(language)))
            .collect::<Vec<_>>();
        if self.group.has_alphabets {
            alphabets.sort_unstable_by_key(|(_, score)| Reverse(*score));
        }
        let mut scores = alphabets
            .into_iter()
            .map(|(language, _)| (language, score(usize::from(language))))
            .collect::<Vec<_>>();
        scores.sort_unstable_by(|a, b| b.1.partial_cmp(&a.1).unwrap_or(Ordering::Less));
        scores
            .first()
            .and_then(|(language, _)| self.group.languages.get(usize::from(*language)))
            .copied()
            .unwrap_or(Lang::Eng)
    }
}

fn confidence(highest: f64, second: f64, trigrams: usize) -> f64 {
    if highest == 0.0 {
        0.0
    } else if second == 0.0 {
        highest
    } else {
        let confident_rate = (3.0 / trigrams as f64) + 0.015;
        let rate = (highest - second) / second;
        if rate > confident_rate {
            1.0
        } else {
            rate / confident_rate
        }
    }
}
