/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{
    MatchAs,
    compiler::{
        Number,
        grammar::{Comparator, RelationalMatch},
    },
    runtime::Variable,
};
use memchr::memmem;
use std::{borrow::Cow, cell::Cell, cmp::Ordering};

const CAPITAL_SIGMA: char = '\u{3A3}';
const KELVIN_SIGN: &str = "\u{212A}";
const CAPITAL_I_WITH_DOT: &str = "\u{130}";
const MAX_CASE_RATIO: usize = 5;

pub(crate) trait Comparable {
    fn to_str(&'_ self) -> Cow<'_, str>;
    fn to_number(&self) -> Number;
}

impl Comparator {
    #[inline(always)]
    pub(crate) fn from_code(code: u8) -> Comparator {
        match code {
            0 => Comparator::Elbonia,
            2 => Comparator::AsciiCaseMap,
            3 => Comparator::AsciiNumeric,
            _ => Comparator::Octet,
        }
    }

    #[inline(always)]
    pub(crate) fn code(&self) -> u8 {
        match self {
            Comparator::Elbonia | Comparator::Other(_) => 0,
            Comparator::Octet => 1,
            Comparator::AsciiCaseMap => 2,
            Comparator::AsciiNumeric => 3,
        }
    }

    #[inline(always)]
    pub(crate) fn is_casemap(&self) -> bool {
        matches!(self, Comparator::AsciiCaseMap)
    }

    pub(crate) fn is(&self, a: &impl Comparable, b: &impl Comparable) -> bool {
        match self {
            Comparator::Octet => a.to_str() == b.to_str(),
            Comparator::AsciiNumeric => RelationalMatch::Eq.cmp(&a.to_number(), &b.to_number()),
            _ => casemap_eq(a.to_str().as_ref(), b.to_str().as_ref()),
        }
    }

    pub(crate) fn contains(&self, haystack: &str, needle: &str) -> bool {
        needle.is_empty()
            || match self {
                Comparator::Octet => memmem::find(haystack.as_bytes(), needle.as_bytes()).is_some(),
                _ => contains_ignore_ascii_case(haystack, needle),
            }
    }

    pub(crate) fn relational(
        &self,
        relation: &RelationalMatch,
        a: &impl Comparable,
        b: &impl Comparable,
    ) -> bool {
        match self {
            Comparator::Octet => relation.cmp(a.to_str().as_ref(), b.to_str().as_ref()),
            Comparator::AsciiNumeric => relation.cmp(&a.to_number(), &b.to_number()),
            _ => relation.matches(casemap_cmp(a.to_str().as_ref(), b.to_str().as_ref())),
        }
    }

    pub(crate) fn as_match(&self) -> MatchAs {
        match self {
            Comparator::AsciiCaseMap => MatchAs::Lowercase,
            Comparator::AsciiNumeric => MatchAs::Number,
            _ => MatchAs::Octet,
        }
    }
}

pub(crate) fn casemap_eq(a: &str, b: &str) -> bool {
    a.eq_ignore_ascii_case(b) || lowercase_eq(a, b)
}

#[inline(never)]
fn lowercase_eq(a: &str, b: &str) -> bool {
    let common = common_ascii(a.bytes(), b.bytes());
    match ascii_order(a.as_bytes().get(common), b.as_bytes().get(common)) {
        Some(order) => order.is_eq(),
        None => !outgrows(a, b) && !outgrows(b, a) && lowercase_order(a, b, common).is_eq(),
    }
}

pub(crate) fn casemap_cmp(a: &str, b: &str) -> Ordering {
    let common = common_ascii(a.bytes(), b.bytes());
    ascii_order(a.as_bytes().get(common), b.as_bytes().get(common))
        .unwrap_or_else(|| lowercase_order(a, b, common))
}

fn lowercase_order(a: &str, b: &str, common: usize) -> Ordering {
    let has_sigma = Cell::new(false);
    let order = lowercase_chars(a.get(common..), &has_sigma)
        .cmp(lowercase_chars(b.get(common..), &has_sigma));
    if has_sigma.get() {
        a.to_lowercase().cmp(&b.to_lowercase())
    } else {
        order
    }
}

pub(crate) fn contains_ignore_ascii_case(haystack: &str, needle: &str) -> bool {
    if needle.len() > haystack.len() {
        !outgrows(needle, haystack) && !needle.is_ascii() && contains_lowercase(haystack, needle)
    } else if needle.is_ascii() {
        contains_ascii(haystack, needle)
    } else {
        contains_lowercase(haystack, needle)
    }
}

fn contains_lowercase(haystack: &str, needle: &str) -> bool {
    let needle = needle.to_lowercase();
    if needle.is_ascii() {
        contains_ascii(haystack, &needle)
    } else {
        !haystack.is_ascii()
            && memmem::find(haystack.to_lowercase().as_bytes(), needle.as_bytes()).is_some()
    }
}

fn outgrows(text: &str, other: &str) -> bool {
    text.len() > other.len().saturating_mul(MAX_CASE_RATIO)
}

fn contains_ascii(haystack: &str, needle: &str) -> bool {
    let Some(finder) = CaselessFinder::new(needle.as_bytes(), haystack.len()) else {
        return true;
    };
    let mut rework = 0;
    let found = match finder.find(haystack.as_bytes(), &mut rework, haystack.len(), |_| Ok(())) {
        Search::Found(_) => true,
        Search::Missing => false,
        Search::Exhausted => memmem::find(
            &haystack.as_bytes().to_ascii_lowercase(),
            &needle.as_bytes().to_ascii_lowercase(),
        )
        .is_some(),
    };
    found
        || (has_ascii_lowercase_of(haystack, needle)
            && haystack
                .to_lowercase()
                .contains(&needle.to_ascii_lowercase()))
}

pub(crate) fn lowercases_to_ascii(text: &str) -> bool {
    [KELVIN_SIGN, CAPITAL_I_WITH_DOT]
        .iter()
        .any(|capital| memmem::find(text.as_bytes(), capital.as_bytes()).is_some())
}

fn has_ascii_lowercase_of(haystack: &str, needle: &str) -> bool {
    !haystack.is_ascii()
        && [(b'k', KELVIN_SIGN), (b'i', CAPITAL_I_WITH_DOT)]
            .into_iter()
            .any(|(letter, capital)| {
                memchr::memchr2(letter, letter.to_ascii_uppercase(), needle.as_bytes()).is_some()
                    && memmem::find(haystack.as_bytes(), capital.as_bytes()).is_some()
            })
}

pub(crate) fn starts_with_ignore_ascii_case(value: &str, prefix: &str) -> bool {
    let common = common_ascii(value.bytes(), prefix.bytes());
    if ascii_order(value.as_bytes().get(common), prefix.as_bytes().get(common)).is_some() {
        return common == prefix.len();
    }
    let has_sigma = Cell::new(false);
    let mut chars = lowercase_chars(value.get(common..), &has_sigma);
    let matched = lowercase_chars(prefix.get(common..), &has_sigma)
        .all(|expected| chars.next() == Some(expected));
    if has_sigma.get() {
        !outgrows(prefix, value) && value.to_lowercase().starts_with(&prefix.to_lowercase())
    } else {
        matched
    }
}

pub(crate) fn ends_with_ignore_ascii_case(value: &str, suffix: &str) -> bool {
    let common = common_ascii(value.bytes().rev(), suffix.bytes().rev());
    let (rest, expected) = (
        value.as_bytes().iter().rev().nth(common),
        suffix.as_bytes().iter().rev().nth(common),
    );
    if ascii_order(rest, expected).is_some() {
        return common == suffix.len();
    }
    let has_sigma = Cell::new(false);
    let mut chars = lowercase_chars(value.get(..value.len() - common), &has_sigma).rev();
    let matched = lowercase_chars(suffix.get(..suffix.len() - common), &has_sigma)
        .rev()
        .all(|expected| chars.next() == Some(expected));
    if has_sigma.get() {
        !outgrows(suffix, value) && value.to_lowercase().ends_with(&suffix.to_lowercase())
    } else {
        matched
    }
}

fn common_ascii(a: impl Iterator<Item = u8>, b: impl Iterator<Item = u8>) -> usize {
    a.zip(b)
        .take_while(|(a, b)| a.is_ascii() && a.eq_ignore_ascii_case(b))
        .count()
}

fn ascii_order(a: Option<&u8>, b: Option<&u8>) -> Option<Ordering> {
    match (a, b) {
        (Some(a), Some(b)) if a.is_ascii() && b.is_ascii() => {
            Some(a.to_ascii_lowercase().cmp(&b.to_ascii_lowercase()))
        }
        (Some(_), Some(_)) => None,
        (a, b) => Some(a.is_some().cmp(&b.is_some())),
    }
}

fn lowercase_chars<'a>(
    text: Option<&'a str>,
    has_sigma: &'a Cell<bool>,
) -> impl DoubleEndedIterator<Item = char> + 'a {
    text.unwrap_or_default().chars().flat_map(|char| {
        if char == CAPITAL_SIGMA {
            has_sigma.set(true);
        }
        char.to_lowercase()
    })
}

pub(crate) enum Search<T> {
    Found(T),
    Missing,
    Exhausted,
}

impl<T> Search<T> {
    pub(crate) fn found(self) -> Option<T> {
        match self {
            Search::Found(found) => Some(found),
            Search::Missing | Search::Exhausted => None,
        }
    }
}

pub(crate) struct CaselessFinder<'n> {
    needle: &'n [u8],
    anchor: u8,
    anchor_at: usize,
}

impl<'n> CaselessFinder<'n> {
    pub(crate) fn new(needle: &'n [u8], haystack_len: usize) -> Option<Self> {
        let num_anchors = if haystack_len < MIN_ANCHORED_LEN || haystack_len < needle.len() {
            1
        } else {
            needle.len()
        };
        needle
            .iter()
            .enumerate()
            .take(num_anchors)
            .min_by_key(|(_, byte)| byte_frequency(**byte))
            .map(|(anchor_at, anchor)| CaselessFinder {
                needle,
                anchor: *anchor,
                anchor_at,
            })
    }

    pub(crate) fn find<T>(
        &self,
        haystack: &[u8],
        rework: &mut usize,
        limit: usize,
        match_rest: impl Fn(usize) -> Result<T, usize>,
    ) -> Search<(usize, T)> {
        let num_starts = haystack.windows(self.needle.len()).len();
        let anchors = haystack
            .get(self.anchor_at..self.anchor_at + num_starts)
            .unwrap_or_default();
        for start in memchr::memchr2_iter(
            self.anchor.to_ascii_lowercase(),
            self.anchor.to_ascii_uppercase(),
            anchors,
        ) {
            let candidate = haystack.get(start..).unwrap_or_default();
            let matched = candidate
                .iter()
                .zip(self.needle)
                .take_while(|(a, b)| a.eq_ignore_ascii_case(b))
                .count();
            let matched = if matched == self.needle.len() {
                match match_rest(start) {
                    Ok(rest) => return Search::Found((start, rest)),
                    Err(matched) => matched,
                }
            } else {
                matched
            };
            *rework = rework.saturating_add(matched);
            if *rework > limit {
                return Search::Exhausted;
            }
        }
        Search::Missing
    }
}

const MIN_ANCHORED_LEN: usize = 256;

const LETTER_FREQUENCY: [u8; 26] = [
    24, 7, 15, 16, 26, 12, 10, 18, 22, 3, 5, 17, 13, 21, 23, 11, 1, 19, 20, 25, 14, 6, 9, 4, 8, 2,
];
const SYMBOL_FREQUENCY: u8 = 14;
const SPACE_FREQUENCY: u8 = 27;

fn byte_frequency(byte: u8) -> u8 {
    match byte {
        b' ' => SPACE_FREQUENCY,
        b'a'..=b'z' => LETTER_FREQUENCY[usize::from(byte - b'a')],
        b'A'..=b'Z' => LETTER_FREQUENCY[usize::from(byte - b'A')],
        _ => SYMBOL_FREQUENCY,
    }
}

impl Comparable for Variable<'_> {
    fn to_str(&'_ self) -> Cow<'_, str> {
        self.to_string()
    }

    fn to_number(&self) -> Number {
        self.to_number()
    }
}

impl Comparable for &str {
    fn to_str(&'_ self) -> Cow<'_, str> {
        (*self).into()
    }

    fn to_number(&self) -> Number {
        self.parse::<f64>()
            .map(Number::Float)
            .unwrap_or(Number::Float(0.0))
    }
}

impl Comparable for str {
    fn to_str(&'_ self) -> Cow<'_, str> {
        self.into()
    }

    fn to_number(&self) -> Number {
        self.parse::<f64>()
            .map(Number::Float)
            .unwrap_or(Number::Float(0.0))
    }
}

pub(crate) struct ConstantKey<'x>(pub(crate) &'x str);

impl Comparable for ConstantKey<'_> {
    fn to_str(&'_ self) -> Cow<'_, str> {
        Cow::Borrowed(self.0)
    }

    fn to_number(&self) -> Number {
        Variable::borrowed(self.0).to_number()
    }
}

impl RelationalMatch {
    #[inline(always)]
    pub(crate) fn from_code(code: u64) -> RelationalMatch {
        match code {
            0 => RelationalMatch::Gt,
            1 => RelationalMatch::Ge,
            2 => RelationalMatch::Lt,
            3 => RelationalMatch::Le,
            4 => RelationalMatch::Eq,
            _ => RelationalMatch::Ne,
        }
    }

    #[inline(always)]
    pub(crate) fn code(&self) -> u64 {
        match self {
            RelationalMatch::Gt => 0,
            RelationalMatch::Ge => 1,
            RelationalMatch::Lt => 2,
            RelationalMatch::Le => 3,
            RelationalMatch::Eq => 4,
            RelationalMatch::Ne => 5,
        }
    }

    pub fn matches(&self, ordering: Ordering) -> bool {
        match self {
            RelationalMatch::Gt => ordering == Ordering::Greater,
            RelationalMatch::Ge => ordering != Ordering::Less,
            RelationalMatch::Lt => ordering == Ordering::Less,
            RelationalMatch::Le => ordering != Ordering::Greater,
            RelationalMatch::Eq => ordering == Ordering::Equal,
            RelationalMatch::Ne => ordering != Ordering::Equal,
        }
    }

    pub fn cmp<T>(&self, a: &T, b: &T) -> bool
    where
        T: PartialOrd + ?Sized,
    {
        match self {
            RelationalMatch::Gt => a.gt(b),
            RelationalMatch::Ge => a.ge(b),
            RelationalMatch::Lt => a.lt(b),
            RelationalMatch::Le => a.le(b),
            RelationalMatch::Eq => a.eq(b),
            RelationalMatch::Ne => a.ne(b),
        }
    }
}

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../../../stalwart-tests/unit/sieve/src/runtime/tests/comparator/tests.rs"]
mod tests;
