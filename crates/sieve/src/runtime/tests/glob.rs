/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::{
    ScanMeter,
    comparator::{
        CaselessFinder, Search, casemap_eq, contains_ignore_ascii_case,
        ends_with_ignore_ascii_case, lowercases_to_ascii, starts_with_ignore_ascii_case,
    },
};
use crate::{
    MAX_MATCH_VARIABLES, Sieve,
    bytecode::{Corrupt, Decoded, rec::Str},
};
use memchr::memmem;
use smallvec::SmallVec;
use std::{char::REPLACEMENT_CHARACTER, ops::Range};

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CompiledGlob {
    shape: Option<GlobShape>,
    pattern: GlobPattern,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum GlobShape {
    Literal(String),
    Prefix(String),
    Suffix(String),
    Contains(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct GlobPattern {
    pattern: Vec<PatternChar>,
    to_lower: bool,
    is_ascii: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PatternChar {
    WildcardMany(u32),
    WildcardSingle,
    Char(char),
}

const SHAPE_NONE: u8 = 0;
const SHAPE_LITERAL: u8 = 1;
const SHAPE_PREFIX: u8 = 2;
const SHAPE_SUFFIX: u8 = 3;
const SHAPE_CONTAINS: u8 = 4;

const ENC_MANY: u32 = 1 << 31;
const ENC_SINGLE: u32 = 1 << 30;

impl PatternChar {
    fn encode(self) -> u32 {
        match self {
            PatternChar::WildcardMany(n) => ENC_MANY | (n & (ENC_SINGLE - 1)),
            PatternChar::WildcardSingle => ENC_SINGLE,
            PatternChar::Char(c) => c as u32,
        }
    }

    #[inline(always)]
    fn decode(v: u32) -> PatternChar {
        if v & ENC_MANY != 0 {
            PatternChar::WildcardMany(v & (ENC_SINGLE - 1))
        } else if v & ENC_SINGLE != 0 {
            PatternChar::WildcardSingle
        } else {
            PatternChar::Char(char::from_u32(v).unwrap_or(REPLACEMENT_CHARACTER))
        }
    }
}

pub(crate) trait Pattern {
    fn len(&self) -> usize;
    fn at(&self, index: usize) -> Option<PatternChar>;
    fn to_lower(&self) -> bool;
    fn is_ascii(&self) -> bool;
}

impl Pattern for GlobPattern {
    #[inline(always)]
    fn len(&self) -> usize {
        self.pattern.len()
    }

    #[inline(always)]
    fn at(&self, index: usize) -> Option<PatternChar> {
        self.pattern.get(index).copied()
    }

    #[inline(always)]
    fn to_lower(&self) -> bool {
        self.to_lower
    }

    #[inline(always)]
    fn is_ascii(&self) -> bool {
        self.is_ascii
    }
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct GlobView<'a> {
    to_lower: bool,
    is_ascii: bool,
    shape: u8,
    literal: &'a str,
    chars: &'a [u8],
}

impl<'a> GlobView<'a> {
    pub(crate) fn parse(bytes: &'a [u8], sieve: &'a Sieve<'a>) -> Decoded<Self> {
        let (head, rest) = bytes.split_first_chunk::<15>().ok_or(Corrupt)?;
        let literal = sieve.str(Str {
            off: u32::from_le_bytes([head[3], head[4], head[5], head[6]]),
            len: u32::from_le_bytes([head[7], head[8], head[9], head[10]]),
        })?;
        let nchars = u32::from_le_bytes([head[11], head[12], head[13], head[14]]) as usize;
        let chars = rest
            .get(..nchars.checked_mul(4).ok_or(Corrupt)?)
            .ok_or(Corrupt)?;
        Ok(GlobView {
            to_lower: head[0] != 0,
            is_ascii: head[1] != 0,
            shape: head[2],
            literal,
            chars,
        })
    }

    pub(crate) fn matches(&self, value: &str, meter: &mut ScanMeter) -> bool {
        match self.shape {
            SHAPE_NONE => matches_value(self, value, meter),
            shape => shape_matches(shape, self.literal, value, self.to_lower),
        }
    }

    pub(crate) fn capture(
        &self,
        value: &str,
        capture_positions: u64,
        captured_values: &mut Vec<(usize, String)>,
        meter: &mut ScanMeter,
    ) -> bool {
        capture_value(self, value, capture_positions, captured_values, meter)
    }
}

impl Pattern for GlobView<'_> {
    #[inline(always)]
    fn len(&self) -> usize {
        self.chars.len() / 4
    }

    #[inline(always)]
    fn at(&self, index: usize) -> Option<PatternChar> {
        self.chars
            .get(index * 4..index * 4 + 4)
            .and_then(|b| b.try_into().ok())
            .map(|b| PatternChar::decode(u32::from_le_bytes(b)))
    }

    #[inline(always)]
    fn to_lower(&self) -> bool {
        self.to_lower
    }

    #[inline(always)]
    fn is_ascii(&self) -> bool {
        self.is_ascii
    }
}

impl Default for CompiledGlob {
    fn default() -> Self {
        CompiledGlob::compile("", false)
    }
}

impl CompiledGlob {
    pub fn compile(pattern: &str, to_lower: bool) -> Self {
        let pattern = GlobPattern::compile(pattern, to_lower);

        CompiledGlob {
            shape: pattern.classify(),
            pattern,
        }
    }

    pub(crate) fn matches(&self, value: &str, meter: &mut ScanMeter) -> bool {
        match &self.shape {
            Some(shape) => shape.matches(value, self.pattern.to_lower),
            None => self.pattern.matches(value, meter),
        }
    }

    pub(crate) fn capture(
        &self,
        value: &str,
        capture_positions: u64,
        captured_values: &mut Vec<(usize, String)>,
        meter: &mut ScanMeter,
    ) -> bool {
        self.pattern
            .capture(value, capture_positions, captured_values, meter)
    }

    pub(crate) fn shape(&self) -> Option<(u8, &str)> {
        self.shape.as_ref().map(|shape| match shape {
            GlobShape::Literal(s) => (SHAPE_LITERAL, s.as_str()),
            GlobShape::Prefix(s) => (SHAPE_PREFIX, s.as_str()),
            GlobShape::Suffix(s) => (SHAPE_SUFFIX, s.as_str()),
            GlobShape::Contains(s) => (SHAPE_CONTAINS, s.as_str()),
        })
    }

    pub(crate) fn to_lower(&self) -> bool {
        self.pattern.to_lower
    }

    pub(crate) fn is_ascii(&self) -> bool {
        self.pattern.is_ascii
    }

    pub(crate) fn encoded_chars(&self) -> impl Iterator<Item = u32> + '_ {
        self.pattern.pattern.iter().map(|c| c.encode())
    }
}

impl GlobShape {
    fn matches(&self, value: &str, to_lower: bool) -> bool {
        let (shape, literal) = match self {
            GlobShape::Literal(literal) => (SHAPE_LITERAL, literal),
            GlobShape::Prefix(literal) => (SHAPE_PREFIX, literal),
            GlobShape::Suffix(literal) => (SHAPE_SUFFIX, literal),
            GlobShape::Contains(literal) => (SHAPE_CONTAINS, literal),
        };
        shape_matches(shape, literal, value, to_lower)
    }
}

fn shape_matches(shape: u8, literal: &str, value: &str, to_lower: bool) -> bool {
    match shape {
        SHAPE_LITERAL => {
            if to_lower {
                casemap_eq(value, literal)
            } else {
                value == literal
            }
        }
        SHAPE_PREFIX => {
            if !to_lower {
                value.starts_with(literal)
            } else {
                starts_with_ignore_ascii_case(value, literal)
            }
        }
        SHAPE_SUFFIX => {
            if !to_lower {
                value.ends_with(literal)
            } else {
                ends_with_ignore_ascii_case(value, literal)
            }
        }
        _ => {
            if !to_lower {
                memmem::find(value.as_bytes(), literal.as_bytes()).is_some()
            } else {
                contains_ignore_ascii_case(value, literal)
            }
        }
    }
}

impl GlobPattern {
    pub fn compile(pattern: &str, to_lower: bool) -> Self {
        let mut chars = Vec::with_capacity(pattern.len());
        let mut is_escaped = false;
        let mut str = pattern.chars().peekable();

        while let Some(char) = str.next() {
            match char {
                '*' if !is_escaped => {
                    let mut num = 1;
                    while let Some('*') = str.peek() {
                        num += 1;
                        str.next();
                    }
                    chars.push(PatternChar::WildcardMany(num));
                }
                '?' if !is_escaped => {
                    chars.push(PatternChar::WildcardSingle);
                }
                '\\' if !is_escaped => {
                    is_escaped = true;
                    continue;
                }
                _ => {
                    if is_escaped {
                        is_escaped = false;
                    }
                    if to_lower && char.is_uppercase() {
                        for char in char.to_lowercase() {
                            chars.push(PatternChar::Char(char));
                        }
                    } else {
                        chars.push(PatternChar::Char(char));
                    }
                }
            }
        }

        let is_ascii = chars.iter().all(|c| match c {
            PatternChar::Char(char) => char.is_ascii(),
            _ => true,
        });

        GlobPattern {
            pattern: chars,
            to_lower,
            is_ascii,
        }
    }

    fn classify(&self) -> Option<GlobShape> {
        let mut body = self.pattern.as_slice();
        let leading = matches!(body.first(), Some(PatternChar::WildcardMany(_)));
        if leading {
            body = &body[1..];
        }
        let trailing = matches!(body.last(), Some(PatternChar::WildcardMany(_)));
        if trailing {
            body = &body[..body.len() - 1];
        }

        let mut literal = String::with_capacity(body.len());
        for item in body {
            match item {
                PatternChar::Char(char) => literal.push(*char),
                _ => return None,
            }
        }

        Some(match (leading, trailing) {
            (false, false) => GlobShape::Literal(literal),
            (false, true) => GlobShape::Prefix(literal),
            (true, false) => GlobShape::Suffix(literal),
            (true, true) => GlobShape::Contains(literal),
        })
    }

    pub(crate) fn matches(&self, value: &str, meter: &mut ScanMeter) -> bool {
        matches_value(self, value, meter)
    }

    pub(crate) fn capture(
        &self,
        value: &str,
        capture_positions: u64,
        captured_values: &mut Vec<(usize, String)>,
        meter: &mut ScanMeter,
    ) -> bool {
        capture_value(self, value, capture_positions, captured_values, meter)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Folding {
    None,
    Ascii,
    Lowercase,
}

impl Folding {
    fn new(pattern: &impl Pattern, value: &str) -> Option<Self> {
        let is_ascii = value.is_ascii();
        if !pattern.is_ascii() && is_ascii {
            None
        } else if !pattern.to_lower() {
            Some(Folding::None)
        } else if is_ascii || (pattern.is_ascii() && !lowercases_to_ascii(value)) {
            Some(Folding::Ascii)
        } else {
            Some(Folding::Lowercase)
        }
    }
}

fn matches_value(pattern: &impl Pattern, value: &str, meter: &mut ScanMeter) -> bool {
    match Folding::new(pattern, value) {
        None => false,
        Some(Folding::Lowercase) => {
            find_segments(pattern, &value.to_lowercase(), Folding::None, meter, |_| ())
        }
        Some(folding) => find_segments(pattern, value, folding, meter, |_| ()),
    }
}

fn capture_value(
    pattern: &impl Pattern,
    value: &str,
    slots: u64,
    captures: &mut Vec<(usize, String)>,
    meter: &mut ScanMeter,
) -> bool {
    let Some(folding) = Folding::new(pattern, value) else {
        return false;
    };
    let lowered = (folding == Folding::Lowercase).then(|| LoweredText::new(value));
    let (text, folding) = match &lowered {
        Some(lowered) => (lowered.text.as_str(), Folding::None),
        None => (value, folding),
    };
    let mut star_ends: SmallVec<usize, 8> = SmallVec::new();
    if !find_segments(pattern, text, folding, meter, |end| star_ends.push(end)) {
        return false;
    }

    let original = |start: usize, end: usize| {
        match &lowered {
            Some(lowered) => value.get(lowered.original(start)..lowered.original(end)),
            None => value.get(start..end),
        }
        .unwrap_or_default()
    };
    captures.clear();
    if is_captured(slots, 0) {
        captures.push((0, value.to_string()));
    }
    let mut star_ends = star_ends.into_iter();
    let mut at = 0;
    let mut slot = 1;
    for element in (0..pattern.len()).map_while(|index| pattern.at(index)) {
        if slot > MAX_MATCH_VARIABLES as usize {
            break;
        }
        match element {
            PatternChar::Char(char) => at += char.len_utf8(),
            PatternChar::WildcardSingle => {
                let Some(char) = text.get(at..).and_then(|rest| rest.chars().next()) else {
                    debug_assert!(false, "Glob pattern failure.");
                    return false;
                };
                let end = at + char.len_utf8();
                if is_captured(slots, slot) {
                    let captured = match original(at, end) {
                        "" => char.to_string(),
                        captured => captured.to_string(),
                    };
                    captures.push((slot, captured));
                }
                slot += 1;
                at = end;
            }
            PatternChar::WildcardMany(num) => {
                let last = slot.saturating_add(num.saturating_sub(1) as usize);
                captures.extend(
                    (slot..last.min(MAX_MATCH_VARIABLES as usize + 1))
                        .filter(|slot| is_captured(slots, *slot))
                        .map(|slot| (slot, String::new())),
                );
                let Some(end) = star_ends.next() else {
                    debug_assert!(false, "Glob pattern failure.");
                    return false;
                };
                if is_captured(slots, last) {
                    captures.push((last, original(at, end).to_string()));
                }
                slot = last + 1;
                at = end;
            }
        }
    }
    true
}

struct LoweredText {
    text: String,
    shifts: Vec<(usize, usize)>,
}

impl LoweredText {
    fn new(value: &str) -> Self {
        let mut text = String::with_capacity(value.len());
        let mut shifts = Vec::new();
        for (start, char) in value.char_indices() {
            if !char.is_uppercase() {
                text.push(char);
                continue;
            }
            let end = start + char.len_utf8();
            let lowered_end = text.len() + char.len_utf8();
            let mut lowercase = char.to_lowercase();
            text.extend(lowercase.next());
            if lowercase.len() != 0 {
                shifts.push((text.len(), end));
                text.extend(lowercase);
                shifts.push((text.len(), end));
            } else if text.len() != lowered_end {
                shifts.push((text.len(), end));
            }
        }
        LoweredText { text, shifts }
    }

    fn original(&self, at: usize) -> usize {
        self.shifts
            .partition_point(|(lowered, _)| *lowered <= at)
            .checked_sub(1)
            .and_then(|index| self.shifts.get(index))
            .map_or(at, |(lowered, original)| original + (at - lowered))
    }
}

fn find_segments(
    pattern: &impl Pattern,
    text: &str,
    folding: Folding,
    meter: &mut ScanMeter,
    mut on_star_end: impl FnMut(usize),
) -> bool {
    let len = pattern.len();
    let Some(mut star) = next_star(pattern, 0, text.len()) else {
        return false;
    };
    let Ok(mut rest) = match_elements(pattern, 0..star, text, folding) else {
        return false;
    };
    if star == len {
        return rest.is_empty();
    }

    let budget = meter.remaining();
    let mut rework = 0;
    let is_match = loop {
        let start = star + 1;
        let Some(end) = next_star(pattern, start, rest.len()) else {
            break false;
        };
        star = end;
        if star == len {
            break match_tail(pattern, start..len, rest, folding)
                .inspect(|tail| on_star_end(text.len() - tail.len()))
                .is_some();
        }
        let segment = Segment::new(pattern, start..star, folding);
        let Some((found, after)) = segment.find(rest, &mut rework, budget) else {
            break false;
        };
        on_star_end(text.len() - found.len());
        rest = after;
    };
    meter.charge(rework);
    is_match
}

fn next_star(pattern: &impl Pattern, start: usize, max_elements: usize) -> Option<usize> {
    let end = start.saturating_add(max_elements);
    (start..pattern.len().min(end.saturating_add(1)))
        .find(|index| matches!(pattern.at(*index), Some(PatternChar::WildcardMany(_))))
        .or_else(|| (pattern.len() <= end).then_some(pattern.len()))
}

fn match_elements<'t>(
    pattern: &impl Pattern,
    elements: Range<usize>,
    text: &'t str,
    folding: Folding,
) -> Result<&'t str, usize> {
    let mut chars = text.chars();
    for (matched, index) in elements.enumerate() {
        let is_match = match (pattern.at(index), chars.next()) {
            (Some(PatternChar::Char(expected)), Some(char)) => {
                char == expected
                    || (folding == Folding::Ascii && char.eq_ignore_ascii_case(&expected))
            }
            (Some(PatternChar::WildcardSingle), Some(_)) => true,
            _ => false,
        };
        if !is_match {
            return Err(matched);
        }
    }
    Ok(chars.as_str())
}

fn match_tail<'t>(
    pattern: &impl Pattern,
    elements: Range<usize>,
    text: &'t str,
    folding: Folding,
) -> Option<&'t str> {
    let tail = last_chars(text, elements.len())?;
    match_elements(pattern, elements, tail, folding)
        .is_ok()
        .then_some(tail)
}

fn last_chars(text: &str, count: usize) -> Option<&str> {
    match count.checked_sub(1) {
        Some(before) => text
            .char_indices()
            .rev()
            .nth(before)
            .and_then(|(start, _)| text.get(start..)),
        None => text.get(text.len()..),
    }
}

struct Segment<'p, P> {
    pattern: &'p P,
    folding: Folding,
    singles: usize,
    literal: SmallVec<u8, 32>,
    literal_chars: usize,
    remainder: Range<usize>,
}

impl<'p, P: Pattern> Segment<'p, P> {
    fn new(pattern: &'p P, elements: Range<usize>, folding: Folding) -> Self {
        let singles = elements
            .clone()
            .take_while(|index| matches!(pattern.at(*index), Some(PatternChar::WildcardSingle)))
            .count();
        let mut literal = SmallVec::new();
        let literal_start = elements.start + singles;
        let literal_chars = (literal_start..elements.end)
            .map_while(|index| match pattern.at(index) {
                Some(PatternChar::Char(char)) => Some(char),
                _ => None,
            })
            .map(|char| literal.extend_from_slice_copy(char.encode_utf8(&mut [0; 4]).as_bytes()))
            .count();
        Segment {
            pattern,
            folding,
            singles,
            literal,
            literal_chars,
            remainder: literal_start + literal_chars..elements.end,
        }
    }

    fn find<'t>(
        &self,
        text: &'t str,
        rework: &mut usize,
        budget: usize,
    ) -> Option<(&'t str, &'t str)> {
        let mut chars = text.chars();
        for _ in 0..self.singles {
            chars.next()?;
        }
        let searched = chars.as_str();
        let (start, after) = if self.literal.is_empty() {
            return Some((text, searched));
        } else if self.folding == Folding::Ascii {
            CaselessFinder::new(&self.literal, searched.len())?.find(
                searched.as_bytes(),
                rework,
                budget,
                |start| self.match_remainder(searched, start),
            )
        } else if self.remainder.is_empty() {
            memmem::find(searched.as_bytes(), &self.literal)
                .and_then(|start| Some((start, self.match_remainder(searched, start).ok()?)))
                .map_or(Search::Missing, Search::Found)
        } else {
            self.find_exact(searched, rework, budget)
        }
        .found()?;
        let skipped = text.len() - searched.len() + start;
        let singles = last_chars(text.get(..skipped)?, self.singles)?;
        Some((text.get(skipped - singles.len()..)?, after))
    }

    fn find_exact<'t>(
        &self,
        searched: &'t str,
        rework: &mut usize,
        budget: usize,
    ) -> Search<(usize, &'t str)> {
        let finder = memmem::Finder::new(&self.literal);
        let mut from = 0;
        while let Some(at) = searched
            .as_bytes()
            .get(from..)
            .and_then(|rest| finder.find(rest))
        {
            let start = from + at;
            match self.match_remainder(searched, start) {
                Ok(after) => return Search::Found((start, after)),
                Err(matched) => {
                    *rework = rework.saturating_add(matched);
                    if *rework > budget {
                        return Search::Exhausted;
                    }
                }
            }
            from = start + 1;
        }
        Search::Missing
    }

    fn match_remainder<'t>(&self, searched: &'t str, start: usize) -> Result<&'t str, usize> {
        searched
            .get(start + self.literal.len()..)
            .ok_or(0)
            .and_then(|rest| {
                match_elements(self.pattern, self.remainder.clone(), rest, self.folding)
            })
            .map_err(|matched| self.singles + self.literal_chars + matched)
    }
}

#[inline(always)]
fn is_captured(capture_positions: u64, wildcard_pos: usize) -> bool {
    wildcard_pos <= MAX_MATCH_VARIABLES as usize && capture_positions & (1 << wildcard_pos) != 0
}

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../../../stalwart-tests/unit/sieve/src/runtime/tests/glob/tests.rs"]
mod tests;
