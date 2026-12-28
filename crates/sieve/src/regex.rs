/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::runtime::tests::{
    MAX_COMPILE_WEIGHT,
    comparator::{contains_ignore_ascii_case, lowercases_to_ascii},
};
use ahash::AHashMap;
use fancy_regex::{
    Assertion, AstNode, Captures, CompileError, Error, Expr, LookAround, Regex, RegexBuilder,
};
use memchr::memmem;
use regex_syntax::{
    ParserBuilder,
    ast::{Ast, ClassPerl, ClassPerlKind, ClassSet, ClassSetItem, ClassUnicode, parse::Parser},
    hir::{Class, Hir, HirKind, translate::TranslatorBuilder},
};
use std::sync::{
    Arc, OnceLock,
    atomic::{AtomicU8, Ordering},
};

const SIZE_LIMIT: usize = 1 << 20;
const BACKTRACK_LIMIT: usize = 1_000_000;
const MAX_PROGRAM_SIZE: usize = 1 << 16;
const MAX_PATTERN_WEIGHT: usize = 1 << 16;
const MATCH_WEIGHT_UNIT: usize = 2;
const MAX_REQUIRED_LITERALS: usize = 8;
const LONG_S: &str = "\u{17f}";
const MAX_RULED_OUT: u8 = 32;
const CLASS_STEPS_PER_WEIGHT: usize = 128;
const FOLDED_CHARS_PER_WEIGHT: usize = 1024;
const LITERALS_PER_CLASS_PASS: usize = 32;
const PATTERN_BYTES_PER_WEIGHT: usize = 16;
const ALL_CHARS: usize = 0x11_0000;
const MAX_RECURSIVE_CALLS: u8 = 19;
const MAX_EXPANDED_DEPTH: usize = 512;
const MIN_AUTOMATON_WEIGHT: usize = 64;
const CLASS_RANGES_PER_WEIGHT: usize = 16;
const STEPS_PER_UNIT: usize = 2;
const STATES_PER_STEP: usize = 12;
const SCANNED_BYTES_PER_UNIT: usize = 48;
const MAX_CACHED_CHOICES: usize = 10;
const MAX_CACHED_BOUNDED_CHOICES: usize = 64;
const MAX_CACHED_STATES: usize = 512;
const SLOTS_PER_SCAN: usize = 5;
const UNCACHED_STATE_WEIGHT: usize = 2;
const UNICODE_BOUNDARY_WEIGHT: usize = 4;
const STEPS_PER_WORD_BOUNDARY: usize = 8;
const SLOTS_PER_NODE: usize = 2;
const COMPARED_SLOTS_PER_STEP: usize = 128;
const MAX_UNCHARGED_SLOTS: usize = 64;
const COPIED_SLOTS_PER_UNIT: usize = 512;
const MAX_UNCOUNTED_SLOTS: usize = 10;
const MAX_AUTOMATON_STATES: usize = SIZE_LIMIT / 24;
const FREE_TABLE_ENTRIES: usize = 1 << 16;
const UNITS_PER_TABLE_ENTRY: usize = 6;
const MAX_LEN_WITHOUT_TABLE: usize = 128;
const STATES_PER_AUTOMATON: usize = 8;
const STATES_PER_NODE: usize = 2;
const STATES_PER_CLASS: usize = 12;
const STATES_PER_FOLDED_BYTE: usize = 5;
const UTF8_PREFIXES: [(u32, u32); 3] = [(6, 0x80), (12, 0x800), (18, 0x1_0000)];
const MAX_STEPS_WITHOUT_TABLE: usize = 1 << 21;
const LINE_BREAKS_PER_UNIT: usize = 128;
const LINE_BREAKS: &str = r"[\n\x0B\x0C]";
const LINE_FEED: &str = r"\n";
const CR_OR_LINE_FEED: &str = r"[\r\n]";
const UNICODE_LINE_BREAKS: &str = r"[\n\x0B\x0C\u{85}\u{2028}\u{2029}]";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RegexDialect {
    #[default]
    Extended,
    Linear,
}

#[derive(Debug)]
pub(crate) enum RegexError {
    Syntax(Error),
    Backtracking,
    TooComplex,
}

#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct RegexCost {
    pub(crate) states: usize,
    pub(crate) compile: usize,
    class_work: usize,
    backtracking: bool,
    expanding: bool,
    splitting: bool,
}

impl RegexCost {
    fn of(pattern: &str, expr: &Expr, max_class_work: usize) -> Self {
        let mut cost = RegexCost::default();
        (cost.states, cost.compile) = cost.walk(expr, max_class_work);
        cost.class_work = cost
            .class_work
            .max((pattern.len() / PATTERN_BYTES_PER_WEIGHT).saturating_sub(cost.compile));
        cost
    }

    pub(crate) fn validate(
        pattern: &str,
        dialect: RegexDialect,
        spent_weight: usize,
    ) -> Result<Self, RegexError> {
        let max_build_weight = match dialect {
            RegexDialect::Extended => usize::MAX,
            RegexDialect::Linear => MAX_COMPILE_WEIGHT.saturating_sub(spent_weight),
        };
        let tree = Expr::parse_tree(pattern).map_err(RegexError::Syntax)?;
        let cost = Self::of(pattern, &tree.expr, max_build_weight);
        if cost.compile > MAX_PATTERN_WEIGHT || cost.build_weight() > max_build_weight {
            return Err(RegexError::TooComplex);
        }
        if dialect == RegexDialect::Linear && cost.is_backtracking() {
            return Err(RegexError::Backtracking);
        }
        if let Some(group) = cost.missing_group(&tree.expr) {
            let err = CompileError::InvalidBackref(group);
            return Err(RegexError::Syntax(Error::CompileError(Box::new(err))));
        }
        if cost.nests_too_deep(&tree.expr) {
            return Err(RegexError::TooComplex);
        }
        CompiledRegex::build(pattern, &cost, dialect).map(|_| cost)
    }

    fn missing_group(&self, expr: &Expr) -> Option<usize> {
        if self.backtracking {
            let (mut num_groups, mut last_tested) = (0, 0);
            count_groups(expr, &mut num_groups, &mut last_tested);
            (last_tested > num_groups).then_some(last_tested)
        } else {
            None
        }
    }

    fn nests_too_deep(&self, expr: &Expr) -> bool {
        self.backtracking && ReferenceDepth::of(expr) > MAX_EXPANDED_DEPTH
    }

    pub(crate) fn build_weight(&self) -> usize {
        self.compile.saturating_add(self.class_work)
    }

    pub(crate) fn exceeds_budget(&self) -> bool {
        self.build_weight() > MAX_COMPILE_WEIGHT
    }

    pub(crate) fn match_weight(&self) -> usize {
        self.states.div_ceil(MATCH_WEIGHT_UNIT).max(1)
    }

    fn slot_weight(&self, regex: &Regex) -> usize {
        let slots = regex.captures_len().saturating_mul(SLOTS_PER_NODE);
        self.states
            .saturating_mul(slots.saturating_sub(MAX_UNCHARGED_SLOTS))
            / COPIED_SLOTS_PER_UNIT
    }

    pub(crate) fn is_backtracking(&self) -> bool {
        self.backtracking
    }

    fn class_size(&mut self, inner: &str, casei: bool, max_class_work: usize) -> usize {
        let Ok(ast) = Parser::new().parse(inner) else {
            return 1;
        };
        let work = ClassWork::weigh(&ast, casei);
        if self.class_work.saturating_add(work) > max_class_work {
            self.class_work = self.class_work.saturating_add(work);
            return 1;
        }
        let hir = TranslatorBuilder::new()
            .case_insensitive(casei)
            .build()
            .translate(inner, &ast);
        let size = match hir.map(Hir::into_kind) {
            Ok(HirKind::Class(Class::Unicode(class))) => class.ranges().len().max(1),
            Ok(HirKind::Class(Class::Bytes(class))) => class.ranges().len().max(1),
            _ => 1,
        };
        self.class_work = self.class_work.saturating_add(work.saturating_sub(size));
        size
    }

    fn walk(&mut self, expr: &Expr, max_class_work: usize) -> (usize, usize) {
        match expr {
            Expr::Repeat { child, lo, hi, .. } => {
                let times = repeats(*lo, *hi);
                let (states, compile) = self.walk(child, max_class_work);
                (states.saturating_mul(times), compile.saturating_mul(times))
            }
            Expr::Literal { val, .. } => (val.len().max(1), val.len().max(1)),
            Expr::Delegate { inner, casei } => (1, self.class_size(inner, *casei, max_class_work)),
            _ => {
                if !matches!(
                    expr,
                    Expr::Empty
                        | Expr::Any { .. }
                        | Expr::Assertion(_)
                        | Expr::GeneralNewline { .. }
                        | Expr::LiteralBytes { .. }
                        | Expr::Concat(_)
                        | Expr::Alt(_)
                        | Expr::Group(_)
                ) {
                    self.backtracking = true;
                    self.expanding |= matches!(
                        expr,
                        Expr::SubroutineCall(_)
                            | Expr::AstNode(AstNode::SubroutineCall(_), _)
                            | Expr::LookAround(
                                _,
                                LookAround::LookBehind | LookAround::LookBehindNeg
                            )
                    );
                }
                self.splitting |= is_split_at(expr);
                expr.children_iter()
                    .fold((1, 1), |(states, compile), child| {
                        let (child_states, child_compile) = self.walk(child, max_class_work);
                        (
                            states.saturating_add(child_states),
                            compile.saturating_add(child_compile),
                        )
                    })
            }
        }
    }
}

fn count_groups(expr: &Expr, num_groups: &mut usize, last_tested: &mut usize) {
    match expr {
        Expr::Group(_) => *num_groups += 1,
        Expr::BackrefExistsCondition { group, .. } => *last_tested = (*last_tested).max(*group),
        _ => (),
    }
    for child in expr.children_iter() {
        count_groups(child, num_groups, last_tested);
    }
}

struct ReferenceDepth {
    groups: Vec<usize>,
    referenced: Vec<usize>,
}

impl ReferenceDepth {
    fn of(expr: &Expr) -> usize {
        let mut depths = ReferenceDepth {
            groups: vec![0],
            referenced: Vec::new(),
        };
        let depth = depths.walk(expr);
        if let Some(whole) = depths.groups.first_mut() {
            *whole = depth;
        }
        depths.referenced.sort_unstable();
        depths.referenced.dedup();
        depths
            .referenced
            .iter()
            .filter_map(|group| depths.groups.get(*group))
            .fold(depth, |total, depth| total.saturating_add(*depth))
    }

    fn walk(&mut self, expr: &Expr) -> usize {
        let group = self.groups.len();
        match expr {
            Expr::Group(_) => self.groups.push(0),
            Expr::SubroutineCall(group)
            | Expr::Backref { group, .. }
            | Expr::BackrefWithRelativeRecursionLevel { group, .. } => self.referenced.push(*group),
            _ => (),
        }
        let mut depth = 0;
        for child in expr.children_iter() {
            depth = depth.max(self.walk(child));
        }
        depth += 1;
        if matches!(expr, Expr::Group(_))
            && let Some(group_depth) = self.groups.get_mut(group)
        {
            *group_depth = depth;
        }
        depth
    }
}

fn is_split_at(expr: &Expr) -> bool {
    matches!(
        expr,
        Expr::GeneralNewline { .. }
            | Expr::LiteralBytes { .. }
            | Expr::Assertion(
                Assertion::EndTextIgnoreTrailingNewlines { .. }
                    | Assertion::LeftWordHalfBoundary
                    | Assertion::RightWordHalfBoundary
            )
    )
}

fn is_split(expr: &Expr) -> bool {
    expr.has_descendant_or_self(is_split_at)
}

fn is_unlimited_repeat(expr: &Expr) -> bool {
    matches!(expr, Expr::Repeat { hi: usize::MAX, .. })
}

fn is_word_boundary(expr: &Expr) -> bool {
    matches!(
        expr,
        Expr::Assertion(
            Assertion::WordBoundary
                | Assertion::NotWordBoundary
                | Assertion::LeftWordBoundary
                | Assertion::RightWordBoundary
                | Assertion::LeftWordHalfBoundary
                | Assertion::RightWordHalfBoundary
        )
    )
}

fn is_text_end(expr: &Expr) -> bool {
    matches!(
        expr,
        Expr::Assertion(Assertion::EndTextIgnoreTrailingNewlines { .. })
    )
}

fn num_states(expr: &Expr) -> usize {
    match expr {
        Expr::Literal { val, .. } => val.len().max(1),
        Expr::Repeat { child, lo, hi, .. } => num_states(child).saturating_mul(repeats(*lo, *hi)),
        _ => expr.children_iter().fold(1, |states: usize, child| {
            states.saturating_add(num_states(child))
        }),
    }
}

fn num_steps(expr: &Expr) -> usize {
    match expr {
        Expr::Literal { val, .. } => val.len().max(1),
        Expr::Repeat { child, lo, .. } => num_steps(child)
            .saturating_add(1)
            .saturating_mul((*lo).max(1)),
        Expr::Alt(children) => children.iter().map(num_steps).max().unwrap_or_default(),
        _ if is_word_boundary(expr) => STEPS_PER_WORD_BOUNDARY,
        _ => expr.children_iter().fold(1, |steps: usize, child| {
            steps.saturating_add(num_steps(child))
        }),
    }
}

fn num_saves(expr: &Expr) -> (usize, usize) {
    let join = |(saves, slots): (usize, usize), child: &Expr| {
        let (child_saves, child_slots) = num_saves(child);
        (
            saves.saturating_add(child_saves),
            slots.saturating_add(child_slots),
        )
    };
    match expr {
        Expr::Alt(children) => children.iter().fold((0, 0), |(saves, slots), child| {
            let (child_saves, child_slots) = num_saves(child);
            (saves.max(child_saves), slots.max(child_slots))
        }),
        Expr::Repeat { child, lo, .. } if is_split(child) => {
            let (saves, slots) = join((SLOTS_PER_NODE, SLOTS_PER_NODE), child);
            (saves.saturating_mul((*lo).max(1)), slots)
        }
        _ => {
            let slots = if matches!(expr, Expr::Group(_)) {
                SLOTS_PER_NODE
            } else {
                0
            };
            expr.children_iter().fold((slots, slots), join)
        }
    }
}

fn num_repeated_slots(expr: &Expr) -> usize {
    if let Expr::Repeat { child, .. } = expr
        && is_unlimited_repeat(expr)
    {
        num_saves(child).1
    } else {
        expr.children_iter()
            .map(num_repeated_slots)
            .max()
            .unwrap_or_default()
    }
}

fn is_cached(states: usize, choices: usize) -> bool {
    choices <= MAX_CACHED_CHOICES && states <= MAX_CACHED_STATES
}

fn num_choices(expr: &Expr) -> usize {
    match expr {
        Expr::Any { .. } | Expr::Delegate { .. } => 1,
        Expr::Repeat { child, lo, .. } if is_unlimited_repeat(expr) => num_choices(child)
            .saturating_add(1 + num_states(child).ilog2() as usize)
            .saturating_mul(repeats(*lo, usize::MAX)),
        Expr::Repeat { child, lo, hi, .. } => num_choices(child)
            .saturating_add(usize::from(lo != hi))
            .saturating_mul(repeats(*lo, *hi)),
        _ => {
            let branches = if let Expr::Alt(children) = expr {
                children.len()
            } else {
                0
            };
            expr.children_iter().fold(branches, |choices, child| {
                choices.saturating_add(num_choices(child))
            })
        }
    }
}

fn single_automaton(expr: &mut Expr) -> Option<(String, Box<[usize]>)> {
    let mut text_ends = Vec::new();
    mark_text_ends(expr, true, &mut 0, &mut text_ends);
    matches_empty(expr)?;
    replace_line_breaks(expr);
    let mut pattern = String::new();
    expr.to_str(&mut pattern, 0);
    Some((pattern, text_ends.into_boxed_slice()))
}

fn mark_text_ends(
    expr: &mut Expr,
    is_last: bool,
    num_groups: &mut usize,
    text_ends: &mut Vec<usize>,
) {
    match expr {
        Expr::Assertion(Assertion::EndTextIgnoreTrailingNewlines { crlf }) if is_last => {
            *num_groups += 1;
            text_ends.push(*num_groups);
            let line_break = if *crlf { CR_OR_LINE_FEED } else { LINE_FEED };
            *expr = Expr::Concat(vec![
                Expr::Group(Arc::new(Expr::Empty)),
                Expr::Repeat {
                    child: Box::new(Expr::Delegate {
                        inner: line_break.to_string(),
                        casei: false,
                    }),
                    lo: 0,
                    hi: usize::MAX,
                    greedy: true,
                },
                Expr::Assertion(Assertion::EndText),
            ]);
        }
        Expr::Concat(children) => {
            let last = children.len().saturating_sub(1);
            for (at, child) in children.iter_mut().enumerate() {
                mark_text_ends(child, is_last && at == last, num_groups, text_ends);
            }
        }
        _ => {
            *num_groups += usize::from(matches!(expr, Expr::Group(_)));
            let is_last = is_last && matches!(expr, Expr::Group(_) | Expr::Alt(_));
            for child in expr.children_iter_mut() {
                mark_text_ends(child, is_last, num_groups, text_ends);
            }
        }
    }
}

fn matches_empty(expr: &Expr) -> Option<bool> {
    match expr {
        Expr::Empty
        | Expr::Assertion(
            Assertion::StartText
            | Assertion::EndText
            | Assertion::StartLine { .. }
            | Assertion::EndLine { .. }
            | Assertion::WordBoundary
            | Assertion::NotWordBoundary
            | Assertion::LeftWordBoundary
            | Assertion::RightWordBoundary,
        ) => Some(true),
        Expr::Any { .. } | Expr::GeneralNewline { .. } | Expr::Delegate { .. } => Some(false),
        Expr::Literal { val, .. } => Some(val.is_empty()),
        Expr::Group(child) => matches_empty(child),
        Expr::Concat(children) => children
            .iter()
            .try_fold(true, |all, child| Some(matches_empty(child)? && all)),
        Expr::Alt(children) => children
            .iter()
            .try_fold(false, |any, child| Some(matches_empty(child)? || any)),
        Expr::Repeat { child, lo, hi, .. } if *hi > 0 => {
            (!matches_empty(child)?).then_some(*lo == 0)
        }
        _ => None,
    }
}

fn replace_line_breaks(expr: &mut Expr) {
    if let Expr::GeneralNewline { unicode } = expr {
        let literal = |val: &str| Expr::Literal {
            val: val.to_string(),
            casei: false,
        };
        let class = if *unicode {
            UNICODE_LINE_BREAKS
        } else {
            LINE_BREAKS
        };
        *expr = Expr::Alt(vec![
            literal("\r\n"),
            Expr::Concat(vec![
                literal("\r"),
                Expr::Assertion(Assertion::StartLine { crlf: true }),
            ]),
            Expr::Delegate {
                inner: class.to_string(),
                casei: false,
            },
        ]);
    } else {
        expr.children_iter_mut().for_each(replace_line_breaks);
    }
}

#[derive(Debug, Clone, Copy, Default)]
struct Paths {
    count: usize,
    power: u32,
}

impl Paths {
    const ONE: Paths = Paths { count: 1, power: 0 };
    const PER_BYTE: Paths = Paths { count: 1, power: 1 };

    fn times(self, other: Self) -> Self {
        Paths {
            count: self.count.saturating_mul(other.count),
            power: self.power.saturating_add(other.power),
        }
    }

    fn with(self, other: Self) -> Self {
        Paths {
            count: self.count.saturating_add(other.count),
            power: self.power.max(other.power),
        }
    }

    fn is_single(self) -> bool {
        self.count <= 1 && self.power == 0
    }

    fn repeated(self, hi: usize) -> Self {
        if hi == usize::MAX {
            if self.is_single() {
                Self::PER_BYTE
            } else {
                Paths {
                    count: BACKTRACK_LIMIT,
                    power: 1,
                }
            }
        } else if self.is_single() {
            Paths {
                count: hi.saturating_add(1),
                power: 0,
            }
        } else {
            let times = u32::try_from(hi).unwrap_or(u32::MAX);
            Paths {
                count: self.count.saturating_add(1).saturating_pow(times),
                power: self.power.saturating_mul(times),
            }
        }
    }

    fn at(self, len: usize) -> usize {
        self.count.saturating_mul(len.saturating_pow(self.power))
    }
}

#[derive(Debug, Clone, Copy, Default)]
struct Backtracking {
    steps: Paths,
    scans: Paths,
    text_ends: Paths,
    num_steps: usize,
    save_weight: usize,
    call_weight: usize,
    delegated_states: usize,
    delegated_weight: usize,
    ascii_scan_weight: usize,
    scan_weight: usize,
}

impl Backtracking {
    fn of(expr: &Expr) -> Self {
        let (saves, slots) = num_saves(expr);
        let mut work = Backtracking {
            num_steps: num_steps(expr),
            save_weight: saves.saturating_mul(slots) / COMPARED_SLOTS_PER_STEP,
            call_weight: 1 + usize::from(expr.has_descendant_or_self(is_word_boundary)),
            ..Default::default()
        };
        work.visit(expr, false, Paths::ONE);
        work
    }

    fn units(&self, value: &str) -> usize {
        let len = value.len() + 1;
        let visits = |paths: Paths| paths.at(len).saturating_mul(len).min(BACKTRACK_LIMIT);
        let (scan_weight, char_weight) = if value.is_ascii() {
            (self.ascii_scan_weight, 0)
        } else {
            (self.scan_weight, 1)
        };
        let step_weight = (self.call_weight
            + char_weight
            + self.num_steps.max(self.delegated_states) / STATES_PER_STEP)
            .saturating_add(self.save_weight);
        let steps = visits(self.steps).saturating_mul(step_weight);
        let delegated_bytes = visits(self.steps)
            .saturating_mul(len.min(self.delegated_states))
            .saturating_mul(self.delegated_weight);
        let scanned_bytes = visits(self.scans)
            .saturating_mul(len)
            .saturating_mul(scan_weight);
        let line_breaks = if self.text_ends.count > 0 {
            visits(self.text_ends)
                .saturating_mul(step_weight)
                .saturating_mul(longest_line_break_run(value))
        } else {
            0
        };
        (steps / STEPS_PER_UNIT)
            .saturating_add(scanned_bytes.saturating_add(delegated_bytes) / SCANNED_BYTES_PER_UNIT)
            .saturating_add(line_breaks / LINE_BREAKS_PER_UNIT)
    }

    fn visit(&mut self, expr: &Expr, hard: bool, paths: Paths) -> Paths {
        if !hard && !is_split(expr) {
            self.delegate(std::slice::from_ref(expr), paths);
            return paths;
        }
        match expr {
            Expr::Concat(children) => {
                let is_delegated = |child: &&Expr, hard: bool| {
                    !is_split(child) && (!hard || const_len(child).is_some())
                };
                let start = children
                    .iter()
                    .take_while(|child| is_delegated(child, true))
                    .count();
                let (prefix, rest) = children.split_at(start);
                let num_suffix = rest
                    .iter()
                    .rev()
                    .take_while(|child| is_delegated(child, hard))
                    .count();
                let (middle, suffix) = rest.split_at(rest.len() - num_suffix);
                self.delegate(prefix, paths);
                let paths = middle
                    .iter()
                    .fold(paths, |paths, child| self.visit(child, true, paths));
                self.delegate(suffix, paths);
                paths
            }
            Expr::Alt(children) => children.iter().fold(Paths::default(), |exits, child| {
                exits.with(self.visit(child, hard, paths))
            }),
            Expr::Group(child) => self.visit(child, hard, paths),
            Expr::Repeat { hi: 0, .. } => paths,
            Expr::Repeat { child, lo, hi, .. } => {
                let paths = paths.times(num_paths(child).repeated(*hi));
                self.visit(child, hard || (*lo, *hi) != (0, 1), paths);
                paths
            }
            _ => {
                if is_text_end(expr) {
                    self.text_ends = self.text_ends.with(paths);
                }
                self.delegate(std::slice::from_ref(expr), paths);
                paths
            }
        }
    }

    fn delegate(&mut self, run: &[Expr], paths: Paths) {
        if !run.is_empty() {
            let sum =
                |count: fn(&Expr) -> usize| run.iter().map(count).fold(0, usize::saturating_add);
            let states = sum(num_states);
            let has = |is_wanted: fn(&Expr) -> bool| {
                run.iter()
                    .any(|expr| expr.has_descendant_or_self(is_wanted))
            };
            let choices = sum(num_choices);
            if has(is_unlimited_repeat) {
                let ascii_weight = if is_cached(states, choices) {
                    1
                } else {
                    states.saturating_mul(UNCACHED_STATE_WEIGHT)
                };
                let weight = if has(is_word_boundary) {
                    states.saturating_mul(UNICODE_BOUNDARY_WEIGHT)
                } else {
                    ascii_weight
                };
                let save_weight =
                    run.iter().map(num_repeated_slots).max().unwrap_or_default() / SLOTS_PER_SCAN;
                let (ascii_weight, weight) = (ascii_weight + save_weight, weight + save_weight);
                self.scans = self.scans.with(paths);
                self.ascii_scan_weight = self.ascii_scan_weight.max(ascii_weight);
                self.scan_weight = self.scan_weight.max(weight);
            } else {
                self.steps = self.steps.with(paths);
                self.delegated_states = self.delegated_states.max(states);
                if choices > MAX_CACHED_BOUNDED_CHOICES {
                    self.delegated_weight = self
                        .delegated_weight
                        .max(states.saturating_mul(UNCACHED_STATE_WEIGHT));
                }
            }
        }
    }
}

fn num_paths(expr: &Expr) -> Paths {
    match expr {
        Expr::Alt(children) => children.iter().fold(Paths::default(), |paths, child| {
            paths.with(num_paths(child))
        }),
        Expr::Repeat { child, lo, hi, .. } => {
            let paths = num_paths(child);
            if lo == hi && paths.is_single() {
                paths
            } else {
                paths.repeated(*hi)
            }
        }
        _ => expr
            .children_iter()
            .fold(Paths::ONE, |paths, child| paths.times(num_paths(child))),
    }
}

fn longest_line_break_run(value: &str) -> usize {
    value
        .as_bytes()
        .split(|byte| !matches!(byte, b'\n' | b'\r'))
        .map(<[u8]>::len)
        .max()
        .unwrap_or_default()
}

fn repeats(lo: usize, hi: usize) -> usize {
    if hi == usize::MAX {
        lo.saturating_add(1)
    } else {
        hi.max(1)
    }
}

#[derive(Debug, Clone, Copy, Default)]
struct ClassExtent {
    ranges: usize,
    chars: usize,
}

impl ClassExtent {
    fn of(class: &ClassPerl) -> Self {
        let (ranges, chars) = match class.kind {
            ClassPerlKind::Digit => (80, 800),
            ClassPerlKind::Space => (10, 25),
            ClassPerlKind::Word => (800, 150_000),
        };
        ClassExtent { ranges, chars }.negated_if(class.negated)
    }

    fn with(self, other: Self) -> Self {
        ClassExtent {
            ranges: self.ranges.saturating_add(other.ranges),
            chars: self.chars.saturating_add(other.chars).min(ALL_CHARS),
        }
    }

    fn negated_if(self, negated: bool) -> Self {
        if negated {
            ClassExtent {
                ranges: self.ranges.saturating_add(1),
                chars: ALL_CHARS,
            }
        } else {
            self
        }
    }
}

struct ClassWork {
    casei: bool,
    steps: usize,
    folded_chars: usize,
}

impl ClassWork {
    fn weigh(ast: &Ast, casei: bool) -> usize {
        let mut work = ClassWork {
            casei,
            steps: 0,
            folded_chars: 0,
        };
        match ast {
            Ast::ClassBracketed(class) => {
                let extent = work.set(&class.kind);
                work.fold(extent);
            }
            Ast::ClassUnicode(class) => {
                work.unicode(class);
            }
            _ => (),
        }
        work.steps / CLASS_STEPS_PER_WEIGHT + work.folded_chars / FOLDED_CHARS_PER_WEIGHT
    }

    fn set(&mut self, set: &ClassSet) -> ClassExtent {
        match set {
            ClassSet::Item(item) => self.item(item),
            ClassSet::BinaryOp(op) => {
                let lhs = self.set(&op.lhs);
                let rhs = self.set(&op.rhs);
                self.fold(lhs);
                self.fold(rhs);
                let extent = lhs.with(rhs);
                self.steps = self.steps.saturating_add(extent.ranges);
                extent
            }
        }
    }

    fn item(&mut self, item: &ClassSetItem) -> ClassExtent {
        match item {
            ClassSetItem::Empty(_) => ClassExtent::default(),
            ClassSetItem::Literal(_) => ClassExtent {
                ranges: 1,
                chars: 1,
            },
            ClassSetItem::Range(range) => ClassExtent {
                ranges: 1,
                chars: (range.end.c as usize).saturating_sub(range.start.c as usize) + 1,
            },
            ClassSetItem::Ascii(class) => ClassExtent {
                ranges: 4,
                chars: 128,
            }
            .negated_if(class.negated),
            ClassSetItem::Unicode(class) => self.unicode(class),
            ClassSetItem::Perl(class) => ClassExtent::of(class),
            ClassSetItem::Bracketed(class) => {
                let extent = self.set(&class.kind);
                self.fold(extent);
                extent.negated_if(class.negated)
            }
            ClassSetItem::Union(union) => {
                let mut extent = ClassExtent::default();
                for item in &union.items {
                    extent = extent.with(self.item(item));
                    let steps = match item {
                        ClassSetItem::Literal(_) | ClassSetItem::Range(_) => {
                            extent.ranges / LITERALS_PER_CLASS_PASS
                        }
                        _ => extent.ranges,
                    };
                    self.steps = self.steps.saturating_add(steps);
                }
                extent
            }
        }
    }

    fn unicode(&mut self, class: &ClassUnicode) -> ClassExtent {
        let extent = ClassExtent {
            ranges: 800,
            chars: ALL_CHARS,
        };
        self.fold(extent);
        extent.negated_if(class.is_negated())
    }

    fn fold(&mut self, extent: ClassExtent) {
        if self.casei {
            self.folded_chars = self.folded_chars.saturating_add(extent.chars);
        }
    }
}

fn build_regex(pattern: &str, cost: &RegexCost) -> Result<Regex, RegexError> {
    if cost.expanding && !fits_when_expanded(pattern).map_err(RegexError::Syntax)? {
        return Err(RegexError::TooComplex);
    }
    RegexBuilder::new(pattern)
        .backtrack_limit(BACKTRACK_LIMIT)
        .delegate_size_limit(SIZE_LIMIT)
        .delegate_dfa_size_limit(SIZE_LIMIT)
        .max_prog_size(MAX_PROGRAM_SIZE)
        .build()
        .map_err(|err| match err {
            Error::CompileError(err) if matches!(*err, CompileError::PatternTooComplex) => {
                RegexError::TooComplex
            }
            err => RegexError::Syntax(err),
        })
}

fn fits_when_expanded(pattern: &str) -> Result<bool, Error> {
    let tree = Expr::parse_tree(pattern)?;
    let mut sizes = GroupSizes::default();
    sizes.add_bodies(&tree.expr, true);
    sizes.has_backref = (0..sizes.bodies.len())
        .map(|group| tree.backrefs.contains(group))
        .collect();
    let groups: Vec<_> = (0..sizes.bodies.len())
        .map(|group| {
            [Part::Program, Part::Delegate, Part::Automaton].map(|part| sizes.built(group, part))
        })
        .collect();
    let mut expansion = Expansion {
        calls: vec![[0; 2]; groups.len()],
        groups: &groups,
        weight: 0,
    };
    Ok(expansion.fits(0, Part::Delegate, 1, 0))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Part {
    Program,
    Delegate,
    Automaton,
}

#[derive(Debug)]
struct Inlined {
    group: usize,
    part: Part,
    times: usize,
    depth: usize,
    is_call: bool,
}

#[derive(Debug, Default)]
struct Built {
    weight: usize,
    depth: usize,
    inlined: Vec<Inlined>,
}

impl Built {
    fn add(&mut self, weight: usize, times: usize) {
        self.weight = self.weight.saturating_add(weight.saturating_mul(times));
    }

    fn inline(&mut self, group: usize, part: Part, times: usize, is_call: bool) {
        self.inlined.push(Inlined {
            group,
            part,
            times,
            depth: self.depth,
            is_call,
        });
    }
}

#[derive(Default)]
struct GroupSizes<'t> {
    bodies: Vec<&'t Expr>,
    groups: AHashMap<*const Expr, usize>,
    has_backref: Vec<bool>,
    class_ranges: AHashMap<(&'t str, bool), usize>,
}

impl<'t> GroupSizes<'t> {
    fn add_bodies(&mut self, expr: &'t Expr, is_body: bool) {
        if is_body {
            self.groups.insert(expr, self.bodies.len());
            self.bodies.push(expr);
        }
        for child in expr.children_iter() {
            self.add_bodies(child, matches!(expr, Expr::Group(_)));
        }
    }

    fn group_of(&self, body: &Expr) -> usize {
        self.groups
            .get(&std::ptr::from_ref(body))
            .copied()
            .unwrap_or_default()
    }

    fn built(&mut self, group: usize, part: Part) -> Built {
        let mut built = Built::default();
        if let Some(body) = self.bodies.get(group).copied() {
            match part {
                Part::Program => self.add_program(body, true, 1, &mut built),
                Part::Delegate => self.add_program(body, false, 1, &mut built),
                Part::Automaton => self.add_automaton(body, 1, &mut built),
            }
        }
        built
    }

    fn class_ranges(&mut self, inner: &'t str, casei: bool) -> usize {
        *self
            .class_ranges
            .entry((inner, casei))
            .or_insert_with(|| RegexCost::default().class_size(inner, casei, usize::MAX))
    }

    fn add_program(&mut self, expr: &'t Expr, hard: bool, times: usize, built: &mut Built) {
        built.depth += 1;
        self.add_program_node(expr, hard, times, built);
        built.depth -= 1;
    }

    fn add_program_node(&mut self, expr: &'t Expr, hard: bool, times: usize, built: &mut Built) {
        if !hard && !self.is_hard(expr, false) {
            return self.add_delegate(std::slice::from_ref(expr), times, built);
        }
        let part = if hard { Part::Program } else { Part::Delegate };
        match expr {
            Expr::Literal { .. } | Expr::Delegate { .. } => {
                self.add_delegate(std::slice::from_ref(expr), times, built);
            }
            Expr::Concat(children) => {
                let start = children
                    .iter()
                    .take_while(|child| self.is_delegated(child, true))
                    .count();
                let (prefix, rest) = children.split_at(start);
                let num_suffix = rest
                    .iter()
                    .rev()
                    .take_while(|child| self.is_delegated(child, hard))
                    .count();
                let (middle, suffix) = rest.split_at(rest.len() - num_suffix);
                built.add(1, times);
                self.add_delegate(prefix, times, built);
                for child in middle {
                    self.add_program(child, true, times, built);
                }
                self.add_delegate(suffix, times, built);
            }
            Expr::Group(body) => {
                built.add(1, times);
                built.inline(self.group_of(body), part, times, false);
            }
            Expr::SubroutineCall(group) => {
                built.add(1, times);
                built.inline(*group, part, times, true);
            }
            Expr::Repeat { hi: 0, .. } | Expr::DefineGroup { .. } => built.add(1, times),
            Expr::Repeat { child, lo, hi, .. } => {
                self.add_program(child, hard || (*lo, *hi) != (0, 1), times, built);
            }
            Expr::LookAround(body, LookAround::LookBehind | LookAround::LookBehindNeg) => {
                self.add_lookbehind(body, times, built);
            }
            Expr::LookAround(body, _) | Expr::AtomicGroup(body) => {
                built.add(1, times);
                self.add_program(body, false, times, built);
            }
            _ => {
                built.add(1, times);
                for child in expr.children_iter() {
                    self.add_program(child, hard, times, built);
                }
            }
        }
    }

    fn add_delegate(&mut self, run: &'t [Expr], times: usize, built: &mut Built) {
        if let [Expr::Delegate { inner, casei }] = run {
            let ranges = self.class_ranges(inner, *casei);
            built.add(1 + ranges / CLASS_RANGES_PER_WEIGHT, times);
        } else {
            for expr in run {
                self.add_automaton(expr, times, built);
            }
        }
    }

    fn add_lookbehind(&mut self, body: &'t Expr, times: usize, built: &mut Built) {
        built.add(1, times);
        let is_hard = self.is_hard(body, true);
        if const_len(body).is_some() {
            self.add_program(body, false, times, built);
        } else if is_hard && let Expr::Alt(branches) = body {
            for branch in branches {
                self.add_lookbehind(branch, times, built);
            }
        } else {
            let is_built_twice =
                is_hard || body.has_descendant_or_self(|expr| matches!(expr, Expr::Group(_)));
            let times = times.saturating_mul(1 + usize::from(is_built_twice));
            let weight = built.weight;
            self.add_automaton(body, times, built);
            let least = weight.saturating_add(MIN_AUTOMATON_WEIGHT.saturating_mul(times));
            built.weight = built.weight.max(least);
            if is_hard {
                self.add_program(body, true, times, built);
            }
        }
    }

    fn add_automaton(&mut self, expr: &'t Expr, times: usize, built: &mut Built) {
        match expr {
            Expr::Literal { val, .. } => built.add(val.len().max(1), times),
            Expr::Delegate { inner, casei } => {
                built.add(self.class_ranges(inner, *casei), times);
            }
            Expr::Group(body) => {
                built.add(1, times);
                built.inline(self.group_of(body), Part::Automaton, times, false);
            }
            Expr::SubroutineCall(group) | Expr::Backref { group, .. } => {
                built.add(1, times);
                built.inline(*group, Part::Automaton, times, true);
            }
            Expr::Repeat { child, lo, hi, .. } => {
                let times = times.saturating_mul(repeats(*lo, *hi));
                self.add_automaton(child, times, built);
            }
            Expr::LookAround(..) => (),
            _ => {
                built.add(1, times);
                for child in expr.children_iter() {
                    self.add_automaton(child, times, built);
                }
            }
        }
    }

    fn is_delegated(&self, expr: &Expr, hard: bool) -> bool {
        (!hard || const_len(expr).is_some()) && !self.is_hard(expr, false)
    }

    fn is_hard(&self, expr: &Expr, in_lookbehind: bool) -> bool {
        match expr {
            Expr::Empty | Expr::Any { .. } | Expr::Literal { .. } | Expr::Delegate { .. } => false,
            Expr::Assertion(
                Assertion::StartText
                | Assertion::EndText
                | Assertion::StartLine { .. }
                | Assertion::EndLine { .. },
            ) => false,
            Expr::Assertion(
                Assertion::WordBoundary
                | Assertion::NotWordBoundary
                | Assertion::LeftWordBoundary
                | Assertion::RightWordBoundary,
            ) => in_lookbehind,
            Expr::Group(body) => {
                self.has_backref
                    .get(self.group_of(body))
                    .is_some_and(|has_backref| *has_backref)
                    || self.is_hard(body, in_lookbehind)
            }
            Expr::Concat(_) | Expr::Alt(_) | Expr::Repeat { .. } => expr
                .children_iter()
                .any(|child| self.is_hard(child, in_lookbehind)),
            _ => true,
        }
    }
}

fn const_len(expr: &Expr) -> Option<usize> {
    match expr {
        Expr::Empty | Expr::Assertion(_) | Expr::LookAround(..) | Expr::KeepOut => Some(0),
        Expr::Any { .. } | Expr::Literal { .. } | Expr::Delegate { .. } => Some(1),
        Expr::Concat(children) => children
            .iter()
            .try_fold(0, |len: usize, child| len.checked_add(const_len(child)?)),
        Expr::Alt(branches) => {
            let mut lens = branches.iter().map(const_len);
            let first = lens.next()??;
            lens.all(|len| len == Some(first)).then_some(first)
        }
        Expr::Group(body) => const_len(body),
        Expr::AtomicGroup(body) => const_len(body),
        Expr::Repeat { child, lo, hi, .. } if lo == hi => const_len(child)?.checked_mul(*lo),
        _ => None,
    }
}

struct Expansion<'g> {
    groups: &'g [[Built; 3]],
    calls: Vec<[u8; 2]>,
    weight: usize,
}

impl Expansion<'_> {
    fn fits(&mut self, group: usize, part: Part, times: usize, depth: usize) -> bool {
        let Some(built) = self.groups.get(group).map(|parts| &parts[part as usize]) else {
            return true;
        };
        self.weight = self
            .weight
            .saturating_add(built.weight.saturating_mul(times));
        self.weight <= MAX_PATTERN_WEIGHT
            && depth <= MAX_EXPANDED_DEPTH
            && built
                .inlined
                .iter()
                .all(|inlined| self.inlined_fits(inlined, times, depth))
    }

    fn inlined_fits(&mut self, inlined: &Inlined, times: usize, depth: usize) -> bool {
        let is_automaton = inlined.part == Part::Automaton;
        let max_calls = if is_automaton { 1 } else { MAX_RECURSIVE_CALLS };
        let kind = usize::from(is_automaton);
        if inlined.is_call
            && let Some(calls) = self.calls.get_mut(inlined.group)
        {
            if calls[kind] >= max_calls {
                return true;
            }
            calls[kind] += 1;
        }
        let times = times.saturating_mul(inlined.times);
        let fits = self.fits(inlined.group, inlined.part, times, depth + inlined.depth);
        if inlined.is_call
            && let Some(calls) = self.calls.get_mut(inlined.group)
        {
            calls[kind] -= 1;
        }
        fits
    }
}

#[derive(Debug, Clone)]
pub(crate) struct GroupTable {
    num_states: usize,
    num_entries: usize,
}

impl GroupTable {
    fn of(pattern: &str, regex: &Regex) -> Option<Box<Self>> {
        let slots = regex.captures_len().saturating_mul(SLOTS_PER_NODE);
        if slots <= MAX_UNCOUNTED_SLOTS {
            return None;
        }
        let num_states = Self::num_states(pattern)
            .unwrap_or(MAX_AUTOMATON_STATES)
            .min(MAX_AUTOMATON_STATES);
        let num_entries = num_states.saturating_mul(slots);
        let num_free = if slots <= MAX_UNCHARGED_SLOTS {
            FREE_TABLE_ENTRIES
        } else {
            0
        };
        (num_entries > num_free).then(|| {
            Box::new(GroupTable {
                num_states,
                num_entries,
            })
        })
    }

    fn num_states(pattern: &str) -> Option<usize> {
        let tree = Expr::parse_tree(pattern).ok()?;
        let states = AutomatonSize::default().num_states(&tree.expr);
        Some(states.saturating_add(STATES_PER_AUTOMATON))
    }

    fn is_needed_for(&self, value: &str) -> bool {
        value.len() > MAX_LEN_WITHOUT_TABLE
            || (value.len() + 1).saturating_mul(self.num_states) >= MAX_STEPS_WITHOUT_TABLE
    }

    pub(crate) fn units(&self) -> usize {
        self.num_entries.saturating_mul(UNITS_PER_TABLE_ENTRY)
    }

    pub(crate) fn address(&self) -> usize {
        std::ptr::from_ref(self).addr()
    }
}

#[derive(Default)]
struct AutomatonSize<'t> {
    classes: AHashMap<(&'t str, bool), usize>,
}

impl<'t> AutomatonSize<'t> {
    fn num_states(&mut self, expr: &'t Expr) -> usize {
        match expr {
            Expr::Any { .. } => STATES_PER_CLASS,
            Expr::Literal { val, casei } => val
                .bytes()
                .map(|byte| {
                    if *casei && (!byte.is_ascii() || matches!(byte | 0x20, b'k' | b's')) {
                        STATES_PER_FOLDED_BYTE
                    } else {
                        1
                    }
                })
                .sum(),
            Expr::Delegate { inner, casei } => *self
                .classes
                .entry((inner, *casei))
                .or_insert_with(|| class_states(inner, *casei)),
            Expr::Repeat { child, lo, hi, .. } => {
                let copies = if is_unlimited_repeat(expr) { *lo } else { *hi };
                self.num_states(child)
                    .saturating_add(STATES_PER_NODE)
                    .saturating_mul(copies.max(1))
                    .saturating_add(STATES_PER_NODE)
            }
            _ => expr
                .children_iter()
                .fold(STATES_PER_NODE, |states: usize, child| {
                    states
                        .saturating_add(self.num_states(child))
                        .saturating_add(usize::from(matches!(expr, Expr::Alt(_))))
                }),
        }
    }
}

fn class_states(inner: &str, casei: bool) -> usize {
    let class = ParserBuilder::new()
        .case_insensitive(casei)
        .build()
        .parse(inner)
        .map(Hir::into_kind);
    let Ok(HirKind::Class(Class::Unicode(class))) = class else {
        return STATES_PER_CLASS;
    };
    let mut states = STATES_PER_CLASS;
    let mut last = [0; 3];
    for range in class.ranges() {
        let (start, end) = (u32::from(range.start()), u32::from(range.end()));
        for (last, (shift, least)) in last.iter_mut().zip(UTF8_PREFIXES) {
            if end >= least {
                let (first, end) = (start.max(least) >> shift, end >> shift);
                states += usize::from(first != *last) + (end - first).min(2) as usize;
                *last = end;
            }
        }
    }
    states
}

#[derive(Debug, Clone)]
pub(crate) struct CompiledRegex {
    pub(crate) regex: Regex,
    text_ends: Box<[usize]>,
    backtracking: Option<Box<Backtracking>>,
    slot_weight: usize,
    group_table: Option<Box<GroupTable>>,
}

impl CompiledRegex {
    fn build(pattern: &str, cost: &RegexCost, dialect: RegexDialect) -> Result<Self, RegexError> {
        let mut backtracking = None;
        if dialect == RegexDialect::Linear && cost.splitting {
            let mut tree = Expr::parse_tree(pattern).map_err(RegexError::Syntax)?;
            backtracking = Some(Box::new(Backtracking::of(&tree.expr)));
            if let Some((automaton, text_ends)) = single_automaton(&mut tree.expr)
                && let Ok(regex) = build_regex(&automaton, cost)
            {
                return Ok(CompiledRegex {
                    slot_weight: cost.slot_weight(&regex),
                    group_table: GroupTable::of(&automaton, &regex),
                    regex,
                    text_ends,
                    backtracking: None,
                });
            }
        }
        build_regex(pattern, cost).map(|regex| {
            let (slot_weight, group_table) = match dialect {
                RegexDialect::Extended => (0, None),
                RegexDialect::Linear => (cost.slot_weight(&regex), GroupTable::of(pattern, &regex)),
            };
            CompiledRegex {
                regex,
                text_ends: Box::default(),
                backtracking,
                slot_weight,
                group_table,
            }
        })
    }

    pub(crate) fn group<'t>(
        &self,
        captures: &Captures<'t, str>,
        value: &'t str,
        group: usize,
    ) -> Option<&'t str> {
        if self.text_ends.is_empty() {
            return captures.get(group).map(|found| found.as_str());
        }
        let group = self.text_ends.iter().fold(group, |group, text_end| {
            group + usize::from(*text_end <= group)
        });
        let found = captures.get(group)?;
        let end = self
            .text_ends
            .iter()
            .filter_map(|text_end| captures.get(*text_end))
            .fold(found.end(), |end, text_end| end.min(text_end.start()));
        value.get(found.start()..end)
    }

    pub(crate) fn backtracking_units(&self, value: &str) -> usize {
        self.backtracking
            .as_ref()
            .map_or(0, |backtracking| backtracking.units(value))
    }

    pub(crate) fn table_for(&self, value: &str) -> Option<&GroupTable> {
        self.group_table
            .as_deref()
            .filter(|table| table.is_needed_for(value))
    }

    pub(crate) fn group_units(&self, value: &str, are_groups_used: bool) -> usize {
        if are_groups_used || self.backtracking.is_some() {
            self.slot_weight.saturating_mul(value.len())
        } else {
            0
        }
    }
}

#[derive(Debug)]
pub(crate) struct ScriptRegex {
    pub(crate) cost: RegexCost,
    required: Vec<RequiredLiteral>,
    ruled_out: AtomicU8,
    compiled: OnceLock<Option<CompiledRegex>>,
}

impl ScriptRegex {
    pub(crate) fn parse(pattern: &str) -> Self {
        let Ok(tree) = Expr::parse_tree(pattern) else {
            return Self::refused(pattern.len());
        };
        let cost = RegexCost::of(pattern, &tree.expr, MAX_COMPILE_WEIGHT);
        if cost.compile > MAX_PATTERN_WEIGHT
            || cost.exceeds_budget()
            || cost.missing_group(&tree.expr).is_some()
            || cost.nests_too_deep(&tree.expr)
        {
            return Self::refused(
                cost.compile
                    .min(MAX_PATTERN_WEIGHT)
                    .saturating_add(cost.class_work),
            );
        }
        let required = if cost.is_backtracking() {
            None
        } else {
            required_literals(&tree.expr)
        };
        ScriptRegex {
            cost,
            required: required.unwrap_or_default(),
            ruled_out: AtomicU8::new(0),
            compiled: OnceLock::new(),
        }
    }

    pub(crate) fn from_variable(pattern: &str, dialect: RegexDialect) -> Self {
        let mut regex = Self::parse(pattern);
        if dialect == RegexDialect::Extended && regex.cost.expanding {
            regex.cost.compile = MAX_PATTERN_WEIGHT;
        }
        regex
    }

    pub(crate) fn group_table(&self) -> Option<&GroupTable> {
        self.compiled.get()?.as_ref()?.group_table.as_deref()
    }

    fn refused(build_weight: usize) -> Self {
        ScriptRegex {
            cost: RegexCost {
                compile: build_weight,
                ..Default::default()
            },
            required: Vec::new(),
            ruled_out: AtomicU8::new(0),
            compiled: OnceLock::from(None),
        }
    }

    pub(crate) fn compiled_for(
        &self,
        pattern: &str,
        dialect: RegexDialect,
        value: &str,
    ) -> Option<&CompiledRegex> {
        if self.compiled.get().is_none() && self.rules_out(value) {
            return None;
        }
        self.compiled
            .get_or_init(|| CompiledRegex::build(pattern, &self.cost, dialect).ok())
            .as_ref()
            .filter(|compiled| compiled.backtracking.is_none() || !self.lacks_required(value))
    }

    pub(crate) fn failed_to_build(&self) -> bool {
        matches!(self.compiled.get(), Some(None))
    }

    fn rules_out(&self, value: &str) -> bool {
        let ruled_out = self.ruled_out.load(Ordering::Relaxed);
        if ruled_out >= MAX_RULED_OUT || !self.lacks_required(value) {
            return false;
        }
        self.ruled_out.store(ruled_out + 1, Ordering::Relaxed);
        true
    }

    fn lacks_required(&self, value: &str) -> bool {
        !self.required.is_empty()
            && !(self.required.iter().any(|literal| literal.casei) && has_folds_to_ascii(value))
            && !self.required.iter().any(|literal| literal.is_in(value))
    }
}

impl Clone for ScriptRegex {
    fn clone(&self) -> Self {
        ScriptRegex {
            cost: self.cost,
            required: self.required.clone(),
            ruled_out: AtomicU8::new(self.ruled_out.load(Ordering::Relaxed)),
            compiled: self.compiled.clone(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct RequiredLiteral {
    text: String,
    casei: bool,
}

impl RequiredLiteral {
    fn is_in(&self, value: &str) -> bool {
        if value.len() < self.text.len() {
            false
        } else if self.casei {
            contains_ignore_ascii_case(value, &self.text)
        } else {
            memmem::find(value.as_bytes(), self.text.as_bytes()).is_some()
        }
    }
}

fn has_folds_to_ascii(value: &str) -> bool {
    !value.is_ascii()
        && (lowercases_to_ascii(value)
            || memmem::find(value.as_bytes(), LONG_S.as_bytes()).is_some())
}

fn required_literals(expr: &Expr) -> Option<Vec<RequiredLiteral>> {
    match expr {
        Expr::Literal { val, casei } if !val.is_empty() && (!casei || val.is_ascii()) => {
            Some(vec![RequiredLiteral {
                text: val.clone(),
                casei: *casei,
            }])
        }
        Expr::Group(child) => required_literals(child),
        Expr::Repeat { child, lo, hi, .. } if *lo > 0 && *hi > 0 => required_literals(child),
        Expr::Alt(children) if children.len() <= MAX_REQUIRED_LITERALS => {
            let mut literals = Vec::with_capacity(children.len());
            for child in children {
                literals.extend(required_literals(child)?);
            }
            (literals.len() <= MAX_REQUIRED_LITERALS).then_some(literals)
        }
        Expr::Concat(children) => {
            let mut best: Option<Vec<RequiredLiteral>> = None;
            let mut run: Option<Vec<RequiredLiteral>> = None;
            for child in children {
                let literals = required_literals(child);
                if matches!(child, Expr::Literal { .. })
                    && let Some([last]) = run.as_deref_mut()
                    && let Some([next]) = literals.as_deref()
                    && last.casei == next.casei
                {
                    last.text.push_str(&next.text);
                } else {
                    best = longest(best, run.take());
                    if matches!(child, Expr::Literal { .. }) {
                        run = literals;
                    } else {
                        best = longest(best, literals);
                    }
                }
            }
            longest(best, run)
        }
        _ => None,
    }
}

fn longest(
    a: Option<Vec<RequiredLiteral>>,
    b: Option<Vec<RequiredLiteral>>,
) -> Option<Vec<RequiredLiteral>> {
    let shortest_text =
        |literals: &Vec<RequiredLiteral>| literals.iter().map(|literal| literal.text.len()).min();
    if b.as_ref().and_then(shortest_text) > a.as_ref().and_then(shortest_text) {
        b
    } else {
        a
    }
}

impl std::fmt::Display for RegexError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RegexError::Syntax(err) => err.fmt(f),
            RegexError::Backtracking => {
                f.write_str("look-around, back-references and atomic groups are not allowed")
            }
            RegexError::TooComplex => f.write_str("expression is too complex"),
        }
    }
}

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../stalwart-tests/unit/sieve/src/regex/tests.rs"]
mod tests;
