/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use fancy_regex::{Expr, Regex, RegexBuilder};
use regex_syntax::{
    ParserBuilder,
    hir::{Class, Hir, HirKind},
};

const SIZE_LIMIT: usize = 1 << 20;
const BACKTRACK_LIMIT: usize = 1_000_000;
const MAX_PATTERN_WEIGHT: usize = 1 << 16;
const MATCH_WEIGHT_UNIT: usize = 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RegexDialect {
    #[default]
    Extended,
    Linear,
}

#[derive(Debug)]
pub(crate) enum RegexError {
    Syntax(fancy_regex::Error),
    Backtracking,
    TooComplex,
}

#[derive(Debug, Clone)]
pub(crate) struct CompiledRegex {
    pub(crate) regex: Regex,
    pub(crate) cost: RegexCost,
}

#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct RegexCost {
    pub(crate) states: usize,
    pub(crate) compile: usize,
    backtracking: bool,
}

impl RegexCost {
    pub(crate) fn analyze(pattern: &str) -> Result<Self, RegexError> {
        let tree = Expr::parse_tree(pattern).map_err(RegexError::Syntax)?;
        let mut cost = RegexCost::default();
        (cost.states, cost.compile) = cost.walk(&tree.expr);
        if cost.compile > MAX_PATTERN_WEIGHT {
            Err(RegexError::TooComplex)
        } else {
            Ok(cost)
        }
    }

    pub(crate) fn match_weight(&self) -> usize {
        self.states.div_ceil(MATCH_WEIGHT_UNIT).max(1)
    }

    pub(crate) fn is_backtracking(&self) -> bool {
        self.backtracking
    }

    fn walk(&mut self, expr: &Expr) -> (usize, usize) {
        match expr {
            Expr::Repeat { child, lo, hi, .. } => {
                let times = if *hi == usize::MAX {
                    lo.saturating_add(1)
                } else {
                    (*hi).max(1)
                };
                let (states, compile) = self.walk(child);
                (states.saturating_mul(times), compile.saturating_mul(times))
            }
            Expr::Literal { val, .. } => (val.len().max(1), val.len().max(1)),
            Expr::Delegate { inner, casei } => (1, class_size(inner, *casei)),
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
                }
                expr.children_iter()
                    .fold((1, 1), |(states, compile), child| {
                        let (child_states, child_compile) = self.walk(child);
                        (
                            states.saturating_add(child_states),
                            compile.saturating_add(child_compile),
                        )
                    })
            }
        }
    }
}

fn class_size(inner: &str, casei: bool) -> usize {
    let hir = ParserBuilder::new()
        .case_insensitive(casei)
        .build()
        .parse(inner);
    match hir.map(Hir::into_kind) {
        Ok(HirKind::Class(Class::Unicode(class))) => class.ranges().len().max(1),
        Ok(HirKind::Class(Class::Bytes(class))) => class.ranges().len().max(1),
        _ => 1,
    }
}

impl CompiledRegex {
    pub(crate) fn build(pattern: &str, dialect: RegexDialect) -> Result<Self, RegexError> {
        let cost = RegexCost::analyze(pattern)?;
        if dialect == RegexDialect::Linear && cost.is_backtracking() {
            return Err(RegexError::Backtracking);
        }
        RegexBuilder::new(pattern)
            .backtrack_limit(BACKTRACK_LIMIT)
            .delegate_size_limit(SIZE_LIMIT)
            .delegate_dfa_size_limit(SIZE_LIMIT)
            .build()
            .map(|regex| CompiledRegex { regex, cost })
            .map_err(RegexError::Syntax)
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
