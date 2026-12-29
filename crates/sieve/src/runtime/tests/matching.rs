/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::{
    comparator::{Comparable, ConstantKey},
    glob::CompiledGlob,
};
use crate::{
    Context, RegexDialect, Sieve,
    bytecode::{
        ops::{Match, match_kind},
        rec::{Range, tag},
    },
    compiler::grammar::{Comparator, MatchType, RelationalMatch},
    regex::{CompiledRegex, GroupTable, RegexCost, ScriptRegex},
    runtime::{RuntimeError, Variable, eval::ValueRef},
};
use smallvec::SmallVec;
use std::{
    cell::OnceCell,
    panic::{AssertUnwindSafe, catch_unwind},
    thread,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Pattern {
    Dynamic,
    Glob(u16),
    Regex(u16),
}

#[derive(Debug, Clone)]
pub(crate) struct Key<'x> {
    pub value: Variable<'x>,
    pub pattern: Pattern,
    glob: OnceCell<Box<CompiledGlob>>,
}

impl<'x> Key<'x> {
    pub(crate) fn new(value: Variable<'x>, pattern: Pattern) -> Self {
        Key {
            value,
            pattern,
            glob: OnceCell::new(),
        }
    }

    fn glob(&self, to_lower: bool) -> &CompiledGlob {
        self.glob.get_or_init(|| {
            Box::new(CompiledGlob::compile(
                self.value.to_string().as_ref(),
                to_lower,
            ))
        })
    }
}

pub(crate) type Keys<'x> = SmallVec<Key<'x>, 4>;

pub(crate) enum KeyList<'x> {
    Constant(SmallVec<ConstantKey<'x>, 4>),
    Evaluated(Keys<'x>),
}

impl<'x> KeyList<'x> {
    pub(crate) fn len(&self) -> usize {
        match self {
            KeyList::Constant(keys) => keys.len(),
            KeyList::Evaluated(keys) => keys.len(),
        }
    }

    #[inline]
    pub(crate) fn any_compares(
        &self,
        comparator: &Comparator,
        match_type: &MatchType,
        value: &str,
    ) -> bool {
        match self {
            KeyList::Constant(keys) => keys
                .iter()
                .any(|key| match_type.compares(comparator, value, key)),
            KeyList::Evaluated(keys) => keys
                .iter()
                .any(|key| match_type.compares(comparator, value, &key.value)),
        }
    }
}

impl MatchType {
    #[inline(always)]
    fn compares(&self, comparator: &Comparator, value: &str, key: &impl Comparable) -> bool {
        match self {
            MatchType::Is => comparator.is(&value, key),
            MatchType::Contains => comparator.contains(value, key.to_str().as_ref()),
            MatchType::Value(relation) => comparator.relational(relation, &value, key),
            _ => false,
        }
    }
}

impl Match {
    #[inline(always)]
    pub(crate) fn match_type(&self) -> MatchType {
        match self.kind {
            match_kind::IS => MatchType::Is,
            match_kind::CONTAINS => MatchType::Contains,
            match_kind::MATCHES => MatchType::Matches(self.arg),
            match_kind::REGEX => MatchType::Regex(self.arg),
            match_kind::VALUE => MatchType::Value(RelationalMatch::from_code(self.arg)),
            match_kind::COUNT => MatchType::Count(RelationalMatch::from_code(self.arg)),
            _ => MatchType::List,
        }
    }

    pub(crate) fn from_match_type(match_type: &MatchType) -> Match {
        match match_type {
            MatchType::Is => Match {
                kind: match_kind::IS,
                arg: 0,
            },
            MatchType::Contains => Match {
                kind: match_kind::CONTAINS,
                arg: 0,
            },
            MatchType::Matches(positions) => Match {
                kind: match_kind::MATCHES,
                arg: *positions,
            },
            MatchType::Regex(positions) => Match {
                kind: match_kind::REGEX,
                arg: *positions,
            },
            MatchType::Value(rel) => Match {
                kind: match_kind::VALUE,
                arg: rel.code(),
            },
            MatchType::Count(rel) => Match {
                kind: match_kind::COUNT,
                arg: rel.code(),
            },
            MatchType::List => Match {
                kind: match_kind::LIST,
                arg: 0,
            },
        }
    }
}

const DYNAMIC_REGEX_CACHE: usize = 32;
const MAX_TABLES_PER_REGEX: usize = 9;

impl<'x> Context<'x> {
    pub(crate) fn key_list(
        &self,
        script: &'x Sieve<'x>,
        range: Range,
    ) -> Result<KeyList<'x>, RuntimeError> {
        let mut keys = SmallVec::with_capacity(range.len as usize);
        for rec in script.recs(range)? {
            if rec.tag != tag::TEXT {
                return self.eval_keys(script, range).map(KeyList::Evaluated);
            }
            keys.push(ConstantKey(script.str(rec.str())?));
        }
        Ok(KeyList::Constant(keys))
    }

    pub(crate) fn eval_keys(
        &self,
        script: &'x Sieve<'x>,
        range: Range,
    ) -> Result<Keys<'x>, RuntimeError> {
        let mut result = Keys::with_capacity(range.len as usize);
        let mut iter = script.recs(range)?;
        while let Some(rec) = iter.next() {
            let pattern = match rec.tag {
                tag::TEXT => Pattern::Dynamic,
                tag::GLOB => Pattern::Glob(rec.c),
                tag::REGEX => Pattern::Regex(rec.c),
                _ => {
                    let value = ValueRef::decode(script, rec, &mut iter)?;
                    let value = self.eval_value_ref(script, value)?;
                    result.push(Key::new(value, Pattern::Dynamic));
                    continue;
                }
            };
            let value = Variable::borrowed(script.str(rec.str())?);
            result.push(Key::new(value, pattern));
        }
        Ok(result)
    }

    pub(crate) fn key_matches(
        &self,
        script: &'x Sieve<'x>,
        comparator: &Comparator,
        match_type: &MatchType,
        key: &Key<'x>,
        value: &str,
        captured_values: &mut Vec<(usize, String)>,
    ) -> Result<bool, RuntimeError> {
        Ok(match match_type {
            MatchType::Matches(capture_positions) => self.glob_matches(
                script,
                comparator.is_casemap(),
                key,
                value,
                *capture_positions,
                captured_values,
            )?,
            MatchType::Regex(capture_positions) => {
                self.regex_matches(script, key, value, *capture_positions, captured_values)?
            }
            _ => match_type.compares(comparator, value, &key.value),
        })
    }

    pub(crate) fn glob_matches(
        &self,
        script: &'x Sieve<'x>,
        to_lower: bool,
        key: &Key<'x>,
        value: &str,
        capture_positions: u64,
        captured_values: &mut Vec<(usize, String)>,
    ) -> Result<bool, RuntimeError> {
        let mut meter = self.scan_meter(1);
        let result = if let Pattern::Glob(index) = key.pattern {
            let glob = script.glob(index)?;
            if capture_positions == 0 {
                glob.matches(value, &mut meter)
            } else {
                glob.capture(value, capture_positions, captured_values, &mut meter)
            }
        } else {
            let glob = key.glob(to_lower);
            if capture_positions == 0 {
                glob.matches(value, &mut meter)
            } else {
                glob.capture(value, capture_positions, captured_values, &mut meter)
            }
        };
        self.settle_scan(meter)?;
        Ok(result)
    }

    pub(crate) fn regex_matches(
        &self,
        script: &'x Sieve<'x>,
        key: &Key<'x>,
        value: &str,
        capture_positions: u64,
        captured_values: &mut Vec<(usize, String)>,
    ) -> Result<bool, RuntimeError> {
        if let Pattern::Regex(slot) = key.pattern {
            let pattern = key.value.to_string();
            let Some((regex, is_new)) = script.regex(slot, pattern.as_ref()) else {
                return Ok(false);
            };
            self.eval_metered(
                regex,
                is_new,
                pattern.as_ref(),
                value,
                capture_positions,
                captured_values,
            )
        } else {
            let pattern = key.value.clone().into_string();
            let mut cache = self.dynamic_regexes.borrow_mut();
            if let Some(regex) = cache.get(pattern.as_ref()) {
                return self.eval_metered(
                    regex,
                    false,
                    pattern.as_ref(),
                    value,
                    capture_positions,
                    captured_values,
                );
            }
            let regex = ScriptRegex::from_variable(&pattern, self.runtime.regex_dialect);
            let matched = self.eval_metered(
                &regex,
                true,
                pattern.as_ref(),
                value,
                capture_positions,
                captured_values,
            );
            if cache.len() < DYNAMIC_REGEX_CACHE {
                cache.insert(self.intern_cow(pattern), regex);
            } else if let Some(table) = regex.group_table() {
                self.paid_group_tables
                    .borrow_mut()
                    .retain(|(paid, _)| *paid != table.address());
            }
            matched
        }
    }

    fn eval_metered(
        &self,
        regex: &ScriptRegex,
        is_new: bool,
        pattern: &str,
        value: &str,
        capture_positions: u64,
        captured_values: &mut Vec<(usize, String)>,
    ) -> Result<bool, RuntimeError> {
        if regex.failed_to_build() {
            if is_new || regex.cost.exceeds_budget() {
                let mut meter = self.scan_meter(1);
                meter.charge_compile(regex.cost.build_weight());
                self.settle_scan(meter)?;
            }
            return Ok(false);
        }
        if !self.charge_regex(&regex.cost, is_new, value)? {
            return Ok(false);
        }
        let Some(compiled) = regex.compiled_for(pattern, self.runtime.regex_dialect, value) else {
            return Ok(false);
        };
        let units = compiled
            .backtracking_units(value)
            .saturating_add(compiled.group_units(value, capture_positions != 0));
        if units > 0 {
            self.charge_scan(1, units)?;
        }
        if let Some(table) = compiled.table_for(value) {
            self.charge_group_table(table)?;
        }
        Ok(if regex.cost.is_backtracking() {
            eval_backtracking_regex(compiled, value, capture_positions, captured_values)
        } else {
            eval_regex(compiled, value, capture_positions, captured_values)
        })
    }

    fn charge_group_table(&self, table: &GroupTable) -> Result<(), RuntimeError> {
        let mut paid = self.paid_group_tables.borrow_mut();
        let current = (table.address(), thread::current().id());
        let num_paid = paid
            .iter()
            .filter(|(address, _)| *address == current.0)
            .count();
        if num_paid < MAX_TABLES_PER_REGEX && !paid.contains(&current) {
            self.charge_scan(1, table.units())?;
            paid.push(current);
        }
        Ok(())
    }

    fn charge_regex(
        &self,
        cost: &RegexCost,
        is_new: bool,
        value: &str,
    ) -> Result<bool, RuntimeError> {
        let mut meter = self.scan_meter(cost.match_weight());
        if is_new {
            meter.charge_compile(cost.build_weight());
        }
        let allowed =
            self.runtime.regex_dialect == RegexDialect::Extended || !cost.is_backtracking();
        if allowed {
            meter.charge(value.len());
        }
        self.settle_scan(meter)?;
        Ok(allowed)
    }
}

fn eval_backtracking_regex(
    regex: &CompiledRegex,
    value: &str,
    capture_positions: u64,
    captured_values: &mut Vec<(usize, String)>,
) -> bool {
    catch_unwind(AssertUnwindSafe(|| {
        eval_regex(regex, value, capture_positions, captured_values)
    }))
    .unwrap_or_else(|_| {
        captured_values.clear();
        false
    })
}

fn eval_regex(
    compiled: &CompiledRegex,
    value: &str,
    mut capture_positions: u64,
    captured_values: &mut Vec<(usize, String)>,
) -> bool {
    if capture_positions == 0 {
        compiled.regex.is_match(value).unwrap_or_default()
    } else if let Ok(Some(captures)) = compiled.regex.captures(value) {
        captured_values.clear();
        while capture_positions != 0 {
            let index = 63 - capture_positions.leading_zeros();
            capture_positions ^= 1 << index;
            if let Some(group) = compiled.group(&captures, value, index as usize) {
                captured_values.push((index as usize, group.to_string()));
            }
        }
        true
    } else {
        false
    }
}
