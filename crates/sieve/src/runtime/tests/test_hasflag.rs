/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::{
    COMPARISON_BYTES, TestResult,
    matching::{Key, Pattern},
};
use crate::{
    Context, Sieve,
    bytecode::ops,
    compiler::{
        Number,
        grammar::{Comparator, MatchType},
    },
    runtime::{RuntimeError, Variable, eval::ValueRef},
};
use smallvec::SmallVec;

impl<'x> Context<'x> {
    pub(crate) fn test_hasflag(
        &mut self,
        script: &'x Sieve<'x>,
        test: &ops::TestHasFlag,
    ) -> Result<TestResult, RuntimeError> {
        let comparator = Comparator::from_code(test.comparator);
        let match_type = test.match_type.match_type();
        let use_global_flags = test.variable_list.is_empty();
        let mut variables: SmallVec<Variable<'x>, 4> = SmallVec::new();
        let mut iter = script.recs(test.variable_list)?;
        while let Some(rec) = iter.next() {
            let value = ValueRef::decode(script, rec, &mut iter)?;
            if let Some(flags) = self.variable_ref(script, value)?
                && !flags.is_empty()
            {
                variables.push(flags);
            }
        }

        let scan_bytes = if use_global_flags {
            self.global_flags().iter().map(|flag| flag.len() + 1).sum()
        } else {
            variables.iter().map(|flags| flags.len() + 1).sum::<usize>()
        }
        .saturating_mul(COMPARISON_BYTES);

        let result = if let MatchType::Count(rel_match) = &match_type {
            self.charge_scan(1, scan_bytes)?;
            let flag_count = if use_global_flags {
                self.global_flags().len()
            } else {
                variables
                    .iter()
                    .map(|flags| flags.to_string().split(' ').count())
                    .sum()
            };

            self.eval_values(script, test.flags)?
                .iter()
                .any(|key| rel_match.cmp(&Number::from(flag_count as i64), &key.to_number()))
        } else {
            let mut captured_values = Vec::new();
            let mut error = None;
            let mut matches_key = |check_flag: &'x str| {
                if let Err(err) = self.charge_scan(1, scan_bytes) {
                    error = Some(err);
                    return true;
                }
                let key = Key::new(Variable::borrowed(check_flag), Pattern::Dynamic);
                let mut is_match = |flag: &str| {
                    match &match_type {
                        MatchType::Is => Ok(comparator.is(&flag, &check_flag)),
                        MatchType::Contains => Ok(comparator.contains(flag, check_flag)),
                        MatchType::Value(rel_match) => {
                            Ok(comparator.relational(rel_match, &flag, &check_flag))
                        }
                        MatchType::Matches(capture_positions) => self.glob_matches(
                            script,
                            comparator.is_casemap(),
                            &key,
                            flag,
                            *capture_positions,
                            &mut captured_values,
                        ),
                        MatchType::Regex(capture_positions) => self.regex_matches(
                            script,
                            &key,
                            flag,
                            *capture_positions,
                            &mut captured_values,
                        ),
                        MatchType::Count(_) | MatchType::List => Ok(false),
                    }
                    .unwrap_or_else(|err| {
                        error = Some(err);
                        true
                    })
                };
                if use_global_flags {
                    self.global_flags().iter().any(|flag| is_match(flag))
                } else {
                    variables
                        .iter()
                        .any(|flags| flags.to_string().split(' ').any(&mut is_match))
                }
            };
            let result = if matches!(match_type, MatchType::Regex(_)) {
                self.eval_strings(script, test.flags)?
                    .into_iter()
                    .any(|pattern| !pattern.is_empty() && matches_key(pattern))
            } else {
                self.tokenize_flags(script, test.flags, matches_key)?
            };
            if let Some(err) = error {
                return Err(err);
            }
            self.set_match_variables(&match_type, result, captured_values);
            result
        };

        Ok(TestResult::Bool(result ^ test.is_not))
    }
}
