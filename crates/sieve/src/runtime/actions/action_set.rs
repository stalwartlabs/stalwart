/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{
    Context, Sieve,
    bytecode::{
        ops,
        rec::{Range, tag},
    },
    compiler::grammar::actions::action_set::{
        MODIFIER_ENCODE_URL, MODIFIER_LENGTH, MODIFIER_LOWER, MODIFIER_LOWER_FIRST,
        MODIFIER_QUOTE_REGEX, MODIFIER_QUOTE_WILDCARD, MODIFIER_REPLACE, MODIFIER_UPPER,
        MODIFIER_UPPER_FIRST,
    },
    runtime::{RuntimeError, Variable},
};
use std::{borrow::Cow, fmt::Write};

impl<'x> Context<'x> {
    pub(crate) fn exec_set(
        &mut self,
        script: &'x Sieve<'x>,
        set: &ops::Set,
    ) -> Result<(), RuntimeError> {
        let mut value = self.eval_value(script, set.value)?;
        if !set.modifiers.is_empty() {
            value = self.apply_modifiers(script, set.modifiers, value)?;
        }
        self.set_variable(script, set.name, value)
    }

    pub(crate) fn apply_modifiers(
        &self,
        script: &'x Sieve<'x>,
        modifiers: Range,
        mut value: Variable<'x>,
    ) -> Result<Variable<'x>, RuntimeError> {
        let mut iter = script.recs(modifiers)?;
        while let Some(modifier) = iter.next() {
            if modifier.tag != tag::MODIFIER {
                return Err(RuntimeError::InvalidBytecode);
            }
            let input = value.to_string();
            let max_len = self.runtime.max_variable_size;
            let output = match modifier.b {
                MODIFIER_REPLACE => {
                    let find = iter.next().ok_or(RuntimeError::InvalidBytecode)?;
                    let replace = iter.next().ok_or(RuntimeError::InvalidBytecode)?;
                    replace_capped(
                        input.as_ref(),
                        self.eval_value(script, find)?.to_string().as_ref(),
                        self.eval_value(script, replace)?.to_string().as_ref(),
                        max_len,
                    )
                }
                kind => {
                    let mut output = self.apply_modifier(kind, input.as_ref());
                    output.truncate(output.floor_char_boundary(max_len));
                    output
                }
            };
            value = Variable::String(Cow::Owned(output));
        }
        Ok(value)
    }

    pub(crate) fn apply_modifier(&self, kind: u8, input: &str) -> String {
        let max_len = self.runtime.max_variable_size;
        match kind {
            MODIFIER_LOWER => case_mapping_prefix(input, max_len).to_lowercase(),
            MODIFIER_UPPER => case_mapping_prefix(input, max_len).to_uppercase(),
            MODIFIER_LOWER_FIRST => {
                let mut result = String::with_capacity(input.len().min(max_len));
                for (pos, char) in input.chars().enumerate() {
                    if result.len() + char.len_utf8() <= max_len {
                        if pos != 0 {
                            result.push(char);
                        } else {
                            for char in char.to_lowercase() {
                                result.push(char);
                            }
                        }
                    } else {
                        return result;
                    }
                }
                result
            }
            MODIFIER_UPPER_FIRST => {
                let mut result = String::with_capacity(input.len().min(max_len));
                for (pos, char) in input.chars().enumerate() {
                    if result.len() + char.len_utf8() <= max_len {
                        if pos != 0 {
                            result.push(char);
                        } else {
                            for char in char.to_uppercase() {
                                result.push(char);
                            }
                        }
                    } else {
                        return result;
                    }
                }
                result
            }
            MODIFIER_QUOTE_WILDCARD => {
                let mut result = String::with_capacity(input.len().min(max_len));
                for char in input.chars() {
                    if ['*', '\\', '?'].contains(&char) {
                        if result.len() + char.len_utf8() < max_len {
                            result.push('\\');
                            result.push(char);
                        } else {
                            return result;
                        }
                    } else if result.len() + char.len_utf8() <= max_len {
                        result.push(char);
                    } else {
                        return result;
                    }
                }
                result
            }
            MODIFIER_QUOTE_REGEX => {
                let mut result = String::with_capacity(input.len().min(max_len));
                for char in input.chars() {
                    if [
                        '*', '\\', '?', '.', '[', ']', '(', ')', '+', '{', '}', '|', '^', '=', ':',
                        '$',
                    ]
                    .contains(&char)
                    {
                        if result.len() + char.len_utf8() < max_len {
                            result.push('\\');
                            result.push(char);
                        } else {
                            return result;
                        }
                    } else if result.len() + char.len_utf8() <= max_len {
                        result.push(char);
                    } else {
                        return result;
                    }
                }
                result
            }
            MODIFIER_LENGTH => input.chars().count().to_string(),
            MODIFIER_ENCODE_URL => {
                let mut buf = [0; 4];
                let mut result = String::with_capacity(input.len().min(max_len));

                for char in input.chars() {
                    if char.is_ascii_alphanumeric() || ['-', '.', '_', '~'].contains(&char) {
                        if result.len() < max_len {
                            result.push(char);
                        } else {
                            return result;
                        }
                    } else if result.len() + (char.len_utf8() * 3) <= max_len {
                        for byte in char.encode_utf8(&mut buf).as_bytes().iter() {
                            write!(result, "%{byte:02x}").ok();
                        }
                    } else {
                        return result;
                    }
                }
                result
            }
            _ => input.to_string(),
        }
    }
}

fn replace_capped(input: &str, find: &str, replace: &str, max_len: usize) -> String {
    let mut result = String::with_capacity(input.len().min(max_len));
    let mut parts = input.split(find);
    if let Some(first) = parts.next()
        && push_capped(&mut result, first, max_len)
    {
        for part in parts {
            if !push_capped(&mut result, replace, max_len)
                || !push_capped(&mut result, part, max_len)
            {
                break;
            }
        }
    }
    result
}

fn push_capped(result: &mut String, value: &str, max_len: usize) -> bool {
    let available = max_len.saturating_sub(result.len());
    if value.len() <= available {
        result.push_str(value);
        true
    } else {
        result.push_str(
            value
                .get(..value.floor_char_boundary(available))
                .unwrap_or_default(),
        );
        false
    }
}

fn case_mapping_prefix(input: &str, max_len: usize) -> &str {
    input
        .get(..input.floor_char_boundary(max_len.saturating_mul(char::MAX_LEN_UTF8)))
        .unwrap_or(input)
}
