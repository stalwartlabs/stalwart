/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use sieve::{Envelope, runtime::Variable};
use std::{borrow::Cow, mem};
use store::Value;
use unicode_security::mixed_script::AugmentedScriptSet;

use crate::IntoString;

pub mod functions;
pub mod plugins;

const ASCII_SCAN_CHUNK: usize = 64;
const SEEN_CHARS: usize = 512;
const MAX_SHORT_TEXT: usize = 256;

#[derive(Debug, serde::Serialize)]
#[serde(tag = "action")]
#[serde(rename_all = "camelCase")]
pub enum ScriptModification {
    SetEnvelope { name: Envelope, value: String },
    AddHeader { name: String, value: String },
}

pub fn into_sieve_value(value: Value<'_>) -> Variable<'_> {
    match value {
        Value::Integer(v) => Variable::Integer(v),
        Value::Bool(v) => Variable::Integer(i64::from(v)),
        Value::Float(v) => Variable::Float(v),
        Value::Text(v) => Variable::String(v),
        Value::Blob(v) => Variable::String(v.into_owned().into_string().into()),
        Value::Null => Variable::default(),
    }
}

pub fn into_store_value(value: Variable<'_>) -> Value<'static> {
    match value {
        Variable::String(v) => Value::Text(v.into_owned().into()),
        Variable::Integer(v) => Value::Integer(v),
        Variable::Float(v) => Value::Float(v),
        v => Value::Text(v.to_string().into_owned().into()),
    }
}

pub fn to_store_value<'x>(value: &'x Variable<'_>) -> Value<'x> {
    match value {
        Variable::String(v) => Value::Text(Cow::Borrowed(v.as_ref())),
        Variable::Integer(v) => Value::Integer(*v),
        Variable::Float(v) => Value::Float(*v),
        v => Value::Text(v.to_string().into_owned().into()),
    }
}

pub trait IsMixedCharset {
    fn is_mixed_charset(&self) -> bool;
}

impl<T: AsRef<str>> IsMixedCharset for T {
    fn is_mixed_charset(&self) -> bool {
        is_mixed_charset(self.as_ref())
    }
}

fn is_mixed_charset(text: &str) -> bool {
    if text.len() <= MAX_SHORT_TEXT {
        return has_mixed_scripts(text.chars().filter(|ch| !ch.is_ascii()));
    }

    let mut seen = ['\0'; SEEN_CHARS];
    has_mixed_scripts(non_ascii_chars(text).filter(|ch| {
        seen.get_mut(*ch as usize % SEEN_CHARS)
            .is_some_and(|slot| mem::replace(slot, *ch) != *ch)
    }))
}

fn has_mixed_scripts(chars: impl Iterator<Item = char>) -> bool {
    let mut set = AugmentedScriptSet::default();
    chars.filter(|ch| ch.is_alphabetic()).any(|ch| {
        set.intersect_with(ch.into());
        set.is_empty()
    })
}

fn non_ascii_chars(text: &str) -> impl Iterator<Item = char> {
    let mut rest = text;
    std::iter::from_fn(move || {
        let mut chars = rest.chars();
        let mut next = chars.next()?;
        if next.is_ascii() {
            let (chunks, _) = rest.as_bytes().as_chunks::<ASCII_SCAN_CHUNK>();
            let ascii_chunks = chunks.iter().take_while(|chunk| chunk.is_ascii()).count();
            chars = rest
                .get(ascii_chunks * ASCII_SCAN_CHUNK..)?
                .trim_start_matches(|ch: char| ch.is_ascii())
                .chars();
            next = chars.next()?;
        }
        rest = chars.as_str();
        Some(next)
    })
}

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../../stalwart-tests/unit/common/src/scripts/tests.rs"]
mod tests;
