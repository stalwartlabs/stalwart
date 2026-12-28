/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use ahash::{AHashMap, AHashSet};
use sieve::{Context, runtime::Variable};
use smallvec::SmallVec;

const MAX_PRESIZE: usize = 2048;
const LINEAR_DEDUP_MAX: usize = 16;

pub fn fn_count<'x>(_: &Context<'x>, v: &[Variable<'x>]) -> Variable<'x> {
    match &v[0] {
        Variable::Array(a) => a.len(),
        v => {
            if !v.is_empty() {
                1
            } else {
                0
            }
        }
    }
    .into()
}

pub fn fn_sort<'x>(_: &Context<'x>, v: &[Variable<'x>]) -> Variable<'x> {
    let is_asc = v[1].to_bool();
    let mut arr = v[0].to_array().into_owned();
    if is_asc {
        arr.sort_unstable();
    } else {
        arr.sort_unstable_by(|a, b| b.cmp(a));
    }
    Variable::Array(arr.into())
}

pub fn fn_dedup<'x>(_: &Context<'x>, v: &[Variable<'x>]) -> Variable<'x> {
    let arr = v[0].to_array();
    let capacity = arr.len().min(MAX_PRESIZE);
    let mut result = Vec::with_capacity(capacity);

    if arr.len() <= LINEAR_DEDUP_MAX {
        let mut seen: SmallVec<DedupKey<'_>, LINEAR_DEDUP_MAX> = SmallVec::new();
        for item in arr.iter() {
            let key = DedupKey::from(item);
            if !seen.contains(&key) {
                seen.push(key);
                result.push(item.clone());
            }
        }
    } else {
        let mut seen = AHashSet::with_capacity(capacity);
        for item in arr.iter() {
            if seen.insert(DedupKey::from(item)) {
                result.push(item.clone());
            }
        }
    }

    result.into()
}

#[derive(PartialEq, Eq, Hash)]
enum DedupKey<'a> {
    Text(&'a str),
    Integer(i64),
    Float(u64),
    Array(&'a [Variable<'a>]),
}

impl<'a> From<&'a Variable<'a>> for DedupKey<'a> {
    fn from(value: &'a Variable<'a>) -> Self {
        match value {
            Variable::String(text) => DedupKey::Text(text),
            Variable::Integer(number) => DedupKey::Integer(*number),
            Variable::Float(number) => DedupKey::Float(number.to_bits()),
            Variable::Array(items) => DedupKey::Array(items),
        }
    }
}

pub fn fn_cosine_similarity<'x>(_: &Context<'x>, v: &[Variable<'x>]) -> Variable<'x> {
    let mut word_freq: AHashMap<Variable, [u32; 2]> = AHashMap::with_capacity(
        v.iter()
            .map(|var| match var {
                Variable::Array(l) => l.len(),
                _ => 0,
            })
            .max()
            .unwrap_or_default()
            .min(MAX_PRESIZE),
    );

    for (idx, var) in v.iter().enumerate() {
        match var {
            Variable::Array(l) => {
                for item in l.iter() {
                    word_freq.entry(item.clone()).or_insert([0, 0])[idx] += 1;
                }
            }
            _ => {
                for char in var.to_string().chars() {
                    word_freq.entry(char.to_string().into()).or_insert([0, 0])[idx] += 1;
                }
            }
        }
    }

    let mut dot_product = 0;
    let mut magnitude_a = 0;
    let mut magnitude_b = 0;

    for count in word_freq.values() {
        let [count_a, count_b] = count.map(u64::from);
        dot_product += count_a * count_b;
        magnitude_a += count_a * count_a;
        magnitude_b += count_b * count_b;
    }

    if magnitude_a != 0 && magnitude_b != 0 {
        dot_product as f64 / (magnitude_a as f64).sqrt() / (magnitude_b as f64).sqrt()
    } else {
        0.0
    }
    .into()
}

pub fn cosine_similarity(a: &[&str], b: &[&str]) -> f64 {
    let mut word_freq: AHashMap<&str, [u32; 2]> =
        AHashMap::with_capacity(a.len().max(b.len()).min(MAX_PRESIZE));

    for (idx, items) in [a, b].into_iter().enumerate() {
        for item in items {
            word_freq.entry(item).or_insert([0, 0])[idx] += 1;
        }
    }

    let mut dot_product = 0;
    let mut magnitude_a = 0;
    let mut magnitude_b = 0;

    for count in word_freq.values() {
        let [count_a, count_b] = count.map(u64::from);
        dot_product += count_a * count_b;
        magnitude_a += count_a * count_a;
        magnitude_b += count_b * count_b;
    }

    if magnitude_a != 0 && magnitude_b != 0 {
        dot_product as f64 / (magnitude_a as f64).sqrt() / (magnitude_b as f64).sqrt()
    } else {
        0.0
    }
}

pub fn fn_jaccard_similarity<'x>(_: &Context<'x>, v: &[Variable<'x>]) -> Variable<'x> {
    let mut word_freq = [AHashSet::new(), AHashSet::new()];

    for (idx, var) in v.iter().enumerate() {
        match var {
            Variable::Array(l) => {
                for item in l.iter() {
                    word_freq[idx].insert(item.clone());
                }
            }
            _ => {
                for char in var.to_string().chars() {
                    word_freq[idx].insert(char.to_string().into());
                }
            }
        }
    }

    let intersection_size = word_freq[0].intersection(&word_freq[1]).count();
    let union_size = word_freq[0].union(&word_freq[1]).count();

    if union_size != 0 {
        intersection_size as f64 / union_size as f64
    } else {
        0.0
    }
    .into()
}

pub fn fn_is_intersect<'x>(_: &Context<'x>, v: &[Variable<'x>]) -> Variable<'x> {
    match (&v[0], &v[1]) {
        (Variable::Array(a), Variable::Array(b)) => arrays_intersect(a, b),
        (Variable::Array(a), item) | (item, Variable::Array(a)) => a.contains(item),
        _ => false,
    }
    .into()
}

fn arrays_intersect<'x>(a: &[Variable<'x>], b: &[Variable<'x>]) -> bool {
    let (probe, scan) = if a.len() <= b.len() { (a, b) } else { (b, a) };
    if probe.len() <= LINEAR_DEDUP_MAX
        && probe
            .iter()
            .chain(scan)
            .all(|item| matches!(item, Variable::String(_)))
    {
        scan.iter().any(|item| probe.contains(item))
    } else {
        let probe = IntersectProbe::new(probe);
        scan.iter().any(|item| probe.contains(item))
    }
}

#[derive(Default)]
struct IntersectProbe<'a, 'x> {
    texts: AHashSet<&'a str>,
    numbers: NumberSet,
    parsed_texts: NumberSet,
    arrays: Vec<&'a Variable<'x>>,
}

impl<'a, 'x> IntersectProbe<'a, 'x> {
    fn new(items: &'a [Variable<'x>]) -> Self {
        let mut probe = IntersectProbe::default();
        probe.texts.reserve(items.len().min(MAX_PRESIZE));
        for item in items {
            match item {
                Variable::String(text) => {
                    probe.texts.insert(text.as_ref());
                    probe.parsed_texts.insert(&item.parse_number());
                }
                Variable::Integer(_) | Variable::Float(_) => probe.numbers.insert(item),
                Variable::Array(_) => probe.arrays.push(item),
            }
        }
        probe
    }

    fn contains(&self, item: &Variable<'x>) -> bool {
        match item {
            Variable::String(text) => {
                self.texts.contains(text.as_ref())
                    || (!self.numbers.is_empty() && self.numbers.contains(&item.parse_number()))
            }
            Variable::Integer(_) | Variable::Float(_) => {
                self.numbers.contains(item) || self.parsed_texts.contains(item)
            }
            Variable::Array(_) => self.arrays.contains(&item),
        }
    }
}

#[derive(Default)]
struct NumberSet {
    integers: AHashSet<i64>,
    floats: AHashSet<u64>,
    integers_as_floats: AHashSet<u64>,
}

impl NumberSet {
    fn insert(&mut self, number: &Variable<'_>) {
        match number {
            Variable::Integer(integer) => {
                self.integers.insert(*integer);
                if let Some(key) = float_key(*integer as f64) {
                    self.integers_as_floats.insert(key);
                }
            }
            Variable::Float(float) => {
                if let Some(key) = float_key(*float) {
                    self.floats.insert(key);
                }
            }
            Variable::String(_) | Variable::Array(_) => (),
        }
    }

    fn contains(&self, number: &Variable<'_>) -> bool {
        match number {
            Variable::Integer(integer) => {
                self.integers.contains(integer)
                    || float_key(*integer as f64).is_some_and(|key| self.floats.contains(&key))
            }
            Variable::Float(float) => float_key(*float).is_some_and(|key| {
                self.floats.contains(&key) || self.integers_as_floats.contains(&key)
            }),
            Variable::String(_) | Variable::Array(_) => false,
        }
    }

    fn is_empty(&self) -> bool {
        self.integers.is_empty() && self.floats.is_empty()
    }
}

fn float_key(float: f64) -> Option<u64> {
    if float.is_nan() {
        None
    } else if float == 0.0 {
        Some(0)
    } else {
        Some(float.to_bits())
    }
}

pub fn fn_winnow<'x>(_: &Context<'x>, v: &[Variable<'x>]) -> Variable<'x> {
    match &v[0] {
        Variable::Array(a) => a
            .iter()
            .filter(|i| !i.is_empty())
            .cloned()
            .collect::<Vec<_>>()
            .into(),
        v => v.clone(),
    }
}

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../../../stalwart-tests/unit/common/src/scripts/functions/array/tests.rs"]
mod tests;
