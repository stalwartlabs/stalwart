/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use ahash::{AHashMap, RandomState};
use std::{borrow::Borrow, hash::Hash, vec::IntoIter};

pub(crate) const INDEX_THRESHOLD: usize = 16;
pub(crate) const MEMBER_SCAN_LIMIT: usize = 64;

#[derive(Debug)]
pub(crate) struct OrderedMap<K, V> {
    entries: Vec<(K, V)>,
    index: Option<Box<HashIndex>>,
}

#[derive(Debug, Default)]
pub(crate) struct PositionIndex {
    index: Option<HashIndex>,
    indexed: usize,
}

#[derive(Debug)]
pub(crate) struct PositionIndexes<P>(Option<Box<AHashMap<P, PositionIndex>>>);

#[derive(Debug)]
struct HashIndex {
    state: RandomState,
    positions: AHashMap<u64, usize>,
}

impl<K, V> Default for OrderedMap<K, V> {
    fn default() -> Self {
        Self {
            entries: Vec::new(),
            index: None,
        }
    }
}

impl<K: Hash + Eq, V> OrderedMap<K, V> {
    pub(crate) fn len(&self) -> usize {
        self.entries.len()
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub(crate) fn iter(&self) -> impl Iterator<Item = (&K, &V)> {
        self.entries.iter().map(|(key, value)| (key, value))
    }

    pub(crate) fn contains_key<Q>(&self, key: &Q) -> bool
    where
        K: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        self.position(key).is_some()
    }

    pub(crate) fn get<Q>(&self, key: &Q) -> Option<&V>
    where
        K: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        let position = self.position(key)?;
        self.entries.get(position).map(|(_, value)| value)
    }

    pub(crate) fn get_mut<Q>(&mut self, key: &Q) -> Option<&mut V>
    where
        K: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        let position = self.position(key)?;
        self.entries.get_mut(position).map(|(_, value)| value)
    }

    pub(crate) fn push(&mut self, key: K, value: V) {
        if let Some(index) = &mut self.index {
            index.insert(&key, self.entries.len());
        }
        self.entries.push((key, value));
        if self.index.is_none() {
            self.index = HashIndex::build(&self.entries);
        }
    }

    pub(crate) fn insert(&mut self, key: K, value: V) {
        match self.get_mut(&key) {
            Some(existing) => *existing = value,
            None => self.push(key, value),
        }
    }

    pub(crate) fn insert_if_absent(&mut self, key: K, value: V) {
        if !self.contains_key(&key) {
            self.push(key, value);
        }
    }

    pub(crate) fn upsert(
        &mut self,
        key: K,
        value: impl FnOnce() -> V,
        update: impl FnOnce(&mut V),
    ) {
        match self.get_mut(&key) {
            Some(existing) => update(existing),
            None => {
                let mut value = value();
                update(&mut value);
                self.push(key, value);
            }
        }
    }

    pub(crate) fn retain(&mut self, mut keep: impl FnMut(&K, &mut V) -> bool) {
        let len = self.entries.len();
        self.entries.retain_mut(|(key, value)| keep(key, value));
        if self.entries.len() != len {
            self.index = HashIndex::build(&self.entries);
        }
    }

    fn position<Q>(&self, key: &Q) -> Option<usize>
    where
        K: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        let Some(index) = &self.index else {
            return self.scan(key);
        };
        let position = index.get(key)?;
        match self.entries.get(position) {
            Some((item, _)) if item.borrow() == key => Some(position),
            _ => self.scan(key),
        }
    }

    fn scan<Q>(&self, key: &Q) -> Option<usize>
    where
        K: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        self.entries
            .iter()
            .position(|(item, _)| item.borrow() == key)
    }
}

impl<K, V> IntoIterator for OrderedMap<K, V> {
    type Item = (K, V);
    type IntoIter = IntoIter<(K, V)>;

    fn into_iter(self) -> Self::IntoIter {
        self.entries.into_iter()
    }
}

impl PositionIndex {
    pub(crate) fn position<K: Hash + Eq, V>(
        &mut self,
        entries: &[(K, V)],
        key: &K,
    ) -> Option<usize> {
        self.position_by(entries, key, |(item, _)| item)
    }

    pub(crate) fn position_by<'e, T, Q: Hash + Eq>(
        &mut self,
        entries: &'e [T],
        query: Q,
        key: impl Fn(&'e T) -> Q,
    ) -> Option<usize> {
        let scan = || entries.iter().position(|item| key(item) == query);
        if entries.len() <= MEMBER_SCAN_LIMIT {
            return scan();
        }
        if entries.len() < self.indexed {
            *self = Self::default();
        }
        let index = self
            .index
            .get_or_insert_with(|| HashIndex::with_capacity(entries.len()));
        for (position, item) in entries.iter().enumerate().skip(self.indexed) {
            index.insert(&key(item), position);
        }
        self.indexed = entries.len();

        let position = index.get(&query)?;
        match entries.get(position) {
            Some(item) if key(item) == query => Some(position),
            _ => scan(),
        }
    }

    pub(crate) fn upsert<K: Hash + Eq, V>(&mut self, entries: &mut Vec<(K, V)>, key: K, value: V) {
        let position = self.position(entries, &key);
        upsert_at(entries, position, key, value);
    }
}

fn upsert_at<K, V>(entries: &mut Vec<(K, V)>, position: Option<usize>, key: K, value: V) {
    match position.and_then(|position| entries.get_mut(position)) {
        Some((_, current)) => *current = value,
        None => entries.push((key, value)),
    }
}

impl<P> Default for PositionIndexes<P> {
    fn default() -> Self {
        Self(None)
    }
}

impl<P: Hash + Eq> PositionIndexes<P> {
    #[inline]
    pub(crate) fn position<K: Hash + Eq, V>(
        &mut self,
        path: P,
        entries: &[(K, V)],
        key: &K,
    ) -> Option<usize> {
        self.position_by(path, entries, key, |(item, _)| item)
    }

    #[inline]
    pub(crate) fn position_by<'e, T, Q: Hash + Eq>(
        &mut self,
        path: P,
        entries: &'e [T],
        query: Q,
        key: impl Fn(&'e T) -> Q,
    ) -> Option<usize> {
        if entries.len() <= MEMBER_SCAN_LIMIT {
            entries.iter().position(|item| key(item) == query)
        } else {
            self.indexed_position(path, entries, query, key)
        }
    }

    #[cold]
    #[inline(never)]
    pub(crate) fn upsert<K: Hash + Eq, V>(
        &mut self,
        path: P,
        entries: &mut Vec<(K, V)>,
        key: K,
        value: V,
    ) {
        let position = self.position(path, entries, &key);
        upsert_at(entries, position, key, value);
    }

    #[cold]
    #[inline(never)]
    fn indexed_position<'e, T, Q: Hash + Eq>(
        &mut self,
        path: P,
        entries: &'e [T],
        query: Q,
        key: impl Fn(&'e T) -> Q,
    ) -> Option<usize> {
        self.0
            .get_or_insert_default()
            .entry(path)
            .or_default()
            .position_by(entries, query, key)
    }
}

impl HashIndex {
    fn with_capacity(capacity: usize) -> Self {
        HashIndex {
            state: RandomState::new(),
            positions: AHashMap::with_capacity(capacity),
        }
    }

    #[inline]
    fn build<K: Hash, V>(entries: &[(K, V)]) -> Option<Box<Self>> {
        (entries.len() > INDEX_THRESHOLD).then(|| Self::index(entries))
    }

    #[cold]
    #[inline(never)]
    fn index<K: Hash, V>(entries: &[(K, V)]) -> Box<Self> {
        let mut index = Box::new(Self::with_capacity(entries.len()));
        for (position, (key, _)) in entries.iter().enumerate() {
            index.insert(key, position);
        }
        index
    }

    fn insert<Q: Hash + ?Sized>(&mut self, key: &Q, position: usize) {
        self.positions
            .entry(self.state.hash_one(key))
            .or_insert(position);
    }

    fn get<Q: Hash + ?Sized>(&self, key: &Q) -> Option<usize> {
        self.positions.get(&self.state.hash_one(key)).copied()
    }
}

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../../../stalwart-tests/unit/calcard/src/common/jsprop/ordered/tests.rs"]
mod tests;
