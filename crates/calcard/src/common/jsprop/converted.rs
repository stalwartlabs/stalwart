/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use ahash::{AHashMap, RandomState};
use jmap_tools::{Element, Key, Property, Value};
use smallvec::SmallVec;
use std::{
    hash::{BuildHasher, Hash, Hasher},
    ops::Range,
};

const CONVERTED_SCAN_LIMIT: usize = 128;
const SHORT_LIST: usize = 8;
const LOCALIZED_HEAD: usize = 2;

pub(crate) type ConvertedEntry<'x, 'y, P, E> = (Vec<Key<'x, P>>, Value<'y, P, E>);

#[derive(Debug, Default)]
pub(crate) struct ConvertedLookup(Option<Box<ConvertedIndex>>);

#[derive(Debug, Default)]
struct ConvertedIndex {
    state: RandomState,
    scopes: AHashMap<u64, Vec<usize>>,
    positions: AHashMap<u64, SmallVec<usize, 1>>,
    runs: AHashMap<u64, Run>,
    cursors: AHashMap<u64, usize>,
}

#[derive(Debug, Default)]
struct Run {
    start: usize,
    end: usize,
}

pub(crate) struct ConvertedQuery<'q, P: Property> {
    pub(crate) language: Option<&'q str>,
    pub(crate) path: &'q [P],
    pub(crate) id: Option<&'q str>,
    pub(crate) id_position: usize,
    pub(crate) excluded: Option<fn(&P) -> bool>,
}

pub(crate) trait ConvertedKeysExt<P: Property> {
    fn has_property(&self, property: &P) -> bool;
}

impl<P: Property> ConvertedKeysExt<P> for [Key<'_, P>] {
    fn has_property(&self, property: &P) -> bool {
        self.iter()
            .any(|key| matches!(key, Key::Property(item) if item == property))
    }
}

impl ConvertedLookup {
    pub(crate) fn reset(&mut self) {
        self.0 = None;
    }

    #[inline(always)]
    pub(crate) fn candidates<P: Property, E: Element<Property = P>>(
        &mut self,
        entries: &[ConvertedEntry<'_, '_, P, E>],
        localizations: Option<&P>,
        query: &ConvertedQuery<'_, P>,
    ) -> Range<usize> {
        if entries.len() <= CONVERTED_SCAN_LIMIT {
            0..entries.len()
        } else {
            self.find(entries, localizations, query)
                .map_or(0..0, |position| position..position + 1)
        }
    }

    #[cold]
    #[inline(never)]
    fn find<P: Property, E: Element<Property = P>>(
        &mut self,
        entries: &[ConvertedEntry<'_, '_, P, E>],
        localizations: Option<&P>,
        query: &ConvertedQuery<'_, P>,
    ) -> Option<usize> {
        self.0
            .get_or_insert_with(|| Box::new(ConvertedIndex::new(entries, localizations)))
            .find(entries, query)
    }
}

impl ConvertedIndex {
    fn new<P: Property, E: Element<Property = P>>(
        entries: &[ConvertedEntry<'_, '_, P, E>],
        localizations: Option<&P>,
    ) -> Self {
        let mut index = Self {
            positions: AHashMap::with_capacity(entries.len()),
            ..Default::default()
        };
        let unlocalized = index.state.hash_one(None::<&str>);
        for (position, (keys, _)) in entries.iter().enumerate() {
            let scope = match keys.as_slice() {
                [Key::Property(head), rest @ ..] if Some(head) == localizations => {
                    match rest.first() {
                        Some(language) => index.state.hash_one(Some(language.to_string().as_ref())),
                        None => continue,
                    }
                }
                _ => unlocalized,
            };
            index.scopes.entry(scope).or_default().push(position);
            for key in keys {
                let positions = index
                    .positions
                    .entry(scope ^ index.state.hash_one(key))
                    .or_default();
                if positions.last() != Some(&position) {
                    positions.push(position);
                }
            }
        }
        index
    }

    fn find<P: Property, E: Element<Property = P>>(
        &mut self,
        entries: &[ConvertedEntry<'_, '_, P, E>],
        query: &ConvertedQuery<'_, P>,
    ) -> Option<usize> {
        let open_keys = |position: usize| {
            entries
                .get(position)
                .filter(|(_, value)| !matches!(value, Value::Null))
                .map(|(keys, _)| keys.as_slice())
        };
        let (head, rest) = query.path.split_first()?;
        let scope = self.state.hash_one(query.language);
        let head_hash = self.state.hash_one(Key::Property(head.clone()));
        let listed = match (query.id, rest.last()) {
            (Some(id), _) => self.state.hash_one(id),
            (None, Some(last)) => self.state.hash_one(Key::Property(last.clone())),
            (None, None) => head_hash,
        };
        let positions = self.positions.get(&(scope ^ listed))?;
        let members = self.scopes.get(&scope)?;

        let run = self.runs.entry(scope ^ head_hash).or_default();
        let is_head = |member: &usize| open_keys(*member).map(|keys| query.has_head(keys));
        run.start += members
            .iter()
            .skip(run.start)
            .take_while(|member| is_head(member) != Some(true))
            .count();
        run.end = run.end.max(run.start);
        run.end += members
            .iter()
            .skip(run.end)
            .take_while(|member| is_head(member) != Some(false))
            .count();
        let start = *members.get(run.start)?;
        let end = members.get(run.end).copied().unwrap_or(entries.len());

        let first_match = |start: usize| {
            positions
                .get(positions.partition_point(|position| *position < start)..)
                .unwrap_or_default()
                .iter()
                .copied()
                .take_while(|position| *position < end)
                .find(|position| open_keys(*position).is_some_and(|keys| query.matches(keys)))
        };
        if positions.len() <= SHORT_LIST {
            return first_match(start);
        }
        let cursor = self.cursors.entry(query.hash(&self.state)).or_default();
        let found = first_match(start.max(*cursor));
        *cursor = found.unwrap_or(end);
        found
    }
}

impl<P: Property> ConvertedQuery<'_, P> {
    fn members<'k, 'x>(&self, keys: &'k [Key<'x, P>]) -> &'k [Key<'x, P>] {
        let head = if self.language.is_some() {
            LOCALIZED_HEAD
        } else {
            0
        };
        keys.get(head..).unwrap_or_default()
    }

    pub(crate) fn has_head(&self, keys: &[Key<'_, P>]) -> bool {
        matches!(
            (self.members(keys).first(), self.path.first()),
            (Some(Key::Property(key)), Some(head)) if key == head
        )
    }

    pub(crate) fn matches(&self, keys: &[Key<'_, P>]) -> bool {
        let members = self.members(keys);
        let has_path = match self.id {
            Some(id) => members
                .split_at_checked(self.id_position)
                .and_then(|(parents, rest)| {
                    rest.split_first().map(|(key, rest)| (parents, key, rest))
                })
                .is_some_and(|(parents, key, rest)| {
                    *key == id
                        && self.path.iter().all(|property| {
                            parents.has_property(property) || rest.has_property(property)
                        })
                }),
            None => self
                .path
                .iter()
                .all(|property| members.has_property(property)),
        };
        has_path
            && self.excluded.is_none_or(|is_excluded| {
                !matches!(keys.last(), Some(Key::Property(property)) if is_excluded(property))
            })
    }

    fn hash(&self, state: &RandomState) -> u64 {
        let mut hasher = state.build_hasher();
        self.language.hash(&mut hasher);
        self.id.hash(&mut hasher);
        self.id_position.hash(&mut hasher);
        self.excluded.is_some().hash(&mut hasher);
        for property in self.path {
            Key::Property(property.clone()).hash(&mut hasher);
        }
        hasher.finish()
    }
}

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../../../stalwart-tests/unit/calcard/src/common/jsprop/converted/tests.rs"]
mod tests;
