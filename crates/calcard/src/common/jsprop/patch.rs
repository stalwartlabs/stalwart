/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::common::jsprop::ordered::MEMBER_SCAN_LIMIT;
use ahash::{AHashMap, RandomState};
use jmap_tools::{Element, JsonPointerItem, Key, Property, Value};
use smallvec::SmallVec;

#[derive(Debug, Default)]
pub(crate) struct PatchIndex {
    keys: Option<Box<KeyPositions>>,
    removed: Vec<usize>,
    children: AHashMap<usize, PatchIndex>,
}

#[derive(Debug, Default)]
struct KeyPositions {
    state: RandomState,
    positions: AHashMap<u64, SmallVec<usize, 1>>,
    indexed: usize,
}

impl PatchIndex {
    pub(crate) fn position<P: Property, V>(
        &mut self,
        entries: &[(Key<'_, P>, V)],
        item: &JsonPointerItem<P>,
    ) -> Option<usize> {
        match item {
            JsonPointerItem::Key(key) => self.key_position(entries, key),
            JsonPointerItem::Number(number) => {
                self.key_position(entries, &Key::Owned(number.to_string()))
            }
            JsonPointerItem::Root | JsonPointerItem::Wildcard | JsonPointerItem::Invalid(_) => None,
        }
    }

    pub(crate) fn key_position<P: Property, V>(
        &mut self,
        entries: &[(Key<'_, P>, V)],
        key: &Key<'_, P>,
    ) -> Option<usize> {
        if self.keys.is_none() && entries.len() <= MEMBER_SCAN_LIMIT {
            return entries
                .iter()
                .enumerate()
                .find(|(position, (item, _))| item == key && !self.removed.contains(position))
                .map(|(position, _)| position);
        }
        let removed_unindexed = match &self.keys {
            Some(_) => &[][..],
            None => &self.removed[..],
        };
        let keys = self.keys.get_or_insert_default();
        for (position, (item, _)) in entries.iter().enumerate().skip(keys.indexed) {
            if !removed_unindexed.contains(&position) {
                keys.positions
                    .entry(keys.state.hash_one(item))
                    .or_default()
                    .push(position);
            }
        }
        keys.indexed = entries.len();
        keys.positions
            .get(&keys.state.hash_one(key))?
            .iter()
            .copied()
            .find(|position| entries.get(*position).is_some_and(|(item, _)| item == key))
    }

    pub(crate) fn child(&mut self, position: usize) -> &mut PatchIndex {
        self.children.entry(position).or_default()
    }

    pub(crate) fn step(&mut self, position: usize, is_last: bool) -> Option<&mut PatchIndex> {
        if is_last {
            self.children.remove(&position);
            None
        } else {
            Some(self.child(position))
        }
    }

    pub(crate) fn replace<P: Property, E: Element<Property = P>>(
        &mut self,
        position: usize,
        current: &mut Value<'static, P, E>,
        value: Value<'static, P, E>,
    ) {
        *current = value;
        self.children.remove(&position);
    }

    pub(crate) fn remove<P: Property, E: Element<Property = P>>(
        &mut self,
        entries: &mut [(Key<'static, P>, Value<'static, P, E>)],
        position: usize,
    ) {
        if let Some((key, value)) = entries.get_mut(position) {
            if let Some(keys) = &mut self.keys
                && let Some(positions) = keys.positions.get_mut(&keys.state.hash_one(&*key))
            {
                positions.retain(|item| *item != position);
            }
            self.replace(position, value, Value::Null);
            self.removed.push(position);
        }
    }

    pub(crate) fn apply_removals<P: Property, E: Element<Property = P>>(
        mut self,
        value: &mut Value<'static, P, E>,
    ) {
        match value {
            Value::Object(obj) => {
                let entries = obj.as_mut_vec();
                for (position, child) in self.children {
                    if let Some((_, item)) = entries.get_mut(position) {
                        child.apply_removals(item);
                    }
                }
                if !self.removed.is_empty() {
                    self.removed.sort_unstable();
                    let mut removed = self.removed.into_iter().peekable();
                    let mut positions = 0..;
                    entries.retain(|_| {
                        let position = positions.next();
                        removed.next_if(|item| Some(*item) == position).is_none()
                    });
                }
            }
            Value::Array(items) => {
                for (position, child) in self.children {
                    if let Some(item) = items.get_mut(position) {
                        child.apply_removals(item);
                    }
                }
            }
            _ => {}
        }
    }
}

pub(crate) trait PointerItemExt<P: Property> {
    fn member_key(&self) -> Option<Key<'static, P>>;
}

impl<P: Property> PointerItemExt<P> for JsonPointerItem<P> {
    fn member_key(&self) -> Option<Key<'static, P>> {
        match self {
            JsonPointerItem::Key(key) => Some(key.clone()),
            JsonPointerItem::Number(number) => Some(Key::Owned(number.to_string())),
            JsonPointerItem::Root | JsonPointerItem::Wildcard | JsonPointerItem::Invalid(_) => None,
        }
    }
}

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../../../stalwart-tests/unit/calcard/src/common/jsprop/patch/tests.rs"]
mod tests;
