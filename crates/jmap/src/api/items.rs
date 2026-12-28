/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use common::{GroupwareResourceRef, GroupwareResources};
use store::{ahash::AHashMap, roaring::RoaringBitmap, search::SearchComparator};

const ITEM_LOOKUP_RATIO: u64 = 16;

pub(crate) trait MatchedItems {
    fn matching(&self, predicate: impl Fn(&GroupwareResourceRef<'_>) -> bool) -> RoaringBitmap;

    fn matched_items(&self, results: &RoaringBitmap) -> Vec<GroupwareResourceRef<'_>>;
}

impl MatchedItems for GroupwareResources {
    fn matching(&self, predicate: impl Fn(&GroupwareResourceRef<'_>) -> bool) -> RoaringBitmap {
        self.resources
            .iter()
            .filter(|resource| predicate(resource))
            .map(|resource| resource.document_id())
            .collect()
    }

    fn matched_items(&self, results: &RoaringBitmap) -> Vec<GroupwareResourceRef<'_>> {
        let mut items = Vec::with_capacity(results.len() as usize);
        if results.len().saturating_mul(ITEM_LOOKUP_RATIO) < self.resources.len() as u64 {
            items.extend(
                results
                    .iter()
                    .filter_map(|document_id| self.item_by_id(document_id)),
            );
        } else {
            let mut ids = results.iter().peekable();
            for resource in self.resources.iter_run(false) {
                let document_id = resource.document_id();
                while ids.next_if(|id| *id < document_id).is_some() {}
                if ids.next_if_eq(&document_id).is_some() && !resource.is_container() {
                    items.push(resource);
                }
                if ids.peek().is_none() {
                    break;
                }
            }
        }
        items
    }
}

pub(crate) trait RankItems<'x> {
    fn rank_by<K: Ord>(
        &self,
        key: impl Fn(&GroupwareResourceRef<'x>) -> Option<K>,
        is_ascending: bool,
    ) -> SearchComparator;
}

impl<'x> RankItems<'x> for [GroupwareResourceRef<'x>] {
    fn rank_by<K: Ord>(
        &self,
        key: impl Fn(&GroupwareResourceRef<'x>) -> Option<K>,
        is_ascending: bool,
    ) -> SearchComparator {
        let mut keys = self
            .iter()
            .filter_map(|item| key(item).map(|key| (key, item.document_id())))
            .collect::<Vec<_>>();
        keys.sort_unstable_by(|(a, _), (b, _)| a.cmp(b));
        let mut ranks = AHashMap::with_capacity(keys.len());
        let mut rank = 0u32;
        let mut previous = None;
        for (key, document_id) in &keys {
            if previous.is_some_and(|previous| previous != key) {
                rank += 1;
            }
            previous = Some(key);
            ranks.insert(*document_id, rank);
        }
        SearchComparator::sorted_set(ranks, is_ascending)
    }
}
