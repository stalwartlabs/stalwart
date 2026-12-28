/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::PropFindItem;
use crate::common::{
    SyncType,
    uri::{SyncCursor, SyncToken},
};
use common::DavResourcePath;

pub(super) struct InitialPaging {
    snapshot: u64,
    after: Option<SyncCursor>,
    boundary: Option<SyncCursor>,
    limit: usize,
}

impl InitialPaging {
    pub fn new(sync_type: &SyncType, highest_change_id: u64, limit: usize) -> Option<Self> {
        let (snapshot, after) = match *sync_type {
            SyncType::Initial => (highest_change_id, None),
            SyncType::Token(SyncToken::InitialPage { snapshot, after }) => (snapshot, Some(after)),
            _ => return None,
        };
        Some(InitialPaging {
            snapshot,
            after,
            boundary: None,
            limit,
        })
    }

    pub fn collect<'x>(
        paging: Option<&mut Self>,
        account_id: u32,
        paths: impl Iterator<Item = DavResourcePath<'x>>,
        to_item: impl FnMut(DavResourcePath<'x>) -> PropFindItem,
    ) -> Vec<PropFindItem> {
        let Some(paging) = paging else {
            return paths.map(to_item).collect();
        };
        let mut paths = paths
            .filter(|path| {
                paging
                    .after
                    .is_none_or(|after| SyncCursor::from_path(account_id, path) > after)
            })
            .collect::<Vec<_>>();
        paging.boundary = select_page(&mut paths, paging.limit, |path| {
            SyncCursor::from_path(account_id, path)
        });
        paths.into_iter().map(to_item).collect()
    }

    pub fn finish(self, items: &mut Vec<PropFindItem>) -> SyncToken {
        items.retain(|item| {
            let cursor = item.sync_cursor();
            self.after.is_none_or(|after| cursor > after)
                && self.boundary.is_none_or(|boundary| cursor <= boundary)
        });
        match select_page(items, self.limit, PropFindItem::sync_cursor).or(self.boundary) {
            Some(after) => SyncToken::InitialPage {
                snapshot: self.snapshot,
                after,
            },
            None => SyncToken::State(self.snapshot),
        }
    }
}

fn select_page<T>(
    items: &mut Vec<T>,
    limit: usize,
    cursor: impl Fn(&T) -> SyncCursor,
) -> Option<SyncCursor> {
    if items.len() <= limit {
        return None;
    }
    let boundary = cursor(items.select_nth_unstable_by_key(limit - 1, &cursor).1);
    items.retain(|item| cursor(item) <= boundary);
    Some(boundary)
}

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../../../stalwart-tests/unit/dav/src/common/propfind/page/tests.rs"]
mod tests;
