/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use store::write::BatchBuilder;
use types::collection::VanishedCollection;

pub(crate) struct VanishedLog<'x, F> {
    batch: &'x mut BatchBuilder,
    collection: VanishedCollection,
    log_change: F,
}

impl<'x, F> VanishedLog<'x, F>
where
    F: Fn(&mut BatchBuilder),
{
    pub fn new(
        account_id: u32,
        collection: VanishedCollection,
        batch: &'x mut BatchBuilder,
        log_change: F,
    ) -> Self {
        batch.with_account_id(account_id);
        VanishedLog {
            batch,
            collection,
            log_change,
        }
    }

    pub fn push(&mut self, href: String) {
        if self.batch.is_large_batch() {
            self.batch.add_commit_point();
        }
        if !self.batch.has_logged_changes() {
            (self.log_change)(self.batch);
        }
        self.batch.log_vanished_item(self.collection, href);
    }
}

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../../stalwart-tests/unit/dav/src/common/vanished/tests.rs"]
mod tests;
