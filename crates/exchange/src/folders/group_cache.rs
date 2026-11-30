/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::tree::FolderTree;
use common::MailboxCache;
use std::sync::Arc;
use types::special_use::SpecialUse;

const SHAPE_WEIGHT: usize = size_of::<MailboxShape>();

pub(super) struct GroupTree {
    pub(super) tree: Arc<FolderTree>,
    mailboxes: Arc<[MailboxShape]>,
}

struct MailboxShape {
    document_id: u32,
    parent_id: u32,
    role: SpecialUse,
    name: Arc<str>,
}

impl MailboxShape {
    fn matches(&self, mailbox: &MailboxCache) -> bool {
        self.document_id == mailbox.document_id
            && self.parent_id == mailbox.parent_id
            && self.role == mailbox.role
            && self.name == mailbox.name
    }
}

impl GroupTree {
    pub(super) fn new(tree: Arc<FolderTree>, mailboxes: &[MailboxCache]) -> Self {
        GroupTree {
            tree,
            mailboxes: mailboxes
                .iter()
                .map(|mailbox| MailboxShape {
                    document_id: mailbox.document_id,
                    parent_id: mailbox.parent_id,
                    role: mailbox.role,
                    name: mailbox.name.clone(),
                })
                .collect(),
        }
    }

    pub(super) fn same_mailboxes(&self, mailboxes: &[MailboxCache]) -> bool {
        self.mailboxes.len() == mailboxes.len()
            && self
                .mailboxes
                .iter()
                .zip(mailboxes)
                .all(|(shape, mailbox)| shape.matches(mailbox))
    }

    pub(super) fn with_mail_version(&self, mail: u64) -> Self {
        GroupTree {
            tree: Arc::new(self.tree.with_mail_version(mail)),
            mailboxes: self.mailboxes.clone(),
        }
    }

    pub(super) fn size(&self) -> u64 {
        self.tree.size() + (self.mailboxes.len() * SHAPE_WEIGHT) as u64
    }
}

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../../stalwart-tests/unit/exchange/src/folders/group_cache/tests.rs"]
mod tests;
