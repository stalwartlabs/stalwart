/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use common::{MailboxCache, MailboxesCache};
use email::cache::mailbox::MailboxCacheAccess;
use jmap_proto::{method::query::Comparator, object::mailbox::MailboxComparator};
use std::cmp::Ordering;
use store::roaring::RoaringBitmap;

enum SortField {
    Name,
    SortOrder,
    ParentId,
}

struct SortKey {
    field: SortField,
    ascending: bool,
}

pub(super) struct MailboxSort {
    keys: Vec<SortKey>,
    as_tree: bool,
}

impl MailboxSort {
    pub fn new(
        comparators: Option<Vec<Comparator<MailboxComparator>>>,
        as_tree: bool,
    ) -> trc::Result<Self> {
        let mut keys = comparators
            .unwrap_or_default()
            .into_iter()
            .map(SortKey::new)
            .collect::<trc::Result<Vec<_>>>()?;
        if keys.is_empty() {
            keys.push(SortKey {
                field: if as_tree {
                    SortField::Name
                } else {
                    SortField::ParentId
                },
                ascending: true,
            });
        }
        Ok(MailboxSort { keys, as_tree })
    }

    pub fn sort(&self, mailboxes: &MailboxesCache, results: &RoaringBitmap) -> Vec<u32> {
        if self.as_tree {
            self.sort_as_tree(mailboxes, results)
        } else {
            self.sort_flat(mailboxes, results)
        }
    }

    fn sort_flat(&self, mailboxes: &MailboxesCache, results: &RoaringBitmap) -> Vec<u32> {
        let mut found = results
            .iter()
            .filter_map(|document_id| mailboxes.mailbox_by_id(&document_id))
            .collect::<Vec<_>>();
        found.sort_unstable_by(|a, b| self.compare(a, b));
        found
            .into_iter()
            .map(|mailbox| mailbox.document_id)
            .collect()
    }

    fn sort_as_tree(&self, mailboxes: &MailboxesCache, results: &RoaringBitmap) -> Vec<u32> {
        let mut siblings = mailboxes.items.iter().collect::<Vec<_>>();
        siblings.sort_unstable_by(|a, b| {
            a.parent_id
                .cmp(&b.parent_id)
                .then_with(|| self.compare(a, b))
        });
        let children_of = |parent_id: u32| {
            let first = siblings.partition_point(|mailbox| mailbox.parent_id < parent_id);
            siblings
                .iter()
                .skip(first)
                .take_while(move |mailbox| mailbox.parent_id == parent_id)
        };

        let mut sorted = Vec::with_capacity(results.len() as usize);
        let mut levels = vec![children_of(u32::MAX)];
        while let Some(level) = levels.last_mut() {
            if let Some(mailbox) = level.next() {
                if results.contains(mailbox.document_id) {
                    sorted.push(mailbox.document_id);
                }
                levels.push(children_of(mailbox.document_id));
            } else {
                levels.pop();
            }
        }

        if (sorted.len() as u64) < results.len() {
            let reached = sorted.iter().copied().collect::<RoaringBitmap>();
            sorted.extend(results - reached);
        }
        sorted
    }

    fn compare(&self, a: &MailboxCache, b: &MailboxCache) -> Ordering {
        self.keys
            .iter()
            .map(|key| key.compare(a, b))
            .find(|ordering| ordering.is_ne())
            .unwrap_or_else(|| a.document_id.cmp(&b.document_id))
    }
}

impl SortKey {
    fn new(comparator: Comparator<MailboxComparator>) -> trc::Result<Self> {
        Ok(SortKey {
            field: match comparator.property {
                MailboxComparator::Name => SortField::Name,
                MailboxComparator::SortOrder => SortField::SortOrder,
                MailboxComparator::ParentId => SortField::ParentId,
                MailboxComparator::_T(other) => {
                    return Err(trc::JmapEvent::UnsupportedSort.into_err().details(other));
                }
            },
            ascending: comparator.is_ascending,
        })
    }

    fn compare(&self, a: &MailboxCache, b: &MailboxCache) -> Ordering {
        let ordering = match self.field {
            SortField::Name => a.name.cmp(&b.name),
            SortField::SortOrder => a.sort_order.cmp(&b.sort_order),
            SortField::ParentId => a.parent_id().cmp(&b.parent_id()),
        };
        if self.ascending {
            ordering
        } else {
            ordering.reverse()
        }
    }
}
