/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use self::error::ContactRejection;
use common::{DavName, GroupwareResources, NO_ID};
use store::ahash::AHashMap;

pub mod copy;
mod error;
pub mod get;
pub mod parse;
pub mod query;
pub mod set;

#[derive(Default)]
pub struct CreatedUids(AHashMap<String, Vec<u32>>);

impl CreatedUids {
    pub fn record(&mut self, address_books: &[DavName], uid: Option<&str>) {
        let Some(uid) = uid else {
            return;
        };
        let address_book_ids = address_books.iter().map(|name| name.parent_id);
        match self.0.get_mut(uid) {
            Some(ids) => ids.extend(address_book_ids),
            None => {
                self.0.insert(uid.to_string(), address_book_ids.collect());
            }
        }
    }

    pub(super) fn assert_unique(
        &self,
        resources: &GroupwareResources,
        address_books: &[DavName],
        uid: &str,
    ) -> Result<(), ContactRejection> {
        let hits = resources.uid_matches(uid);
        if !hits.is_empty()
            && let Some(document_id) = resources
                .paths
                .iter()
                .filter(|(_, path)| {
                    path.parent_id != NO_ID
                        && address_books
                            .iter()
                            .any(|name| name.parent_id == path.parent_id)
                })
                .map(|(_, path)| path.document_id)
                .find(|document_id| hits.contains(*document_id))
        {
            return Err(ContactRejection::DuplicateUid {
                uid: uid.to_string(),
                document_id,
            });
        }

        match self.address_book_with(address_books, uid) {
            Some(address_book_id) => Err(ContactRejection::CreatedUid {
                uid: uid.to_string(),
                address_book_id,
            }),
            None => Ok(()),
        }
    }

    fn address_book_with(&self, addressbook_ids: &[DavName], uid: &str) -> Option<u32> {
        self.0.get(uid)?.iter().copied().find(|address_book_id| {
            addressbook_ids
                .iter()
                .any(|name| name.parent_id == *address_book_id)
        })
    }
}
