/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::ResourceState;
use crate::common::lock::{ArchivedLockData, LockData};
use common::Server;
use store::write::{Archive, ArchiveBytes};
use trc::AddContext;
use types::collection::Collection;

#[derive(Default)]
pub(crate) struct LockCaches<'x> {
    caches: Vec<LockCache<'x>>,
}

struct LockCache<'x> {
    account_id: u32,
    collection: Collection,
    locks: LockArchive<'x>,
}

enum LockArchive<'x> {
    Unarchived(&'x ArchivedLockData),
    Archived(Archive<ArchiveBytes>),
    Absent,
}

impl<'x> LockCaches<'x> {
    pub fn shared(
        account_id: u32,
        collection: Collection,
        locks: Option<&'x ArchivedLockData>,
    ) -> Self {
        LockCaches {
            caches: vec![LockCache {
                account_id,
                collection: collection.main_collection(),
                locks: locks.map_or(LockArchive::Absent, LockArchive::Unarchived),
            }],
        }
    }

    pub async fn of(
        &mut self,
        server: &Server,
        state: &ResourceState<'_>,
    ) -> trc::Result<Option<&ArchivedLockData>> {
        let collection = state.collection.main_collection();
        let pos = match self.caches.iter().position(|cache| {
            cache.account_id == state.account_id && cache.collection == collection
        }) {
            Some(pos) => pos,
            None => {
                let locks = server
                    .in_memory_store()
                    .key_get::<Archive<ArchiveBytes>>(state.lock_key().as_slice())
                    .await
                    .caused_by(trc::location!())?
                    .map_or(LockArchive::Absent, LockArchive::Archived);
                self.caches.push(LockCache {
                    account_id: state.account_id,
                    collection,
                    locks,
                });
                self.caches.len() - 1
            }
        };

        match self.caches.get(pos).map(|cache| &cache.locks) {
            Some(LockArchive::Unarchived(locks)) => Ok(Some(locks)),
            Some(LockArchive::Archived(archive)) => archive
                .unarchive::<LockData>()
                .caused_by(trc::location!())
                .map(Some),
            Some(LockArchive::Absent) | None => Ok(None),
        }
    }
}
