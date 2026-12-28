/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

mod guard;
mod request;

use super::uri::Urn;
use crate::{DavError, common::precondition::ResourceState};
use common::KV_LOCK_DAV;
use dav_proto::{
    Depth,
    schema::{
        property::{ActiveLock, LockScope},
        request::LockInfo,
    },
};
use hyper::StatusCode;
use store::{
    U32_LEN,
    write::{ArchiveCompression, Compression, now},
};
use types::{collection::Collection, metadata::DavValueView};
use utils::map::vec_map::VecMap;

pub(crate) use request::LockRequest;

#[derive(Debug, Default, Clone, rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)]
pub(crate) struct LockData {
    locks: VecMap<String, LockItems>,
}

impl ArchiveCompression for LockData {
    const COMPRESSION: Compression = Compression::None;
}

#[derive(Debug, Default, Clone, rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)]
#[repr(transparent)]
pub(crate) struct LockItems(Vec<LockItem>);

#[derive(Debug, Default, Clone, rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)]
pub(crate) struct LockItem {
    lock_id: u64,
    owner: u32,
    expires: u64,
    depth_infinity: bool,
    exclusive: bool,
    owner_dav: Option<Box<[u8]>>,
}

impl LockItem {
    fn new(
        info: &LockInfo,
        owner: u32,
        depth: Depth,
        expires: u64,
        max_owner_size: usize,
    ) -> crate::Result<Self> {
        let owner_dav = match &info.owner {
            Some(value) => {
                let bad_request = |_| DavError::Code(StatusCode::BAD_REQUEST);
                if value.encoded_len().map_err(bad_request)? > max_owner_size {
                    return Err(DavError::Code(StatusCode::PAYLOAD_TOO_LARGE));
                }
                Some(value.encode().map_err(bad_request)?.into_boxed_slice())
            }
            None => None,
        };

        Ok(LockItem {
            lock_id: store::rand::random::<u64>() ^ expires,
            owner,
            expires,
            depth_infinity: depth.locks_members(),
            exclusive: matches!(info.lock_scope, LockScope::Exclusive),
            owner_dav,
        })
    }

    fn to_active_lock(&self, href: String) -> ActiveLock {
        ActiveLock::new(
            href,
            if self.exclusive {
                LockScope::Exclusive
            } else {
                LockScope::Shared
            },
        )
        .with_depth(if self.depth_infinity {
            Depth::Infinity
        } else {
            Depth::Zero
        })
        .with_owner_opt(
            self.owner_dav
                .as_deref()
                .and_then(DavValueView::parse)
                .map(|owner| owner.to_encoded()),
        )
        .with_timeout(self.expires.saturating_sub(now()))
        .with_lock_token(self.urn().to_string())
    }

    fn covers(&self, scope: &str, path: &str) -> bool {
        scope == path || (self.depth_infinity && is_at_or_below(path, scope))
    }

    fn urn(&self) -> Urn {
        Urn::Lock(self.lock_id)
    }
}

impl LockData {
    pub fn key(account_id: u32, collection: Collection) -> Vec<u8> {
        let mut result = Vec::with_capacity(U32_LEN + 2);
        result.push(KV_LOCK_DAV);
        result.extend_from_slice(account_id.to_be_bytes().as_slice());
        result.push(u8::from(collection.main_collection()));
        result
    }

    pub fn active_locks(&self, path: &str, base_uri: &str) -> Vec<ActiveLock> {
        let now = now();

        lock_scopes(path)
            .filter_map(|scope| self.locks.get(scope).map(|locks| (scope, locks)))
            .flat_map(|(scope, locks)| {
                locks
                    .0
                    .iter()
                    .filter(move |lock| {
                        lock.expires > now && (scope.len() == path.len() || lock.depth_infinity)
                    })
                    .map(move |lock| lock.to_active_lock(format!("{base_uri}/{scope}")))
            })
            .collect()
    }

    fn insert(&mut self, path: &str, lock: LockItem) {
        self.locks.get_mut_or_insert(path.to_string()).0.push(lock);
    }

    fn find_mut(&mut self, lock_id: u64, path: &str) -> Option<(&str, &mut LockItem)> {
        self.locks.inner.iter_mut().find_map(|entry| {
            let scope = entry.key.as_str();
            entry
                .value
                .0
                .iter_mut()
                .find(|lock| lock.lock_id == lock_id && lock.covers(scope, path))
                .map(|lock| (scope, lock))
        })
    }

    fn remove(&mut self, lock_id: u64, path: &str) -> bool {
        let mut is_removed = false;
        self.locks.inner.retain_mut(|entry| {
            entry.value.0.retain(|lock| {
                let is_match = lock.lock_id == lock_id && lock.covers(&entry.key, path);
                is_removed |= is_match;
                !is_match
            });
            !entry.value.0.is_empty()
        });
        is_removed
    }

    fn remove_rooted(&mut self, path: &str) {
        self.locks
            .inner
            .retain(|entry| !is_at_or_below(&entry.key, path));
    }

    fn remove_expired(&mut self, now: u64) -> u64 {
        let mut max_expire = 0;

        self.locks.inner.retain_mut(|entry| {
            entry.value.0.retain(|lock| {
                if lock.expires > now {
                    max_expire = std::cmp::max(max_expire, lock.expires);
                    true
                } else {
                    false
                }
            });

            !entry.value.0.is_empty()
        });

        max_expire
    }
}

impl ArchivedLockData {
    pub fn find_locks<'x>(
        &'x self,
        path: &'x str,
        include_children: bool,
    ) -> impl Iterator<Item = (&'x str, &'x ArchivedLockItem)> {
        let now = now();

        lock_scopes(path)
            .filter_map(|scope| self.locks.get(scope).map(|locks| (scope, locks)))
            .flat_map(move |(scope, locks)| {
                locks
                    .0
                    .iter()
                    .filter(move |lock| {
                        lock.expires > now && (scope.len() == path.len() || lock.depth_infinity)
                    })
                    .map(move |lock| (scope, lock))
            })
            .chain(
                self.locks
                    .iter()
                    .filter(move |(scope, _)| {
                        include_children && scope.len() > path.len() && is_at_or_below(scope, path)
                    })
                    .flat_map(move |(scope, locks)| {
                        locks
                            .0
                            .iter()
                            .filter(move |lock| lock.expires > now)
                            .map(move |lock| (scope.as_str(), lock))
                    }),
            )
    }

    pub fn find_member_locks<'x>(
        &'x self,
        path: &'x str,
    ) -> impl Iterator<Item = (&'x str, &'x ArchivedLockItem)> {
        let now = now();

        path.rsplit_once('/')
            .and_then(|(parent, _)| self.locks.get(parent).map(|locks| (parent, locks)))
            .into_iter()
            .flat_map(move |(parent, locks)| {
                locks
                    .0
                    .iter()
                    .filter(move |lock| lock.expires > now && !lock.depth_infinity)
                    .map(move |lock| (parent, lock))
            })
    }

    pub fn has_rooted_locks(&self, path: &str) -> bool {
        self.find_locks(path, true)
            .any(|(scope, _)| scope.len() >= path.len())
    }

    fn count_active(&self, owner: u32, now: u64) -> usize {
        self.locks
            .values()
            .flat_map(|locks| locks.0.iter())
            .filter(|lock| lock.owner == owner && lock.expires > now)
            .count()
    }
}

impl ArchivedLockItem {
    pub fn id(&self) -> u64 {
        self.lock_id.into()
    }

    pub fn is_depth_infinity(&self) -> bool {
        self.depth_infinity
    }

    pub fn is_exclusive(&self) -> bool {
        self.exclusive
    }

    pub fn is_owned_by(&self, account_id: u32) -> bool {
        self.owner == account_id
    }
}

impl ResourceState<'_> {
    pub fn lock_key(&self) -> Vec<u8> {
        LockData::key(self.account_id, self.collection)
    }
}

fn is_at_or_below(scope: &str, path: &str) -> bool {
    scope
        .strip_prefix(path)
        .is_some_and(|child| child.is_empty() || child.starts_with('/'))
}

fn lock_scopes(path: &str) -> impl Iterator<Item = &str> {
    std::iter::successors(Some(path), |path| {
        path.rsplit_once('/').map(|(parent, _)| parent)
    })
}

#[cfg(all(test, stalwart_tests))]
use store::{Serialize, write::Archiver};

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../../../stalwart-tests/unit/dav/src/common/lock/tests.rs"]
mod tests;
