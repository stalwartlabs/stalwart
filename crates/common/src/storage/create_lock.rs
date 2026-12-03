/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{KV_LOCK_CREATE, Server, storage::dav::CachedUid};
use futures::future::join_all;
use smallvec::SmallVec;
use std::{ops::RangeInclusive, time::Duration};
use store::{
    U32_LEN, U64_LEN,
    rand::{self, RngExt},
    xxhash_rust::xxh3::xxh3_64,
};
use trc::AddContext;
use types::collection::Collection;

pub const CREATE_LOCK_ATTEMPTS: u32 = 3;
const CREATE_LOCK_EXPIRY_SECS: u64 = 10;
const CREATE_LOCK_RETRY_MS: RangeInclusive<u64> = 500..=1500;
const CREATE_LOCK_KEY_LEN: usize = U32_LEN + 1 + U64_LEN;

#[derive(PartialEq, Eq, PartialOrd, Ord)]
pub struct CreateLock {
    key: [u8; CREATE_LOCK_KEY_LEN],
}

#[derive(Default)]
pub struct CreateLocks(SmallVec<[CreateLock; 1]>);

impl CreateLocks {
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl FromIterator<CreateLock> for CreateLocks {
    fn from_iter<T: IntoIterator<Item = CreateLock>>(iter: T) -> Self {
        CreateLocks(iter.into_iter().collect())
    }
}

impl CreateLock {
    pub fn new(account_id: u32, collection: u8, name: &[u8]) -> Self {
        let mut key = [0u8; CREATE_LOCK_KEY_LEN];
        for (dst, src) in key.iter_mut().zip(
            account_id
                .to_be_bytes()
                .into_iter()
                .chain([collection])
                .chain(xxh3_64(name).to_be_bytes()),
        ) {
            *dst = src;
        }
        CreateLock { key }
    }

    pub fn uid(account_id: u32, collection: Collection, uid: &str) -> Self {
        Self::cached_uid(account_id, collection, &uid.cached_uid())
    }

    pub fn cached_uid(account_id: u32, collection: Collection, cached_uid: &str) -> Self {
        Self::new(account_id, collection.into(), cached_uid.as_bytes())
    }
}

impl Server {
    pub async fn try_create_lock(&self, lock: &CreateLock) -> trc::Result<bool> {
        self.in_memory_store()
            .try_lock(KV_LOCK_CREATE, &lock.key, CREATE_LOCK_EXPIRY_SECS)
            .await
            .caused_by(trc::location!())
    }

    pub async fn create_lock_backoff(&self) {
        let backoff = rand::rng().random_range(CREATE_LOCK_RETRY_MS);
        tokio::time::sleep(Duration::from_millis(backoff)).await;
    }

    pub async fn acquire_create_locks(&self, mut locks: CreateLocks) -> trc::Result<CreateLocks> {
        locks.0.sort_unstable();
        locks.0.dedup();
        for (held, lock) in locks.0.iter().enumerate() {
            let mut attempts = 1;
            loop {
                match self.try_create_lock(lock).await {
                    Ok(true) => break,
                    Ok(false) if attempts < CREATE_LOCK_ATTEMPTS => {
                        attempts += 1;
                        self.create_lock_backoff().await;
                    }
                    result => {
                        for lock in locks.0.iter().take(held) {
                            self.release_create_lock(lock).await;
                        }
                        return Err(result.err().unwrap_or_else(|| {
                            trc::LimitEvent::ConcurrentRequest
                                .into_err()
                                .details("Resource is being created by another session")
                        }));
                    }
                }
            }
        }
        Ok(locks)
    }

    pub async fn release_create_locks(&self, locks: CreateLocks) {
        match locks.0.as_slice() {
            [] => {}
            [lock] => self.release_create_lock(lock).await,
            locks => {
                join_all(locks.iter().map(|lock| self.release_create_lock(lock))).await;
            }
        }
    }

    pub async fn release_create_lock(&self, lock: &CreateLock) {
        if let Err(err) = self
            .in_memory_store()
            .remove_lock(KV_LOCK_CREATE, &lock.key)
            .await
        {
            trc::error!(
                err.details("Failed to release resource creation lock")
                    .caused_by(trc::location!())
            );
        }
    }
}
