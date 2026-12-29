/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use common::{KV_LOCK_DAV, Server};
use std::{ops::RangeInclusive, time::Duration};
use store::{
    InMemoryStore, U32_LEN,
    rand::{self, RngExt},
};
use tokio::runtime::Handle;
use trc::AddContext;
use types::collection::Collection;

const GUARD_SUFFIX: u8 = 1;
const GUARD_EXPIRY_SECS: u64 = 10;
const GUARD_ATTEMPTS: u32 = 20;
const GUARD_RETRY_MS: RangeInclusive<u64> = 5..=25;

type GuardKey = [u8; U32_LEN + 2];

#[must_use]
pub(super) struct LockGuard<'x> {
    store: &'x InMemoryStore,
    key: GuardKey,
    nonce: u64,
    is_held: bool,
}

impl<'x> LockGuard<'x> {
    fn key(account_id: u32, collection: Collection) -> GuardKey {
        let mut key = [0; U32_LEN + 2];
        let (account, rest) = key.split_at_mut(U32_LEN);
        account.copy_from_slice(&account_id.to_be_bytes());
        rest.copy_from_slice(&[u8::from(collection.main_collection()), GUARD_SUFFIX]);
        key
    }

    pub async fn acquire(
        server: &'x Server,
        account_id: u32,
        collection: Collection,
    ) -> trc::Result<Self> {
        let key = LockGuard::key(account_id, collection);
        let nonce = rand::rng().random::<u64>();
        let store = server.in_memory_store();
        let mut attempts = 1;
        while !store
            .try_lease(KV_LOCK_DAV, &key, nonce, GUARD_EXPIRY_SECS)
            .await
            .caused_by(trc::location!())?
        {
            if attempts == GUARD_ATTEMPTS {
                return Err(trc::StoreEvent::AssertValueFailed
                    .into_err()
                    .account_id(account_id)
                    .collection(collection)
                    .details("The WebDAV locks of this account are being changed")
                    .caused_by(trc::location!()));
            }
            attempts += 1;
            let backoff = rand::rng().random_range(GUARD_RETRY_MS);
            tokio::time::sleep(Duration::from_millis(backoff)).await;
        }

        Ok(LockGuard {
            store,
            key,
            nonce,
            is_held: true,
        })
    }

    pub async fn release(mut self) {
        self.is_held = false;
        Self::release_lease(self.store, &self.key, self.nonce).await;
    }

    async fn release_lease(store: &InMemoryStore, key: &GuardKey, nonce: u64) {
        if let Err(err) = store.release_lease(KV_LOCK_DAV, key, nonce).await {
            trc::error!(
                err.details("Failed to release the WebDAV lock guard")
                    .caused_by(trc::location!())
            );
        }
    }
}

impl Drop for LockGuard<'_> {
    fn drop(&mut self) {
        if self.is_held
            && let Ok(runtime) = Handle::try_current()
        {
            let store = self.store.clone();
            let key = self.key;
            let nonce = self.nonce;
            runtime.spawn(async move {
                LockGuard::release_lease(&store, &key, nonce).await;
            });
        }
    }
}
