/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use parking_lot::Mutex;
use std::{sync::Arc, time::Instant};

#[derive(Default)]
pub struct VideoTokens(Mutex<Vec<VideoToken>>);

struct VideoToken {
    provider_id: u64,
    revision: u64,
    token: Arc<str>,
    expires_at: Instant,
}

impl VideoTokens {
    pub fn get(&self, provider_id: u64, revision: u64, now: Instant) -> Option<Arc<str>> {
        self.0
            .lock()
            .iter()
            .find(|entry| {
                entry.provider_id == provider_id
                    && entry.revision == revision
                    && entry.expires_at > now
            })
            .map(|entry| entry.token.clone())
    }

    pub fn insert(
        &self,
        provider_id: u64,
        revision: u64,
        token: Arc<str>,
        expires_at: Instant,
        now: Instant,
    ) {
        let mut entries = self.0.lock();
        entries.retain(|entry| entry.provider_id != provider_id && entry.expires_at > now);
        entries.push(VideoToken {
            provider_id,
            revision,
            token,
            expires_at,
        });
    }

    pub fn evict(&self, provider_id: u64, token: &str) {
        self.0
            .lock()
            .retain(|entry| entry.provider_id != provider_id || &*entry.token != token);
    }

    pub fn is_empty(&self) -> bool {
        self.0.lock().is_empty()
    }
}

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../../stalwart-tests/unit/common/src/cache/video/tests.rs"]
mod tests;
