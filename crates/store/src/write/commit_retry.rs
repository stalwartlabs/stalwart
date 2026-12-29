/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use rand::RngExt;
use std::time::{Duration, Instant};
use tokio::time::{Sleep, sleep};

const PRODUCTION_MAX_COMMIT_ATTEMPTS: u32 = 24;

#[cfg(not(stalwart_tests))]
pub(crate) const MAX_COMMIT_ATTEMPTS: u32 = PRODUCTION_MAX_COMMIT_ATTEMPTS;
#[cfg(not(stalwart_tests))]
const MAX_COMMIT_TIME: Duration = Duration::from_secs(10);

#[cfg(stalwart_tests)]
pub(crate) const MAX_COMMIT_ATTEMPTS: u32 = 1000;
#[cfg(stalwart_tests)]
const MAX_COMMIT_TIME: Duration = Duration::from_secs(3600);

const MIN_COMMIT_BACKOFF_US: u64 = 250;
const MAX_COMMIT_BACKOFF_US: u64 = 1_000_000;
const MAX_COMMIT_BACKOFF_SHIFT: u32 = 12;

pub(crate) struct CommitRetry {
    start: Instant,
    attempts: u32,
}

impl CommitRetry {
    pub(crate) fn new() -> Self {
        CommitRetry {
            start: Instant::now(),
            attempts: 0,
        }
    }

    pub(crate) fn is_allowed(&self) -> bool {
        self.attempts < MAX_COMMIT_ATTEMPTS && self.start.elapsed() < MAX_COMMIT_TIME
    }

    #[cfg(feature = "mysql")]
    pub(crate) fn start_at_first_failure(&mut self) {
        if self.attempts == 0 {
            self.start = Instant::now();
        }
    }

    pub(crate) fn wait(&mut self) -> Sleep {
        #[cfg(stalwart_tests)]
        self.record();
        let backoff = commit_backoff(self.attempts);
        self.attempts += 1;
        sleep(backoff)
    }

    #[cfg(any(
        feature = "rocks",
        feature = "postgres",
        feature = "mysql",
        feature = "foundationdb"
    ))]
    pub(crate) fn exhausted(&self, err: trc::Error) -> trc::Error {
        err.ctx(trc::Key::Attempt, self.attempts + 1)
    }

    #[cfg(feature = "foundationdb")]
    pub(crate) fn advance(&mut self) {
        self.attempts += 1;
    }

    #[cfg(feature = "foundationdb")]
    pub(crate) fn wait_throttled(&mut self) -> Sleep {
        self.start = Instant::now();
        sleep(commit_backoff(MAX_COMMIT_ATTEMPTS))
    }
}

pub(crate) fn commit_backoff(attempt: u32) -> Duration {
    #[cfg(stalwart_tests)]
    crate::dispatch::StoreOps::count_commit_retry();

    let ceiling =
        (MIN_COMMIT_BACKOFF_US << attempt.min(MAX_COMMIT_BACKOFF_SHIFT)).min(MAX_COMMIT_BACKOFF_US);

    Duration::from_micros(rand::rng().random_range(0..=ceiling))
}

#[cfg(stalwart_tests)]
#[rustfmt::skip]
#[path = "../../../../../stalwart-tests/unit/store/src/write/commit_retry/test_support.rs"]
mod test_support;
