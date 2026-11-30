/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: LicenseRef-SEL
 *
 * This file is subject to the Stalwart Enterprise License Agreement (SEL) and
 * is NOT open source software.
 *
 */

use std::{
    sync::atomic::{AtomicU32, AtomicU64, Ordering},
    time::{Duration, Instant},
};

pub(super) struct SideHealth {
    base: Instant,
    failures: AtomicU32,
    down_until_ms: AtomicU64,
    failure_threshold: u32,
    down_for_ms: u64,
}

impl SideHealth {
    pub(super) fn new(failure_threshold: u32, down_for: Duration) -> Self {
        SideHealth {
            base: Instant::now(),
            failures: AtomicU32::new(0),
            down_until_ms: AtomicU64::new(0),
            failure_threshold: failure_threshold.max(1),
            down_for_ms: u64::try_from(down_for.as_millis()).unwrap_or(u64::MAX),
        }
    }

    fn now_ms(&self) -> u64 {
        u64::try_from(self.base.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    pub(super) fn down_for(&self) -> Duration {
        Duration::from_millis(self.down_for_ms)
    }

    pub(super) fn is_down(&self) -> bool {
        self.now_ms() < self.down_until_ms.load(Ordering::Relaxed)
    }

    pub(super) fn record_success(&self) -> bool {
        if self.failures.load(Ordering::Relaxed) != 0
            && self.failures.swap(0, Ordering::Relaxed) >= self.failure_threshold
        {
            self.down_until_ms.store(0, Ordering::Relaxed);
            true
        } else {
            false
        }
    }

    pub(super) fn record_failure(&self) -> bool {
        let failures = self
            .failures
            .fetch_add(1, Ordering::Relaxed)
            .saturating_add(1);
        if failures >= self.failure_threshold {
            let now = self.now_ms();
            let down_until = self.down_until_ms.load(Ordering::Relaxed);
            now >= down_until
                && self
                    .down_until_ms
                    .compare_exchange(
                        down_until,
                        now.saturating_add(self.down_for_ms),
                        Ordering::Relaxed,
                        Ordering::Relaxed,
                    )
                    .is_ok()
        } else {
            false
        }
    }
}
