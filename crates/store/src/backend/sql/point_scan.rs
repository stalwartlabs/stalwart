/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::{
    chunk::{ChunkPlan, backoff},
    range_scan::Timeout,
};
use crate::Fetch;

const MIN_POINT_KEYS: usize = 16;

pub(crate) struct PointScan<'x> {
    pub(crate) pending: &'x [Vec<u8>],
    pub(crate) last_key: Vec<u8>,
    limits: PointLimits,
    plan: ChunkPlan,
    attempt: u32,
}

#[derive(Clone, Copy)]
pub(crate) struct PointLimits {
    pub(crate) max: usize,
    pub(crate) degraded: usize,
}

impl<'x> PointScan<'x> {
    pub(crate) fn new(keys: &'x [Vec<u8>], limits: PointLimits) -> Self {
        PointScan {
            pending: keys,
            last_key: Vec::new(),
            limits,
            plan: ChunkPlan::new(Fetch::All),
            attempt: 0,
        }
    }

    pub(crate) fn keys_per_statement(&self) -> usize {
        self.plan
            .limit(false)
            .map_or(self.limits.max, |size| size as usize)
    }

    pub(crate) async fn is_retryable<E>(
        &mut self,
        before: usize,
        timeout: Timeout<E>,
    ) -> Result<bool, E> {
        let error = match timeout {
            Timeout::Begin(_) if backoff(&mut self.attempt).await => return Ok(true),
            Timeout::Begin(error) => return Err(error),
            Timeout::Statement(error) => error,
        };
        self.pending = keys_after(self.pending, &self.last_key);
        if self.pending.is_empty() {
            Ok(false)
        } else if self.pending.len() < before {
            self.attempt = 0;
            Ok(true)
        } else if self
            .plan
            .degrade(
                self.limits
                    .degraded
                    .min(self.pending.len() / 2)
                    .max(MIN_POINT_KEYS),
                MIN_POINT_KEYS,
                &mut self.attempt,
            )
            .await
        {
            Ok(true)
        } else {
            Err(error)
        }
    }
}

fn keys_after<'x>(keys: &'x [Vec<u8>], last_key: &[u8]) -> &'x [Vec<u8>] {
    keys.split_at(keys.partition_point(|key| key.as_slice() <= last_key))
        .1
}

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../../../stalwart-tests/unit/store/src/backend/sql/point_scan/tests.rs"]
mod tests;
