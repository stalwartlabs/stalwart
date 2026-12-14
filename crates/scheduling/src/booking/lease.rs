/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::plan::{Mode, Plan};
use crate::Scheduler;
use common::KV_SCHEDULING;
use store::{
    InMemoryStore,
    rand::{RngExt, rng},
};
use tokio::runtime::Handle;
use trc::AddContext;

#[cfg(stalwart_tests)]
use std::sync::atomic::{AtomicBool, Ordering};

pub(crate) const BUCKET: i64 = 300;
pub(crate) const MAX_BUCKETS: i64 = 288;
const TAG_HOLD: u8 = b'h';
const TAG_SEAT: u8 = b's';
const TAG_BOOKING: u8 = b'b';
const TAG_POLL: u8 = b'q';
const BOOKING_LEASE_TTL: u64 = 300;
const POLL_LEASE_TTL: u64 = 300;
#[cfg(stalwart_tests)]
pub static STALL_NEXT_BOOKING_LEASE: AtomicBool = AtomicBool::new(false);

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum BookingLease {
    Held,
    Acquire,
}

pub(crate) struct Leases {
    keys: Vec<Vec<u8>>,
    nonce: u64,
}

pub(crate) struct LeaseSpec {
    pub start: i64,
    pub duration: i64,
    pub assignee: Option<u32>,
    pub seat: Option<u32>,
}

impl Leases {
    pub fn for_booking(booking_id: u64, nonce: u64) -> Self {
        let mut key = Vec::with_capacity(9);
        key.push(TAG_BOOKING);
        key.extend_from_slice(&booking_id.to_be_bytes());
        Leases {
            keys: vec![key],
            nonce,
        }
    }

    pub fn for_poll(poll_id: u64, nonce: u64) -> Self {
        let mut key = Vec::with_capacity(9);
        key.push(TAG_POLL);
        key.extend_from_slice(&poll_id.to_be_bytes());
        Leases {
            keys: vec![key],
            nonce,
        }
    }

    pub fn for_hold(plan: &Plan, spec: &LeaseSpec, nonce: u64) -> Option<Self> {
        let from = (spec.start - plan.buffer_before).div_euclid(BUCKET);
        let to = (spec.start + spec.duration + plan.buffer_after - 1).div_euclid(BUCKET);
        if to < from || to - from >= MAX_BUCKETS {
            return None;
        }
        let mut keys = Vec::new();
        if let Some(seat) = spec.seat {
            let mut key = Vec::with_capacity(21);
            key.push(TAG_SEAT);
            key.extend_from_slice(&plan.page_id.id().to_be_bytes());
            key.extend_from_slice(&spec.start.to_be_bytes());
            key.extend_from_slice(&seat.to_be_bytes());
            keys.push(key);
        }
        let joins_session = spec.seat.is_some_and(|seat| seat > 0);
        if !joins_session {
            let accounts = match (plan.mode, spec.assignee) {
                (Mode::Any, Some(assignee)) => vec![assignee],
                (Mode::Any, None) => return None,
                (Mode::All, _) => plan
                    .participants
                    .iter()
                    .filter(|participant| participant.check_busy)
                    .map(|participant| participant.account_id)
                    .collect(),
            };
            for account_id in accounts {
                for bucket in from..=to {
                    let mut key = Vec::with_capacity(13);
                    key.push(TAG_HOLD);
                    key.extend_from_slice(&account_id.to_be_bytes());
                    key.extend_from_slice(&bucket.to_be_bytes());
                    keys.push(key);
                }
            }
        }
        Some(Leases { keys, nonce })
    }
}

#[must_use]
pub(crate) struct LeaseGuard<'x> {
    store: &'x InMemoryStore,
    leases: Leases,
    held: usize,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum LeaseAcquire {
    Try,
    Renew,
}

impl LeaseGuard<'_> {
    pub async fn release(mut self) {
        let nonce = self.leases.nonce;
        while let Some(position) = self.held.checked_sub(1) {
            if let Some(key) = self.leases.keys.get(position)
                && let Err(err) = self.store.release_lease(KV_SCHEDULING, key, nonce).await
            {
                trc::error!(err.caused_by(trc::location!()));
            }
            self.held = position;
        }
    }

    pub fn keep(mut self) {
        self.held = 0;
    }
}

impl Drop for LeaseGuard<'_> {
    fn drop(&mut self) {
        if self.held == 0 {
            return;
        }
        let Ok(runtime) = Handle::try_current() else {
            return;
        };
        let store = self.store.clone();
        let mut keys = std::mem::take(&mut self.leases.keys);
        keys.truncate(self.held);
        let nonce = self.leases.nonce;
        runtime.spawn(async move {
            for key in &keys {
                if let Err(err) = store.release_lease(KV_SCHEDULING, key, nonce).await {
                    trc::error!(
                        err.details("Failed to release scheduling lease")
                            .caused_by(trc::location!())
                    );
                }
            }
        });
    }
}

impl Scheduler<'_> {
    pub(crate) async fn acquire_booking_lease(
        &self,
        booking_id: u64,
    ) -> trc::Result<Option<LeaseGuard<'_>>> {
        let leases = Leases::for_booking(booking_id, rng().random::<u64>());
        let guard = self
            .acquire_leases(leases, BOOKING_LEASE_TTL, LeaseAcquire::Try)
            .await?;
        #[cfg(stalwart_tests)]
        if guard.is_some() && STALL_NEXT_BOOKING_LEASE.swap(false, Ordering::Relaxed) {
            std::future::pending::<()>().await;
        }
        Ok(guard)
    }

    pub(crate) async fn acquire_poll_lease(
        &self,
        poll_id: u64,
    ) -> trc::Result<Option<LeaseGuard<'_>>> {
        let leases = Leases::for_poll(poll_id, rng().random::<u64>());
        self.acquire_leases(leases, POLL_LEASE_TTL, LeaseAcquire::Try)
            .await
    }

    pub(crate) async fn release_leases(&self, leases: Leases) {
        let held = leases.keys.len();
        LeaseGuard {
            store: self.in_memory_store(),
            leases,
            held,
        }
        .release()
        .await;
    }

    pub(crate) async fn acquire_leases(
        &self,
        leases: Leases,
        ttl: u64,
        mode: LeaseAcquire,
    ) -> trc::Result<Option<LeaseGuard<'_>>> {
        let store = self.in_memory_store();
        let mut guard = LeaseGuard {
            store,
            leases,
            held: 0,
        };
        let nonce = guard.leases.nonce;
        let mut complete = true;
        for key in &guard.leases.keys {
            let acquired = match mode {
                LeaseAcquire::Renew => {
                    store
                        .renew_lease(KV_SCHEDULING, key, nonce, ttl)
                        .await
                        .caused_by(trc::location!())?
                        || store
                            .try_lease(KV_SCHEDULING, key, nonce, ttl)
                            .await
                            .caused_by(trc::location!())?
                }
                LeaseAcquire::Try => store
                    .try_lease(KV_SCHEDULING, key, nonce, ttl)
                    .await
                    .caused_by(trc::location!())?,
            };
            if !acquired {
                complete = false;
                break;
            }
            guard.held += 1;
        }
        if complete {
            Ok(Some(guard))
        } else {
            guard.release().await;
            Ok(None)
        }
    }
}
