/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::ApplyError;
use crate::{
    WITH_SUBSPACE,
    backend::{deserialize_i64_le, foundationdb::into_error},
    write::{Allocation, AssignedIds, Batch, CounterBound, MAX_CONCURRENT_ALLOCATIONS},
};
use fdb::{AtomicOp, Transaction};
use futures::future::{Either, ready, try_join_all};
use std::ops::Range;

pub(super) struct CounterKeys {
    buf: Vec<u8>,
    ranges: Vec<Range<usize>>,
    reservation_key: Vec<usize>,
    reservation_total: Vec<i64>,
}

#[derive(Clone, Copy)]
enum Written {
    Set(i64),
    Add(i64),
}

#[derive(Clone, Copy, Default)]
struct OwnWrites {
    set: Option<i64>,
    add: i64,
}

impl CounterKeys {
    pub(super) fn new(batch: &Batch<'_>) -> Self {
        let num_accounts = batch.change_accounts.len();
        let total = num_accounts + batch.reservations.len() + batch.bounds.len();
        let mut keys = CounterKeys {
            buf: Vec::with_capacity(total * 16),
            ranges: Vec::with_capacity(total),
            reservation_key: Vec::with_capacity(batch.reservations.len()),
            reservation_total: Vec::with_capacity(batch.reservations.len()),
        };
        let mut key = Vec::with_capacity(16);

        for counter in batch.change_accounts {
            debug_assert!(counter.account_id != u32::MAX);
            let start = keys.buf.len();
            Allocation::ChangeId(*counter).serialize_key_into(&mut keys.buf, WITH_SUBSPACE);
            keys.ranges.push(start..keys.buf.len());
        }

        for reservation in batch.reservations {
            key.clear();
            Allocation::Reserved(*reservation).serialize_key_into(&mut key, WITH_SUBSPACE);

            let key_index = match keys.ranges[num_accounts..]
                .iter()
                .position(|range| keys.buf[range.clone()] == key[..])
            {
                Some(offset) => {
                    keys.reservation_total[offset] += reservation.count as i64;
                    num_accounts + offset
                }
                None => {
                    let start = keys.buf.len();
                    keys.buf.extend_from_slice(&key);
                    keys.ranges.push(start..keys.buf.len());
                    keys.reservation_total.push(reservation.count as i64);
                    keys.ranges.len() - 1
                }
            };
            keys.reservation_key.push(key_index);
        }

        for bound in batch.bounds {
            let start = keys.buf.len();
            bound.serialize_key_into(&mut keys.buf, WITH_SUBSPACE);
            keys.ranges.push(start..keys.buf.len());
        }

        keys
    }

    pub(super) async fn allocate(
        &self,
        trx: &mut Transaction<'_>,
        batch: &Batch<'_>,
        ids: &mut AssignedIds,
    ) -> Result<(), ApplyError> {
        let num_accounts = batch.change_accounts.len();
        let num_reserved = num_accounts + self.reservation_total.len();
        let mut cursors = vec![0i64; self.reservation_total.len()];
        let tracks_writes = self.ranges.len() > MAX_CONCURRENT_ALLOCATIONS;
        let mut written = Vec::new();
        let mut snapshot = None;
        let overshoots = |index: usize| {
            index >= num_reserved
                && batch
                    .bounds
                    .get(index - num_reserved)
                    .is_some_and(CounterBound::allows_overshoot)
        };

        for chunk_start in (0..self.ranges.len()).step_by(MAX_CONCURRENT_ALLOCATIONS) {
            let chunk_end = (chunk_start + MAX_CONCURRENT_ALLOCATIONS).min(self.ranges.len());
            if snapshot.is_none() && (chunk_start..chunk_end).any(overshoots) {
                snapshot = Some(trx.snapshot().await.map_err(ApplyError::Retryable)?);
            }
            let mut own = [None; MAX_CONCURRENT_ALLOCATIONS];
            if chunk_start > 0 {
                let earlier = written.get(..chunk_start).unwrap_or_default();
                for (slot, index) in own.iter_mut().zip(chunk_start..chunk_end) {
                    if overshoots(index) {
                        *slot = Some(OwnWrites::fold(self, earlier, self.key(index)));
                    }
                }
            }
            let values = try_join_all((chunk_start..chunk_end).zip(own).map(|(index, own)| {
                let key = self.key(index);
                match (own, snapshot.filter(|_| overshoots(index))) {
                    (Some(OwnWrites { set: Some(_), .. }), _) => {
                        Either::Left(Either::Left(ready(Ok(None))))
                    }
                    (_, Some(snapshot)) => {
                        Either::Left(Either::Right(async move { snapshot.get(key).await }))
                    }
                    (_, None) => Either::Right(trx.get(key)),
                }
            }))
            .await
            .map_err(ApplyError::Retryable)?;

            for ((offset, value), own) in values.into_iter().enumerate().zip(own) {
                let index = chunk_start + offset;
                let key = self.key(index);
                let mut current = match value {
                    Some(bytes) => deserialize_i64_le(key, &bytes)?,
                    None => 0,
                };
                if let Some(own) = own {
                    current = own.apply(current);
                }

                let write = if index < num_accounts {
                    let account = &batch.change_accounts[index];
                    let change_id = current + 1;
                    trx.set(key, &change_id.to_le_bytes()[..])
                        .map_err(into_error)?;
                    ids.push_change_id(*account, change_id as u64);
                    Written::Set(change_id)
                } else if index < num_reserved {
                    let key_offset = index - num_accounts;
                    let last_id = current + self.reservation_total[key_offset];
                    trx.set(key, &last_id.to_le_bytes()[..])
                        .map_err(into_error)?;
                    cursors[key_offset] = current;
                    Written::Set(last_id)
                } else {
                    let bound = &batch.bounds[index - num_reserved];
                    let value = current.saturating_add(bound.by);
                    bound.verify(value)?;
                    if bound.allows_overshoot() {
                        trx.atomic_op(key, &bound.by.to_le_bytes()[..], AtomicOp::Add)
                            .map_err(into_error)?;
                        Written::Add(bound.by)
                    } else {
                        trx.set(key, &value.to_le_bytes()[..]).map_err(into_error)?;
                        Written::Set(value)
                    }
                };
                if tracks_writes {
                    written.push(write);
                }
            }
        }

        for (reservation, key_index) in batch.reservations.iter().zip(self.reservation_key.iter()) {
            let cursor = &mut cursors[key_index - num_accounts];
            *cursor += reservation.count as i64;
            ids.fill_slots(reservation.first_slot, reservation.count, *cursor as u32);
        }

        Ok(())
    }

    #[inline(always)]
    pub(super) fn is_empty(&self) -> bool {
        self.ranges.is_empty()
    }

    #[inline(always)]
    fn key(&self, index: usize) -> &[u8] {
        &self.buf[self.ranges[index].clone()]
    }
}

impl OwnWrites {
    fn fold(keys: &CounterKeys, written: &[Written], key: &[u8]) -> Self {
        written
            .iter()
            .enumerate()
            .filter(|(index, _)| keys.key(*index) == key)
            .fold(OwnWrites::default(), |own, (_, write)| match write {
                Written::Set(set) => OwnWrites {
                    set: Some(*set),
                    add: 0,
                },
                Written::Add(by) => OwnWrites {
                    add: own.add.wrapping_add(*by),
                    ..own
                },
            })
    }

    fn apply(self, snapshot_value: i64) -> i64 {
        self.set.unwrap_or(snapshot_value).wrapping_add(self.add)
    }
}

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../../../../stalwart-tests/unit/store/src/backend/foundationdb/write/counters/tests.rs"]
mod tests;
