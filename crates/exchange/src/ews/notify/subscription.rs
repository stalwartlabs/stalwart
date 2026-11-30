/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::scan::{Admission, Cursor, MAX_EVENTS_PER_BATCH, ScanEvent, ScanInput, Scope};
use common::network::memory::MemoryReservation;
use exchange_proto::{
    ews::types::subscription::EventTypes,
    ids::ews::{EwsSubscriptionId, EwsSubscriptionKind, EwsWatermark},
};
use smallvec::SmallVec;
use std::{
    sync::{
        Arc, Mutex, MutexGuard, PoisonError,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::Duration,
};
use tokio::sync::Notify;
use types::type_state::DataType;
use utils::map::bitmap::Bitmap;

pub(crate) const STREAMING_IDLE_TTL: Duration = Duration::from_secs(30 * 60);
pub(crate) const TOMBSTONE_TTL: Duration = Duration::from_secs(15 * 60);
const EVENT_WEIGHT: u64 = 32;
const RESERVATION_ALLOWANCE: u64 = 16 * 1024;

pub(crate) struct EwsSubscription {
    pub owner: u32,
    pub id: EwsSubscriptionId,
    pub watches: Watches,
    pub events: EventTypes,
    pub data_types: Bitmap<DataType>,
    pub stream: AtomicU64,
    pub closed: AtomicBool,
    pub wake: Notify,
    ttl: u64,
    deadline: AtomicU64,
    state: Mutex<SubscriptionState>,
}

pub(crate) struct EwsTombstone {
    pub subscription: Arc<EwsSubscription>,
    pub until: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Watch {
    pub account_id: u32,
    pub scope: Scope,
    pub mail: bool,
}

pub(crate) type Watches = SmallVec<[Watch; 1]>;
pub(crate) type Cursors = SmallVec<[Cursor; 1]>;

struct SubscriptionState {
    seq: u64,
    cursors: Cursors,
    replay: Option<Batch>,
    reservation: MemoryReservation,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct AccountEvent {
    pub account_id: u32,
    pub event: ScanEvent,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Batch {
    pub previous: u64,
    pub events: Vec<AccountEvent>,
    pub timestamp: u64,
    pub more: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Delivery {
    Pull { expected: u64 },
    Stream,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Next {
    Batch(Batch),
    Replay(Batch),
    Empty,
    InvalidWatermark,
    Closed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ServerBusy;

impl Batch {
    pub fn watermark(&self, index: usize) -> u64 {
        self.previous
            .saturating_add(1)
            .saturating_add(u64::try_from(index).unwrap_or(u64::MAX))
    }

    fn weight(&self) -> u64 {
        self.events.len() as u64 * EVENT_WEIGHT
    }
}

pub(crate) struct NewSubscription {
    pub owner: u32,
    pub id: EwsSubscriptionId,
    pub events: EventTypes,
    pub data_types: Bitmap<DataType>,
    pub ttl: Duration,
}

impl EwsSubscription {
    pub fn new(
        subscription: NewSubscription,
        watched: impl IntoIterator<Item = (Watch, Cursor)>,
        mut reservation: MemoryReservation,
        now: u64,
    ) -> Result<Self, ServerBusy> {
        let (watches, cursors): (Watches, Cursors) = watched.into_iter().unzip();
        if !reserve(&mut reservation, weight_of(&cursors)) {
            return Err(ServerBusy);
        }
        let ttl = subscription.ttl.as_secs().max(1);
        Ok(EwsSubscription {
            owner: subscription.owner,
            id: subscription.id,
            watches,
            events: subscription.events,
            data_types: subscription.data_types,
            stream: AtomicU64::new(0),
            closed: AtomicBool::new(false),
            wake: Notify::new(),
            ttl,
            deadline: AtomicU64::new(now.saturating_add(ttl)),
            state: Mutex::new(SubscriptionState {
                seq: 0,
                cursors,
                replay: None,
                reservation,
            }),
        })
    }

    pub fn groupware_window(&self, account_id: u32, index: usize) -> Option<(u64, u64)> {
        let state = self.lock();
        self.watches
            .iter()
            .zip(&state.cursors)
            .find(|(watch, _)| watch.account_id == account_id)
            .map(|(watch, cursor)| cursor.groupware_window(index, &watch.scope))
    }

    pub fn accounts(&self) -> impl Iterator<Item = u32> + '_ {
        self.watches.iter().map(|watch| watch.account_id)
    }

    pub fn is_streaming(&self) -> bool {
        self.id.kind == EwsSubscriptionKind::Streaming
    }

    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }

    pub fn close(&self) {
        self.closed.store(true, Ordering::Release);
        self.wake.notify_waiters();
    }

    pub fn touch(&self, now: u64) -> bool {
        self.deadline
            .try_update(Ordering::AcqRel, Ordering::Acquire, |deadline| {
                (now < deadline).then(|| now.saturating_add(self.ttl))
            })
            .is_ok()
    }

    pub fn tombstone_until(&self) -> u64 {
        self.deadline
            .load(Ordering::Acquire)
            .saturating_add(TOMBSTONE_TTL.as_secs())
    }

    pub fn bury(&self, now: u64) {
        self.deadline.fetch_min(now, Ordering::AcqRel);
        self.close();
        self.lock().replay = None;
    }

    pub fn open_stream(&self) -> u64 {
        let generation = self.stream.fetch_add(1, Ordering::AcqRel).wrapping_add(1);
        self.wake.notify_waiters();
        generation
    }

    pub fn stream_generation(&self) -> u64 {
        self.stream.load(Ordering::Acquire)
    }

    pub fn watermark(&self, seq: u64) -> EwsWatermark {
        EwsWatermark {
            account: self.id.account,
            subscription: self.id.id,
            seq,
        }
    }

    pub fn current_seq(&self) -> u64 {
        self.lock().seq
    }

    pub fn cursors_at(&self, seq: u64) -> Option<Cursors> {
        let state = self.lock();
        (state.seq == seq).then(|| state.cursors.clone())
    }

    pub fn accepts(&self, watermark: &EwsWatermark) -> bool {
        let state = self.lock();
        watermark.account == self.id.account
            && watermark.subscription == self.id.id
            && (watermark.seq == state.seq
                || state
                    .replay
                    .as_ref()
                    .is_some_and(|replay| replay.previous == watermark.seq))
    }

    pub fn next_batch(
        &self,
        inputs: &[Option<ScanInput<'_>>],
        now: u64,
        delivery: Delivery,
    ) -> Result<Next, ServerBusy> {
        let mut state = self.lock();
        if self.is_closed() {
            return Ok(Next::Closed);
        }
        let SubscriptionState {
            seq,
            cursors,
            replay,
            reservation,
        } = &mut *state;
        if let Delivery::Pull { expected } = delivery
            && expected != *seq
        {
            return Ok(match replay {
                Some(replay) if replay.previous == expected => Next::Replay(replay.clone()),
                _ => Next::InvalidWatermark,
            });
        }
        let held = weight_of(cursors).saturating_add(replay.as_ref().map_or(0, Batch::weight));
        if !reserve(reservation, held) {
            return Err(ServerBusy);
        }
        let mut events = Vec::new();
        let mut more = false;
        for ((watch, cursor), input) in self.watches.iter().zip(cursors.iter_mut()).zip(inputs) {
            let Some(input) = input else {
                continue;
            };
            let budget = MAX_EVENTS_PER_BATCH.saturating_sub(events.len());
            if budget == 0 {
                more = true;
                break;
            }
            let admission = if events.is_empty() {
                Admission::FirstGroup
            } else {
                Admission::WithinBudget
            };
            let scanned = cursor.scan(input, self.events, budget, admission);
            more |= scanned.more;
            events.extend(scanned.events.into_iter().map(|event| AccountEvent {
                account_id: watch.account_id,
                event,
            }));
        }
        if events.is_empty() && delivery == Delivery::Stream {
            return Ok(Next::Empty);
        }
        let batch = Batch {
            previous: *seq,
            timestamp: now,
            more,
            events,
        };
        *seq = batch.watermark(batch.events.len().saturating_sub(1));
        match delivery {
            Delivery::Pull { .. } => {
                reserve(
                    reservation,
                    weight_of(cursors).saturating_add(batch.weight()),
                );
                *replay = Some(batch.clone());
            }
            Delivery::Stream => {
                reserve(reservation, weight_of(cursors));
            }
        }
        Ok(Next::Batch(batch))
    }

    fn lock(&self) -> MutexGuard<'_, SubscriptionState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

fn weight_of(cursors: &[Cursor]) -> u64 {
    cursors
        .iter()
        .map(Cursor::weight)
        .fold(0, u64::saturating_add)
}

fn reserve(reservation: &mut MemoryReservation, weight: u64) -> bool {
    reservation.reserve_to(weight.saturating_sub(RESERVATION_ALLOWANCE))
}
