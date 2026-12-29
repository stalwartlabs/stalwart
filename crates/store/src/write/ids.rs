/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::{CounterBound, ValueClass};
use tinyvec::TinyVec;
use types::collection::{ChangeGroup, Collection};

pub const MAX_CONCURRENT_ALLOCATIONS: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Default)]
#[repr(transparent)]
pub struct Slot(u32);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct SlotRange {
    first: Slot,
    count: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PendingId {
    Assigned(u32),
    Slot(Slot),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ChangeCounter {
    pub account_id: u32,
    pub group: ChangeGroup,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct ChangeId {
    pub counter: ChangeCounter,
    pub change_id: u64,
}

#[derive(Debug, Default)]
pub struct AssignedIds {
    slots: TinyVec<[u32; 8]>,
    change_ids: TinyVec<[ChangeId; 2]>,
    counter: Option<i64>,
    archive_hash: Option<u32>,
    current_change_id: u64,
}

#[derive(Debug, Clone, Copy)]
pub struct AssignedIdsMark {
    slots: usize,
    change_ids: usize,
    counter: Option<i64>,
    archive_hash: Option<u32>,
}

#[derive(Debug, Clone, Copy)]
pub struct Reservation {
    pub class: ReservationClass,
    pub first_slot: Slot,
    pub count: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReservationClass {
    DocumentId {
        account_id: u32,
        collection: Collection,
    },
    Uid {
        account_id: u32,
        mailbox_id: u32,
    },
}

#[derive(Debug, Clone, Copy)]
pub enum Allocation {
    ChangeId(ChangeCounter),
    Reserved(Reservation),
    Bounded(CounterBound),
}

impl Slot {
    #[inline(always)]
    pub fn new(index: u32) -> Self {
        Slot(index)
    }

    #[inline(always)]
    pub fn index(self) -> usize {
        self.0 as usize
    }
}

impl SlotRange {
    #[inline(always)]
    pub fn new(first: Slot, count: u32) -> Self {
        SlotRange { first, count }
    }

    #[inline(always)]
    pub fn first(self) -> Slot {
        self.first
    }

    #[inline(always)]
    pub fn len(self) -> usize {
        self.count as usize
    }

    #[inline(always)]
    pub fn is_empty(self) -> bool {
        self.count == 0
    }

    #[inline(always)]
    pub fn iter(self) -> impl ExactSizeIterator<Item = Slot> {
        (self.first.0..self.first.0.saturating_add(self.count)).map(Slot)
    }
}

impl PendingId {
    #[inline(always)]
    pub fn resolve(self, ids: &AssignedIds) -> u32 {
        match self {
            PendingId::Assigned(document_id) => document_id,
            PendingId::Slot(slot) => ids.slot(slot),
        }
    }

    #[inline(always)]
    pub fn slot(self) -> Option<Slot> {
        match self {
            PendingId::Slot(slot) => Some(slot),
            PendingId::Assigned(_) => None,
        }
    }

    #[inline(always)]
    pub fn assigned(self) -> Option<u32> {
        match self {
            PendingId::Assigned(document_id) => Some(document_id),
            PendingId::Slot(_) => None,
        }
    }

    #[inline(always)]
    pub fn is_pending(self) -> bool {
        matches!(self, PendingId::Slot(_))
    }
}

impl From<u32> for PendingId {
    #[inline(always)]
    fn from(document_id: u32) -> Self {
        PendingId::Assigned(document_id)
    }
}

impl From<Slot> for PendingId {
    #[inline(always)]
    fn from(slot: Slot) -> Self {
        PendingId::Slot(slot)
    }
}

impl AssignedIds {
    #[inline(always)]
    pub fn mark(&self) -> AssignedIdsMark {
        AssignedIdsMark {
            slots: self.slots.len(),
            change_ids: self.change_ids.len(),
            counter: self.counter,
            archive_hash: self.archive_hash,
        }
    }

    #[inline(always)]
    pub fn rollback(&mut self, mark: AssignedIdsMark) {
        self.slots.truncate(mark.slots);
        self.change_ids.truncate(mark.change_ids);
        self.counter = mark.counter;
        self.archive_hash = mark.archive_hash;
        self.current_change_id = 0;
    }

    pub fn push_archive_hash(&mut self, hash: u32) {
        self.archive_hash = Some(hash);
    }

    pub fn set_archive_hash(&mut self, hash: Option<u32>) {
        if hash.is_some() {
            self.archive_hash = hash;
        }
    }

    #[inline(always)]
    pub fn last_archive_hash(&self) -> Option<u32> {
        self.archive_hash
    }

    pub fn push_counter_id(&mut self, id: i64) {
        self.counter = Some(id);
    }

    pub fn push_change_id(&mut self, counter: ChangeCounter, change_id: u64) {
        self.change_ids.push(ChangeId { counter, change_id });
    }

    #[inline]
    pub fn apply(&mut self, allocation: Allocation, last_id: i64) -> trc::Result<()> {
        match allocation {
            Allocation::ChangeId(counter) => self.push_change_id(counter, last_id as u64),
            Allocation::Reserved(reservation) => {
                self.fill_slots(reservation.first_slot, reservation.count, last_id as u32)
            }
            Allocation::Bounded(bound) => bound.verify(last_id)?,
        }
        Ok(())
    }

    pub fn fill_slots(&mut self, first_slot: Slot, count: u32, last_id: u32) {
        debug_assert!(last_id >= count, "{last_id} < {count}");
        debug_assert_ne!(last_id, u32::MAX, "document id space is exhausted");

        let first = first_slot.index();
        if self.slots.len() < first + count as usize {
            self.slots.resize(first + count as usize, u32::MAX);
        }
        let base = last_id - count + 1;
        for offset in 0..count {
            self.slots[first + offset as usize] = base + offset;
        }
    }

    #[inline(always)]
    pub fn slot(&self, slot: Slot) -> u32 {
        let document_id = self.slots[slot.index()];
        debug_assert_ne!(document_id, u32::MAX, "slot {slot:?} was never assigned");
        document_id
    }

    #[inline(always)]
    pub fn slots(&self, range: SlotRange) -> impl Iterator<Item = u32> + '_ {
        let first = range.first().index();
        self.slots[first..first + range.len()]
            .iter()
            .inspect(|id| {
                debug_assert_ne!(**id, u32::MAX, "a slot in the range was never assigned");
            })
            .copied()
    }

    pub fn change_counters(&self) -> impl Iterator<Item = ChangeCounter> + '_ {
        self.change_ids.iter().map(|id| id.counter)
    }

    pub fn change_ids(
        &self,
        account_id: u32,
        group: impl Into<ChangeGroup>,
    ) -> impl Iterator<Item = u64> + '_ {
        let counter = ChangeCounter {
            account_id,
            group: group.into(),
        };
        self.change_ids
            .iter()
            .filter(move |id| id.counter == counter)
            .map(|id| id.change_id)
    }

    pub fn change_id(&self, account_id: u32, group: impl Into<ChangeGroup>) -> Option<u64> {
        let counter = ChangeCounter {
            account_id,
            group: group.into(),
        };
        self.change_ids
            .iter()
            .filter(|id| id.counter == counter)
            .map(|id| id.change_id)
            .next_back()
    }

    pub fn last_change_id(&self, account_id: u32, group: impl Into<ChangeGroup>) -> u64 {
        let group = group.into();
        let change_id = self.change_id(account_id, group);
        debug_assert!(
            change_id.is_some(),
            "no change id was created for account {account_id} group {group:?}"
        );
        change_id.unwrap_or_default()
    }

    #[inline(always)]
    pub fn current_change_id(&self) -> u64 {
        debug_assert_ne!(self.current_change_id, 0, "no current change id is set");
        self.current_change_id
    }

    #[inline(always)]
    pub fn try_current_change_id(&self) -> Option<u64> {
        Some(self.current_change_id).filter(|change_id| *change_id != 0)
    }

    #[inline(always)]
    pub(crate) fn set_current_change_id(&mut self, account_id: u32, group: ChangeGroup) -> u64 {
        self.current_change_id = self.change_id(account_id, group).unwrap_or_default();
        self.current_change_id
    }

    #[inline(always)]
    pub fn last_counter_id(&self) -> i64 {
        debug_assert!(self.counter.is_some(), "no counter id was created");
        self.counter.unwrap_or_default()
    }
}

impl ReservationClass {
    #[inline(always)]
    pub fn sort_key(&self) -> (u8, u32, u32) {
        match *self {
            ReservationClass::DocumentId {
                account_id,
                collection,
            } => (0, account_id, u8::from(collection) as u32),
            ReservationClass::Uid {
                account_id,
                mailbox_id,
            } => (1, account_id, mailbox_id),
        }
    }
}

impl Reservation {
    pub fn serialize_key_into(&self, buf: &mut Vec<u8>, flags: u32) {
        match self.class {
            ReservationClass::DocumentId {
                account_id,
                collection,
            } => {
                ValueClass::DocumentId.serialize_into(buf, account_id, collection.into(), 0, flags)
            }
            ReservationClass::Uid {
                account_id,
                mailbox_id,
            } => ValueClass::MailboxUid.serialize_into(buf, account_id, 0, mailbox_id, flags),
        }
    }
}

impl Allocation {
    pub fn serialize_key_into(&self, buf: &mut Vec<u8>, flags: u32) {
        match self {
            Allocation::ChangeId(counter) => ValueClass::ChangeId(counter.group).serialize_into(
                buf,
                counter.account_id,
                0,
                0,
                flags,
            ),
            Allocation::Reserved(reservation) => reservation.serialize_key_into(buf, flags),
            Allocation::Bounded(bound) => bound.serialize_key_into(buf, flags),
        }
    }

    #[inline(always)]
    pub fn increment_by(&self) -> i64 {
        match self {
            Allocation::ChangeId(_) => 1,
            Allocation::Reserved(reservation) => reservation.count as i64,
            Allocation::Bounded(bound) => bound.by,
        }
    }
}
