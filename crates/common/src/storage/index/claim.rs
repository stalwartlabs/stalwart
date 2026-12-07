/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use smallvec::SmallVec;
use store::{
    Deserialize,
    write::{BatchBuilder, IndexPropertyClass, MergeResult, PendingId, Slot, ValueClass},
    xxhash_rust::xxh3::xxh3_128,
};
use utils::hash128::Hash128;

pub const ROOT_CONTAINER: u32 = u32::MAX;

pub fn parent_container(stored_parent_id: u32) -> u32 {
    stored_parent_id.checked_sub(1).unwrap_or(ROOT_CONTAINER)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ClaimEntry {
    hash: Hash128,
    container: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UniqueClaim {
    property: u8,
    entries: SmallVec<[ClaimEntry; 1]>,
}

impl UniqueClaim {
    pub fn new(property: u8, value: &[u8], containers: impl IntoIterator<Item = u32>) -> Self {
        Self::with_hash(
            property,
            (!value.is_empty()).then(|| xxh3_128(value)),
            containers,
        )
    }

    pub fn with_hash(
        property: u8,
        hash: Option<u128>,
        containers: impl IntoIterator<Item = u32>,
    ) -> Self {
        UniqueClaim {
            property,
            entries: hash
                .map(|hash| {
                    let hash = Hash128::from(hash);
                    containers
                        .into_iter()
                        .map(|container| ClaimEntry { hash, container })
                        .collect()
                })
                .unwrap_or_default(),
        }
    }

    pub fn per_container<'x>(
        property: u8,
        values: impl IntoIterator<Item = (&'x [u8], u32)>,
    ) -> Self {
        UniqueClaim {
            property,
            entries: values
                .into_iter()
                .map(|(value, container)| ClaimEntry {
                    hash: Hash128::from(xxh3_128(value)),
                    container,
                })
                .collect(),
        }
    }

    fn split(&self, pending_id: Option<Slot>) -> (&[ClaimEntry], Option<(Hash128, Slot)>) {
        match (pending_id, self.entries.split_last()) {
            (Some(slot), Some((pending, assigned))) => (assigned, Some((pending.hash, slot))),
            _ => (&self.entries, None),
        }
    }

    pub(crate) fn claim(&self, batch: &mut BatchBuilder, pending_id: Option<Slot>) {
        let Some(owner) = batch
            .last_document_id()
            .filter(|_| !self.entries.is_empty())
        else {
            return;
        };
        let (assigned, pending) = self.split(pending_id);
        for entry in assigned {
            self.claim_in(batch, entry, owner);
        }
        if let Some((hash, slot)) = pending {
            self.claim_new(batch, hash, slot, owner);
        }
        batch.with_pending_document(owner);
    }

    pub fn claim_by(&self, batch: &mut BatchBuilder, owner: u32) {
        for entry in &self.entries {
            self.claim_in(batch, entry, PendingId::Assigned(owner));
        }
    }

    pub fn release_by(&self, batch: &mut BatchBuilder, owner: u32) {
        for entry in &self.entries {
            self.release_in(batch, entry, owner);
        }
    }

    pub(crate) fn release(&self, batch: &mut BatchBuilder) {
        let Some(PendingId::Assigned(owner)) = batch
            .last_document_id()
            .filter(|_| !self.entries.is_empty())
        else {
            return;
        };
        for entry in &self.entries {
            self.release_in(batch, entry, owner);
        }
        batch.with_document(owner);
    }

    pub(crate) fn merge(&self, change: &Self, batch: &mut BatchBuilder, pending_id: Option<Slot>) {
        let Some(owner) = batch.last_document_id() else {
            return;
        };
        let (assigned, pending) = change.split(pending_id);
        let mut changed = false;

        if let PendingId::Assigned(owner_id) = owner {
            for entry in self
                .entries
                .iter()
                .filter(|entry| !assigned.contains(entry))
            {
                self.release_in(batch, entry, owner_id);
                changed = true;
            }
        }
        for entry in assigned
            .iter()
            .filter(|entry| !self.entries.contains(entry))
        {
            change.claim_in(batch, entry, owner);
            changed = true;
        }
        if let Some((hash, slot)) = pending {
            change.claim_new(batch, hash, slot, owner);
            changed = true;
        }
        if changed {
            batch.with_pending_document(owner);
        }
    }

    fn value_class(&self, hash: Hash128) -> ValueClass {
        ValueClass::IndexProperty(IndexPropertyClass::Hash {
            property: self.property,
            hash,
        })
    }

    fn release_in(&self, batch: &mut BatchBuilder, entry: &ClaimEntry, owner: u32) {
        batch
            .with_document(entry.container)
            .clear_if_equals(self.value_class(entry.hash), owner);
    }

    fn claim_in(&self, batch: &mut BatchBuilder, entry: &ClaimEntry, owner: PendingId) {
        batch
            .with_document(entry.container)
            .merge_fnc(self.value_class(entry.hash), move |ids, current| {
                claim_merge(owner.resolve(ids), current)
            });
    }

    fn claim_new(
        &self,
        batch: &mut BatchBuilder,
        hash: Hash128,
        container: Slot,
        owner: PendingId,
    ) {
        batch
            .create_document(container)
            .set(self.value_class(hash), owner);
    }
}

fn claim_merge(owner: u32, current: Option<&[u8]>) -> trc::Result<MergeResult> {
    match current.map(u32::deserialize).transpose()? {
        None => Ok(MergeResult::Update(owner.to_be_bytes().to_vec())),
        Some(holder) if holder == owner => Ok(MergeResult::Skip),
        Some(holder) => Err(claimed_by_other(owner, holder)),
    }
}

#[cold]
#[inline(never)]
fn claimed_by_other(owner: u32, holder: u32) -> trc::Error {
    trc::StoreEvent::AssertValueFailed
        .into_err()
        .details("Unique key is held by another document")
        .ctx(trc::Key::DocumentId, owner)
        .ctx(trc::Key::Id, holder)
}

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../../../stalwart-tests/unit/common/src/storage/index/claim/tests.rs"]
mod tests;
