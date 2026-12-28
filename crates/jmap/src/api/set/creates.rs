/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::{CommitOutcome, RejectUncommitted};
use std::{slice, vec};
use store::write::{AssignedIds, Slot};

#[derive(Debug)]
pub struct PendingCreates<V = ()>(Vec<PendingCreate<V>>);

#[derive(Debug)]
pub struct PendingCreate<V = ()> {
    pub id: String,
    pub slot: Slot,
    pub values: V,
}

impl<V> PendingCreates<V> {
    pub fn new() -> Self {
        PendingCreates(Vec::new())
    }

    pub fn push(&mut self, id: String, slot: Slot, values: V) {
        self.0.push(PendingCreate { id, slot, values });
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn iter(&self) -> slice::Iter<'_, PendingCreate<V>> {
        self.0.iter()
    }

    pub fn settle(
        &mut self,
        response: &mut impl RejectUncommitted,
        outcome: CommitOutcome,
        conflict: &'static str,
    ) -> Option<AssignedIds> {
        match outcome {
            CommitOutcome::Written(assigned_ids) => Some(assigned_ids),
            CommitOutcome::Conflict => {
                response.reject_uncommitted(self.0.drain(..).map(|create| create.id), conflict);
                None
            }
        }
    }
}

impl<V> Default for PendingCreates<V> {
    fn default() -> Self {
        PendingCreates::new()
    }
}

impl<V> IntoIterator for PendingCreates<V> {
    type Item = PendingCreate<V>;
    type IntoIter = vec::IntoIter<PendingCreate<V>>;

    fn into_iter(self) -> Self::IntoIter {
        self.0.into_iter()
    }
}

impl<'x, V> IntoIterator for &'x PendingCreates<V> {
    type Item = &'x PendingCreate<V>;
    type IntoIter = slice::Iter<'x, PendingCreate<V>>;

    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}
