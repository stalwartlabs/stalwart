/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::scheduling::recipient::RecipientPolicy;

#[derive(Debug, Clone, Copy)]
pub struct ItipSender<'x> {
    pub(super) addresses: &'x [String],
    pub(super) policy: RecipientPolicy,
    pub(super) updates: AnnouncedUpdates,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AnnouncedUpdates {
    SchedulingProperties,
    EverySequence,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unanswered {
    Decline,
    Ignore,
}

impl<'x> ItipSender<'x> {
    pub fn new(addresses: &'x [String], policy: RecipientPolicy) -> Self {
        ItipSender {
            addresses,
            policy,
            updates: AnnouncedUpdates::SchedulingProperties,
        }
    }

    pub fn with_updates(self, updates: AnnouncedUpdates) -> Self {
        ItipSender { updates, ..self }
    }

    pub fn addresses(&self) -> &'x [String] {
        self.addresses
    }
}
