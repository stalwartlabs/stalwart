/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::diff::{InstanceChange, Notice};
use crate::scheduling::InstanceId;
use ahash::{AHashMap, AHashSet};
use std::collections::hash_map::Entry;

#[derive(Debug, Default)]
pub(super) struct RecipientPlan<'x> {
    pub(super) full: AHashSet<&'x str>,
    pub(super) partial: AHashMap<PartialUpdate<'x>, Vec<&'x str>>,
}

#[derive(Debug, PartialEq, Eq, Hash)]
pub(super) struct PartialUpdate<'x> {
    pub(super) notice: Notice,
    pub(super) instances: Vec<&'x InstanceId>,
}

enum Delivery<'x> {
    Full,
    Partial(PartialUpdate<'x>),
}

impl<'x> From<&[InstanceChange<'x>]> for RecipientPlan<'x> {
    fn from(changes: &[InstanceChange<'x>]) -> Self {
        let mut deliveries: AHashMap<&'x str, Delivery<'x>> = AHashMap::new();
        for change in changes {
            let is_full =
                change.notice == Notice::Request && change.instance_id == &InstanceId::Main;
            match deliveries.entry(change.email) {
                Entry::Vacant(entry) => {
                    entry.insert(if is_full {
                        Delivery::Full
                    } else {
                        Delivery::Partial(PartialUpdate {
                            notice: change.notice,
                            instances: vec![change.instance_id],
                        })
                    });
                }
                Entry::Occupied(mut entry) => match entry.get_mut() {
                    Delivery::Partial(partial) if !is_full && partial.notice == change.notice => {
                        partial.instances.push(change.instance_id);
                    }
                    delivery => *delivery = Delivery::Full,
                },
            }
        }

        let mut plan = RecipientPlan::default();
        for (email, delivery) in deliveries {
            match delivery {
                Delivery::Full => {
                    plan.full.insert(email);
                }
                Delivery::Partial(mut partial) => {
                    partial.instances.sort_unstable();
                    partial.instances.dedup();
                    plan.partial.entry(partial).or_default().push(email);
                }
            }
        }
        plan
    }
}
