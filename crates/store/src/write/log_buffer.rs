/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::{AssignedIds, LogCollection, LogSet};

#[derive(Default)]
pub(crate) struct LogBuffer {
    value: Vec<u8>,
    scratch: Vec<u64>,
}

impl LogBuffer {
    pub(crate) fn resolve<'x>(
        &'x mut self,
        collection: LogCollection,
        set: &'x LogSet,
        ids: &AssignedIds,
    ) -> &'x [u8] {
        match set {
            LogSet::Bytes(bytes) => bytes,
            LogSet::Pending(changes) => {
                changes.serialize_into(
                    collection.is_prefixed(),
                    ids,
                    &mut self.scratch,
                    &mut self.value,
                );
                &self.value
            }
        }
    }
}
