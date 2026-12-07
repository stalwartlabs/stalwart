/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

mod build;
pub mod claim;
pub mod object;
pub mod presence;
pub mod split;
pub mod value;

pub use claim::*;
pub use object::*;
pub use presence::*;
pub use split::*;
pub use value::*;

use crate::auth::ChangedBy;
use build::{build_index, merge_index};
use store::write::{BatchBuilder, IntoOperations, Slot};

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum RevokeCleanup {
    #[default]
    Scheduled,
    Inline,
}

#[derive(Debug)]
pub struct ObjectIndexBuilder<C, N> {
    changed_by: u32,
    // SPDX-SnippetBegin
    // SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
    // SPDX-License-Identifier: LicenseRef-SEL
    #[cfg(feature = "enterprise")]
    tenant_id: Option<u32>,
    // SPDX-SnippetEnd
    current: Option<C>,
    changes: Option<N>,
    pending_id: Option<Slot>,
    revoke_cleanup: RevokeCleanup,
}

impl<C, N> Default for ObjectIndexBuilder<C, N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<C, N> ObjectIndexBuilder<C, N> {
    pub fn new() -> Self {
        Self {
            current: None,
            changes: None,
            // SPDX-SnippetBegin
            // SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
            // SPDX-License-Identifier: LicenseRef-SEL
            #[cfg(feature = "enterprise")]
            tenant_id: None,
            // SPDX-SnippetEnd
            changed_by: u32::MAX,
            pending_id: None,
            revoke_cleanup: RevokeCleanup::Scheduled,
        }
    }

    pub fn with_current(mut self, current: C) -> Self {
        self.current = Some(current);
        self
    }

    pub fn with_changes(mut self, changes: N) -> Self {
        self.changes = Some(changes);
        self
    }

    pub fn with_pending_id(mut self, slot: Slot) -> Self {
        self.pending_id = Some(slot);
        self
    }

    pub fn with_pending_id_opt(mut self, slot: Option<Slot>) -> Self {
        self.pending_id = slot;
        self
    }

    pub fn with_current_opt(mut self, current: Option<C>) -> Self {
        self.current = current;
        self
    }

    pub fn changes(&self) -> Option<&N> {
        self.changes.as_ref()
    }

    pub fn changes_mut(&mut self) -> Option<&mut N> {
        self.changes.as_mut()
    }

    pub fn current(&self) -> Option<&C> {
        self.current.as_ref()
    }

    pub fn with_changed_by(mut self, ids: ChangedBy) -> Self {
        // SPDX-SnippetBegin
        // SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
        // SPDX-License-Identifier: LicenseRef-SEL
        #[cfg(feature = "enterprise")]
        {
            self.tenant_id = ids.tenant_id;
        }
        // SPDX-SnippetEnd
        self.changed_by = ids.account_id;
        self
    }

    // SPDX-SnippetBegin
    // SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
    // SPDX-License-Identifier: LicenseRef-SEL
    #[cfg(feature = "enterprise")]
    pub fn with_tenant_id(mut self, tenant_id: Option<u32>) -> Self {
        self.tenant_id = tenant_id;
        self
    }
    // SPDX-SnippetEnd

    pub fn with_revoke_cleanup(mut self, revoke_cleanup: RevokeCleanup) -> Self {
        self.revoke_cleanup = revoke_cleanup;
        self
    }
}

impl<C: CurrentObject, N: SerializableObject> IntoOperations for ObjectIndexBuilder<C, N> {
    fn build(self, batch: &mut BatchBuilder) -> trc::Result<()> {
        match (self.current, self.changes) {
            (None, Some(changes)) => {
                // Insertion
                for item in changes.index_values() {
                    // SPDX-SnippetBegin
                    // SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
                    // SPDX-License-Identifier: LicenseRef-SEL
                    #[cfg(feature = "enterprise")]
                    build_index(
                        batch,
                        item,
                        self.changed_by,
                        self.tenant_id,
                        true,
                        self.pending_id,
                    );
                    // SPDX-SnippetEnd
                    #[cfg(not(feature = "enterprise"))]
                    build_index(batch, item, self.changed_by, true, self.pending_id);
                }
                changes.serialize_into(batch, self.pending_id)?;
            }
            (Some(current), Some(changes)) => {
                // Update
                current.assert(batch);
                for (current, change) in current.index_values().zip(changes.index_values()) {
                    if current != change
                        || (self.pending_id.is_some()
                            && matches!(
                                change,
                                IndexValue::ParentProperty { .. } | IndexValue::Claim(_)
                            ))
                    {
                        // SPDX-SnippetBegin
                        // SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
                        // SPDX-License-Identifier: LicenseRef-SEL
                        #[cfg(feature = "enterprise")]
                        merge_index(
                            batch,
                            current,
                            change,
                            self.changed_by,
                            self.tenant_id,
                            self.revoke_cleanup,
                            self.pending_id,
                        )?;
                        // SPDX-SnippetEnd
                        #[cfg(not(feature = "enterprise"))]
                        merge_index(
                            batch,
                            current,
                            change,
                            self.changed_by,
                            self.revoke_cleanup,
                            self.pending_id,
                        )?;
                    } else {
                        match current {
                            IndexValue::LogContainer { sync_collection } => {
                                batch.log_container_update(sync_collection);
                            }
                            IndexValue::LogItem {
                                sync_collection,
                                prefix,
                            } => {
                                batch.log_item_update(sync_collection, prefix);
                            }
                            _ => (),
                        }
                    }
                }
                changes.serialize_into(batch, self.pending_id)?;
            }
            (Some(current), None) => {
                // Deletion
                current.assert(batch);
                for item in current.index_values() {
                    // SPDX-SnippetBegin
                    // SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
                    // SPDX-License-Identifier: LicenseRef-SEL
                    #[cfg(feature = "enterprise")]
                    build_index(batch, item, self.changed_by, self.tenant_id, false, None);
                    // SPDX-SnippetEnd
                    #[cfg(not(feature = "enterprise"))]
                    build_index(batch, item, self.changed_by, false, None);
                }
                current.clear(batch);
            }
            (None, None) => unreachable!(),
        }

        Ok(())
    }
}

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../../../stalwart-tests/unit/common/src/storage/index/tests.rs"]
mod tests;
