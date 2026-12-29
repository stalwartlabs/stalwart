/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use common::{
    GroupwareResources, Server,
    auth::{AccessToken, AccountInfo, ChangedBy},
};
use std::sync::Arc;
use store::write::{Archive, BatchBuilder, PendingId, Slot};
use types::collection::Collection;

#[derive(Clone, Copy)]
pub struct WriteContext<'x> {
    pub server: &'x Server,
    pub access_token: &'x AccessToken,
    pub account_id: u32,
    pub resources: &'x Arc<GroupwareResources>,
    pub account_info: &'x AccountInfo,
}

#[derive(Clone, Copy)]
pub struct ItemWrite {
    pub changed_by: ChangedBy,
    pub account_id: u32,
    pub document_id: PendingId,
    pub parent_slot: Option<Slot>,
}

pub struct StoredItem<'x, T, C> {
    pub item: Archive<&'x T>,
    pub content: &'x C,
}

impl ItemWrite {
    pub fn new(changed_by: ChangedBy, account_id: u32, document_id: impl Into<PendingId>) -> Self {
        ItemWrite {
            changed_by,
            account_id,
            document_id: document_id.into(),
            parent_slot: None,
        }
    }

    pub fn with_parent_slot(mut self, parent_slot: Option<Slot>) -> Self {
        self.parent_slot = parent_slot;
        self
    }

    pub(crate) fn select<'b>(
        &self,
        collection: Collection,
        batch: &'b mut BatchBuilder,
    ) -> &'b mut BatchBuilder {
        batch
            .with_account_id(self.account_id)
            .with_collection(collection)
            .with_pending_document(self.document_id)
    }
}

impl WriteContext<'_> {
    pub fn is_owner(&self) -> bool {
        self.access_token.is_member(self.account_id)
    }

    pub fn personal_id(&self, collection: Collection) -> u32 {
        self.access_token.personal_id(self.account_id, collection)
    }

    pub fn changed_by(&self) -> ChangedBy {
        self.access_token
            .changed_by()
            .charged_to(self.account_info.account())
    }

    pub fn quota_limited_batch(&self) -> BatchBuilder {
        let mut batch = BatchBuilder::new();
        batch.with_account_id(self.account_id);
        self.server
            .limit_disk_quota(&mut batch, self.account_info.account());
        batch
    }
}
