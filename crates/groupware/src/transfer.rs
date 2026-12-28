/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::metadata::containers::MetadataCopy;
use common::{DavName, GroupwareResources, auth::AccessToken};

#[derive(Debug, Clone, Copy)]
pub struct TransferSource {
    pub account_id: u32,
    pub document_id: u32,
    pub container_id: u32,
}

#[derive(Debug, Clone, Copy)]
pub struct TransferTarget<'x> {
    pub account_id: u32,
    pub container_id: u32,
    pub name: &'x str,
    pub overwritten: Option<u32>,
    pub resources: &'x GroupwareResources,
}

#[derive(Debug)]
pub enum TransferMode {
    Copy,
    Move { vanished_path: String },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TransferCase {
    Unchanged,
    Rename { name_idx: usize },
    Unlink { name_idx: usize },
    Refile { name_idx: usize },
    Link,
    NewDocument,
}

impl TransferTarget<'_> {
    pub(crate) fn dav_name(&self) -> DavName {
        DavName {
            name: self.name.to_string(),
            parent_id: self.container_id,
        }
    }

    pub(crate) fn metadata_copy(&self, access_token: &AccessToken) -> MetadataCopy {
        MetadataCopy::from_rights((!access_token.is_member(self.account_id)).then(|| {
            self.resources
                .container_acl(access_token, self.container_id)
        }))
    }

    pub(crate) fn already_holds(
        &self,
        container_ids: impl IntoIterator<Item = u32>,
        from: &TransferSource,
    ) -> bool {
        self.account_id == from.account_id
            && container_ids
                .into_iter()
                .any(|container_id| container_id == self.container_id)
    }

    pub(crate) fn overwritten_other(&self, from: &TransferSource) -> Option<u32> {
        self.overwritten.filter(|document_id| {
            self.account_id != from.account_id || *document_id != from.document_id
        })
    }

    pub(crate) fn overwritten_uid(&self, from: &TransferSource) -> Option<&str> {
        self.overwritten_other(from)
            .and_then(|document_id| self.resources.item_by_id(document_id))
            .and_then(|item| item.uid())
            .filter(|uid| !uid.is_empty())
    }

    pub(crate) fn overwritten_path(&self) -> Option<String> {
        self.overwritten.and_then(|document_id| {
            self.resources
                .format_resource_path_by_parent(document_id, self.container_id)
        })
    }
}

impl TransferMode {
    pub(crate) fn is_move(&self) -> bool {
        matches!(self, TransferMode::Move { .. })
    }
}

impl TransferCase {
    pub fn new(
        container_ids: impl IntoIterator<Item = u32>,
        from: &TransferSource,
        to: &TransferTarget<'_>,
        mode: &TransferMode,
    ) -> Option<Self> {
        let is_same_account = from.account_id == to.account_id;
        let is_linked = is_same_account && to.overwritten == Some(from.document_id);
        let name_idx = match mode {
            TransferMode::Copy if is_linked => return Some(TransferCase::Unchanged),
            TransferMode::Copy if is_same_account => return Some(TransferCase::Link),
            TransferMode::Copy => return Some(TransferCase::NewDocument),
            TransferMode::Move { .. } => container_ids
                .into_iter()
                .position(|container_id| container_id == from.container_id)?,
        };

        Some(if !is_same_account {
            TransferCase::NewDocument
        } else if from.container_id == to.container_id {
            TransferCase::Rename { name_idx }
        } else if is_linked {
            TransferCase::Unlink { name_idx }
        } else {
            TransferCase::Refile { name_idx }
        })
    }

    pub fn adds_to_container(self) -> bool {
        matches!(
            self,
            TransferCase::Refile { .. } | TransferCase::Link | TransferCase::NewDocument
        )
    }

    pub fn leaves_container(self) -> bool {
        matches!(
            self,
            TransferCase::Refile { .. } | TransferCase::Unlink { .. }
        )
    }

    pub fn apply(self, names: &mut Vec<DavName>, to: &TransferTarget<'_>) {
        match self {
            TransferCase::Rename { name_idx } => {
                if let Some(name) = names.get_mut(name_idx) {
                    name.name = to.name.to_string();
                }
            }
            TransferCase::Unlink { name_idx } => {
                names.swap_remove(name_idx);
            }
            TransferCase::Refile { name_idx } => {
                names.swap_remove(name_idx);
                names.push(to.dav_name());
            }
            TransferCase::Link => names.push(to.dav_name()),
            TransferCase::Unchanged | TransferCase::NewDocument => {}
        }
    }
}
