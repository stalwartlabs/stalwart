/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

mod patch;

pub(crate) use groupware::metadata::containers::{
    ContainerRequest, ContainerWrites, DeadContainers,
};
pub(crate) use patch::{DeadPatch, DeadWrite, DisplayName};

use common::storage::metadata::MetadataLog;
use store::write::PendingId;
use types::{collection::Collection, metadata::MetadataKinds};

#[derive(Debug, Clone, Copy)]
pub(crate) struct DeadTarget {
    pub account_id: u32,
    pub collection: Collection,
    pub document_id: PendingId,
    pub kinds: MetadataKinds,
    pub log: MetadataLog,
}

impl DeadTarget {
    pub fn item(
        account_id: u32,
        collection: Collection,
        document_id: impl Into<PendingId>,
        kinds: MetadataKinds,
    ) -> Self {
        DeadTarget {
            account_id,
            collection,
            document_id: document_id.into(),
            kinds,
            log: MetadataLog::Item { prefix: None },
        }
    }

    pub fn container(
        account_id: u32,
        collection: Collection,
        document_id: impl Into<PendingId>,
        kinds: MetadataKinds,
    ) -> Self {
        DeadTarget {
            account_id,
            collection,
            document_id: document_id.into(),
            kinds,
            log: MetadataLog::Container,
        }
    }
}
