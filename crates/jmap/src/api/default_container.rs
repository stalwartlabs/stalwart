/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use common::{GroupwareResources, Server};
use jmap_proto::{method::set::SetResponse, object::JmapObject};
use jmap_tools::Value;
use store::{
    ValueKey,
    write::{AssignedIds, BatchBuilder, PendingId, ValueClass},
};
use trc::AddContext;
use types::{
    collection::{Collection, SyncCollection},
    field::PrincipalField,
    id::Id,
};

#[derive(Debug, Clone, Copy)]
pub struct DefaultContainer {
    account_id: u32,
    collection: Collection,
    sync_collection: SyncCollection,
    field: PrincipalField,
}

#[derive(Debug)]
pub struct ChangedDefault {
    current: PendingId,
    previous: Option<u32>,
}

impl DefaultContainer {
    pub fn address_book(account_id: u32) -> Self {
        DefaultContainer {
            account_id,
            collection: Collection::AddressBook,
            sync_collection: SyncCollection::AddressBook,
            field: PrincipalField::DefaultAddressBookId,
        }
    }

    pub fn calendar(account_id: u32) -> Self {
        DefaultContainer {
            account_id,
            collection: Collection::Calendar,
            sync_collection: SyncCollection::Calendar,
            field: PrincipalField::DefaultCalendarId,
        }
    }

    pub async fn stored(&self, server: &Server) -> trc::Result<Option<u32>> {
        server
            .store()
            .get_value::<u32>(ValueKey {
                account_id: self.account_id,
                collection: Collection::Principal.into(),
                document_id: 0,
                class: ValueClass::Property(self.field.into()),
            })
            .await
            .caused_by(trc::location!())
    }

    pub async fn change(
        &self,
        server: &Server,
        cache: &GroupwareResources,
        current: PendingId,
        destroyed: &[u32],
        batch: &mut BatchBuilder,
    ) -> trc::Result<Option<ChangedDefault>> {
        let previous = self
            .stored(server)
            .await?
            .or_else(|| cache.document_ids(true).min());
        let assigned = match current {
            PendingId::Assigned(document_id) if Some(document_id) == previous => return Ok(None),
            PendingId::Assigned(document_id) => Some(document_id),
            PendingId::Slot(_) => None,
        };
        let previous = previous.filter(|document_id| !destroyed.contains(document_id));

        batch
            .with_account_id(self.account_id)
            .with_collection(Collection::Principal)
            .with_document(0)
            .set(self.field, current);
        for document_id in assigned.into_iter().chain(previous) {
            batch
                .with_collection(self.collection)
                .with_document(document_id)
                .log_container_update(self.sync_collection);
        }
        Ok(Some(ChangedDefault { current, previous }))
    }

    pub fn clear_destroyed(&self, destroyed: &[u32], batch: &mut BatchBuilder) {
        if destroyed.is_empty() {
            return;
        }
        batch
            .with_account_id(self.account_id)
            .with_collection(Collection::Principal)
            .with_document(0);
        for &document_id in destroyed {
            batch.clear_if_equals(self.field, document_id);
        }
    }
}

impl ChangedDefault {
    pub fn report<T: JmapObject>(
        self,
        assigned_ids: &AssignedIds,
        property: T::Property,
        response: &mut SetResponse<T>,
    ) {
        let current = self.current.resolve(assigned_ids);
        response.add_server_set_property(Id::from(current), property.clone(), Value::Bool(true));
        if let Some(previous) = self.previous.filter(|previous| *previous != current) {
            response.add_server_set_property(Id::from(previous), property, Value::Bool(false));
        }
    }
}
