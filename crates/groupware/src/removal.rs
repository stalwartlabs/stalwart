/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{calendar::ArchivedCalendar, contact::ArchivedAddressBook};
use common::{
    GroupwareResources, Server,
    auth::ChangedBy,
    storage::{
        index::{IndexableObject, ObjectIndexBuilder},
        metadata::ContainerCleanup,
    },
};
use store::write::{Archive, BatchBuilder};
use trc::AddContext;
use types::{
    collection::{Collection, VanishedCollection},
    field::PrincipalField,
    metadata::MetadataKinds,
};

#[derive(Clone, Copy)]
enum DefaultRole {
    Cleared,
    Kept,
    PassedTo(u32),
}

#[derive(Clone, Copy)]
pub struct ContainerRemoval<'x> {
    pub(crate) server: &'x Server,
    pub(crate) changed_by: ChangedBy,
    pub(crate) account_id: u32,
    cleanup: Option<&'x ContainerCleanup>,
    default_role: DefaultRole,
    pub(crate) in_one_commit: bool,
    pub(crate) in_bulk: bool,
}

pub trait StoredContainer {
    const COLLECTION: Collection;
    const VANISHED: VanishedCollection;
    const DEFAULT_ID: PrincipalField;
}

impl StoredContainer for ArchivedCalendar {
    const COLLECTION: Collection = Collection::Calendar;
    const VANISHED: VanishedCollection = VanishedCollection::Calendar;
    const DEFAULT_ID: PrincipalField = PrincipalField::DefaultCalendarId;
}

impl StoredContainer for ArchivedAddressBook {
    const COLLECTION: Collection = Collection::AddressBook;
    const VANISHED: VanishedCollection = VanishedCollection::AddressBook;
    const DEFAULT_ID: PrincipalField = PrincipalField::DefaultAddressBookId;
}

impl<'x> ContainerRemoval<'x> {
    pub fn new(server: &'x Server, changed_by: ChangedBy, account_id: u32) -> Self {
        ContainerRemoval {
            server,
            changed_by,
            account_id,
            cleanup: None,
            default_role: DefaultRole::Cleared,
            in_one_commit: false,
            in_bulk: false,
        }
    }

    pub fn with_cleanup(mut self, cleanup: &'x ContainerCleanup) -> Self {
        self.cleanup = Some(cleanup);
        self
    }

    pub fn in_one_commit(mut self, in_one_commit: bool) -> Self {
        self.in_one_commit = in_one_commit;
        self
    }

    pub fn in_bulk(mut self, in_bulk: bool) -> Self {
        self.in_bulk = in_bulk;
        self
    }

    pub fn keep_default(mut self) -> Self {
        self.default_role = DefaultRole::Kept;
        self
    }

    pub fn pass_default_to(mut self, document_id: u32) -> Self {
        self.default_role = DefaultRole::PassedTo(document_id);
        self
    }

    pub(crate) fn log_vanishing<T: StoredContainer>(
        &self,
        resources: &GroupwareResources,
        document_ids: &[u32],
        batch: &mut BatchBuilder,
    ) {
        for path in document_ids
            .iter()
            .filter_map(|document_id| resources.container_resource_path_by_id(*document_id))
        {
            batch.log_vanishing_path(
                self.account_id,
                T::VANISHED,
                resources.format_resource(path),
            );
        }
    }

    pub async fn remove<T: StoredContainer>(
        &self,
        document_id: u32,
        container: Archive<&T>,
        path: Option<String>,
        batch: &mut BatchBuilder,
    ) -> trc::Result<()>
    where
        for<'y> &'y T: IndexableObject,
    {
        self.release_metadata(
            T::COLLECTION,
            document_id,
            container.inner.metadata_kinds(),
            batch,
        )
        .await?;

        batch
            .with_account_id(self.account_id)
            .with_collection(T::COLLECTION)
            .with_document(document_id)
            .custom(
                ObjectIndexBuilder::<_, ()>::new()
                    .with_changed_by(self.changed_by)
                    .with_current(container),
            )
            .caused_by(trc::location!())?;
        if let Some(path) = path {
            batch.log_vanished_item(T::VANISHED, path);
        }
        if !self.in_one_commit {
            batch.commit_point();
        }

        if !matches!(self.default_role, DefaultRole::Kept) {
            batch
                .with_account_id(self.account_id)
                .with_collection(Collection::Principal)
                .with_document(0);
        }
        match self.default_role {
            DefaultRole::Cleared => {
                batch.clear_if_equals(T::DEFAULT_ID, document_id);
            }
            DefaultRole::PassedTo(default_id) => {
                batch.replace_if_equals(T::DEFAULT_ID, document_id, default_id);
            }
            DefaultRole::Kept => {}
        }

        Ok(())
    }

    pub(crate) async fn release_metadata(
        &self,
        collection: Collection,
        document_id: u32,
        kinds: MetadataKinds,
        batch: &mut BatchBuilder,
    ) -> trc::Result<()> {
        let empty;
        let cleanup = match self.cleanup {
            Some(cleanup) => cleanup,
            None => {
                empty = ContainerCleanup::empty(collection);
                &empty
            }
        };
        self.server
            .release_or_read(
                cleanup,
                batch,
                self.changed_by,
                self.account_id,
                document_id,
                kinds,
            )
            .await
            .caused_by(trc::location!())
    }
}
