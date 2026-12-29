/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::{BookFailure, BookWriter};
use crate::api::set::RecordOutcome;
use common::sharing::EffectiveAcl;
use groupware::{
    contact::{AddressBook, container::AddressBookContents},
    removal::ContainerRemoval,
};
use jmap_proto::{error::set::SetError, method::set::SetResponse, object::addressbook};
use store::{
    ValueKey,
    write::{Archive, ArchiveBytes},
};
use trc::AddContext;
use types::{acl::Acl, collection::Collection, id::Id};

impl BookWriter<'_> {
    pub(super) async fn destroy(
        &mut self,
        ids: Vec<Id>,
        remove_contents: bool,
        response: &mut SetResponse<addressbook::AddressBook>,
    ) -> trc::Result<Vec<u32>> {
        let mut destroyed = Vec::new();
        if ids.is_empty() {
            return Ok(destroyed);
        }
        let cleanup = self
            .server
            .preload_container_cleanup(
                self.changed_by,
                self.account_id,
                Collection::AddressBook,
                &ids.iter()
                    .map(|id| id.document_id())
                    .filter(|&document_id| {
                        self.cache
                            .container_resource_by_id(document_id)
                            .is_some_and(|book| !book.metadata_kinds().is_empty())
                    })
                    .collect(),
            )
            .await
            .caused_by(trc::location!())?;

        let mut archives = Vec::with_capacity(ids.len());
        for id in ids {
            let document_id = id.document_id();
            let result = self
                .removable_book(document_id, remove_contents)
                .await
                .map(|archive| {
                    archives.push(archive);
                    destroyed.push(document_id);
                });
            response.record_destroy(id, result)?;
        }

        AddressBookContents::new(
            self.server,
            self.changed_by,
            self.account_id,
            self.cache,
            &destroyed,
        )
        .remove_address_books(
            &ContainerRemoval::new(self.server, self.changed_by, self.account_id)
                .with_cleanup(&cleanup)
                .keep_default(),
            &archives,
            &mut self.batch,
        )
        .await
        .caused_by(trc::location!())?;
        Ok(destroyed)
    }

    async fn removable_book(
        &self,
        document_id: u32,
        remove_contents: bool,
    ) -> Result<Archive<ArchiveBytes>, BookFailure> {
        if !self.cache.has_container_id(&document_id) {
            return Err(SetError::not_found().into());
        }
        let archive = self
            .server
            .store()
            .get_value::<Archive<ArchiveBytes>>(ValueKey::archive(
                self.account_id,
                Collection::AddressBook,
                document_id,
            ))
            .await
            .caused_by(trc::location!())?
            .ok_or_else(SetError::not_found)?;
        let book = archive
            .to_unarchived::<AddressBook>()
            .caused_by(trc::location!())?;

        if self.is_shared {
            let acl = book.inner.acls.effective_acl(self.access_token);
            if !acl.contains_any([Acl::Read, Acl::ReadItems].into_iter()) {
                return Err(SetError::not_found().into());
            }
            if !acl.contains(Acl::Delete) {
                return Err(SetError::forbidden()
                    .with_description("You are not allowed to delete this address book.")
                    .into());
            }
        }
        if !remove_contents && self.cache.children_ids(document_id).next().is_some() {
            return Err(SetError::address_book_has_contents().into());
        }

        Ok(archive)
    }
}
