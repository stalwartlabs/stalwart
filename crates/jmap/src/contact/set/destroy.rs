/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::{CardFailure, CardSet};
use crate::{api::set::RecordOutcome, contact::error::ContactRejection};
use common::storage::metadata::ContainerCleanup;
use groupware::contact::{ContactCard, delete::CardDelete};
use jmap_proto::{error::set::SetError, method::set::SetResponse, object::contact};
use store::{
    ValueKey,
    roaring::RoaringBitmap,
    write::{Archive, ArchiveBytes},
};
use trc::AddContext;
use types::{
    collection::{Collection, VanishedCollection},
    id::Id,
};

impl CardSet<'_> {
    pub(super) async fn destroy(
        &mut self,
        ids: Vec<Id>,
        response: &mut SetResponse<contact::ContactCard>,
    ) -> trc::Result<()> {
        let cleanup = self
            .server
            .preload_container_cleanup(
                self.changed_by,
                self.account_id,
                Collection::ContactCard,
                &ids.iter()
                    .map(|id| id.document_id())
                    .filter(|&document_id| {
                        self.cache
                            .item_by_id(document_id)
                            .is_some_and(|item| !item.metadata_kinds().is_empty())
                    })
                    .collect(),
            )
            .await
            .caused_by(trc::location!())?;
        let mut destroyed = RoaringBitmap::new();
        for id in ids {
            let document_id = id.document_id();
            let result = if destroyed.contains(document_id) {
                Err(SetError::not_found().into())
            } else {
                self.destroy_card(document_id, &cleanup).await
            };
            if result.is_ok() {
                destroyed.insert(document_id);
            }
            response.record_destroy(id, result)?;
        }
        Ok(())
    }

    async fn destroy_card(
        &mut self,
        document_id: u32,
        cleanup: &ContainerCleanup,
    ) -> Result<(), CardFailure> {
        self.assert_readable(document_id)?;
        let archive = self
            .server
            .store()
            .get_value::<Archive<ArchiveBytes>>(ValueKey::archive(
                self.account_id,
                Collection::ContactCard,
                document_id,
            ))
            .await
            .caused_by(trc::location!())?
            .ok_or_else(SetError::not_found)?;
        let contact_card = archive
            .to_unarchived::<ContactCard>()
            .caused_by(trc::location!())?;
        if let Some(can_remove) = &self.can_remove
            && let Some(address_book_id) = contact_card
                .inner
                .names
                .iter()
                .map(|name| name.parent_id.to_native())
                .find(|address_book_id| !can_remove.contains(*address_book_id))
        {
            return Err(ContactRejection::RemoveNotAllowed(address_book_id).into());
        }

        self.batch.with_account_id(self.account_id);
        for path in self.cache.format_resource_paths_by_id(document_id) {
            self.batch
                .log_vanished_item(VanishedCollection::AddressBook, path);
        }
        CardDelete::new(
            self.server,
            self.changed_by,
            self.account_id,
            document_id,
            contact_card,
        )
        .with_cleanup(cleanup)
        .remove(&mut self.batch)
        .await
        .caused_by(trc::location!())?;
        Ok(())
    }
}
