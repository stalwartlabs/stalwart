/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{
    Disposal,
    contact::{
        ArchivedContactCard, ContactCard, ContactCardContent,
        delete::CardDelete,
        writer::{CardUids, CardWriteError, CardWriteResult, is_same_uid},
    },
    metadata::containers::{CopiedMetadata, ItemQuota},
    transfer::{TransferCase, TransferMode, TransferSource, TransferTarget},
    write::ItemWrite,
};
use common::{Server, auth::AccessToken, storage::dav::CachedUid};
use registry::schema::enums::StorageQuota;
use store::{
    ValueKey,
    write::{Archive, ArchiveBytes, BatchBuilder},
};
use trc::AddContext;
use types::{
    collection::{Collection, VanishedCollection},
    field::ContactField,
};

pub struct CardTransfer<'x> {
    server: &'x Server,
    access_token: &'x AccessToken,
    from: TransferSource,
    to: TransferTarget<'x>,
    mode: TransferMode,
}

impl<'x> CardTransfer<'x> {
    pub fn new(
        server: &'x Server,
        access_token: &'x AccessToken,
        from: TransferSource,
        to: TransferTarget<'x>,
        mode: TransferMode,
    ) -> Self {
        CardTransfer {
            server,
            access_token,
            from,
            to,
            mode,
        }
    }

    pub async fn commit(self) -> CardWriteResult<()> {
        let stored = self
            .stored(self.from.account_id, self.from.document_id)
            .await?
            .ok_or(CardWriteError::NotFound)?;
        let card = stored
            .to_unarchived::<ContactCard>()
            .caused_by(trc::location!())?;
        let case = TransferCase::new(
            card.inner.addressbook_ids(),
            &self.from,
            &self.to,
            &self.mode,
        )
        .ok_or(CardWriteError::NotFound)?;
        if case == TransferCase::Unchanged {
            return Ok(());
        }
        if self
            .to
            .overwritten_uid(&self.from)
            .is_some_and(|uid| !is_same_uid(uid, &card.inner.uid.cached_uid()))
        {
            return Err(CardWriteError::UidChanged(self.to.overwritten_path()));
        }
        if case.adds_to_container() && !card.inner.uid.is_empty() {
            self.to.resources.assert_unique_card_uid(
                self.to.container_id,
                &card.inner.uid,
                self.to.overwritten,
            )?;
        }
        if case.adds_to_container()
            && self
                .to
                .already_holds(card.inner.addressbook_ids(), &self.from)
        {
            return Err(CardWriteError::UidConflict {
                document_id: self.from.document_id,
                href: self
                    .to
                    .resources
                    .format_resource_path_by_parent(self.from.document_id, self.to.container_id)
                    .unwrap_or_default(),
            });
        }

        let server = self.server;
        let mut batch = BatchBuilder::new();
        let freed = self.delete_overwritten(&mut batch).await?;
        if case == TransferCase::NewDocument {
            self.write_document(card, freed, &mut batch).await?;
        } else {
            self.write_names(case, card, &mut batch).await?;
        }

        server
            .commit_batch(batch)
            .await
            .caused_by(trc::location!())?;
        Ok(())
    }

    async fn write_names(
        self,
        case: TransferCase,
        card: Archive<&ArchivedContactCard>,
        batch: &mut BatchBuilder,
    ) -> CardWriteResult<()> {
        let TransferSource {
            account_id,
            document_id,
            ..
        } = self.from;
        let mut new_card = card
            .deserialize::<ContactCard>()
            .caused_by(trc::location!())?;
        case.apply(&mut new_card.names, &self.to);
        if case == TransferCase::Link
            && new_card.names.len() > self.server.core.groupware.max_address_books_per_card
        {
            return Err(CardWriteError::Forbidden);
        }
        let changed_by = self
            .server
            .charged_to(self.access_token.changed_by(), account_id)
            .await
            .caused_by(trc::location!())?;
        if let TransferMode::Move { vanished_path } = self.mode {
            batch
                .with_account_id(account_id)
                .log_vanished_item(VanishedCollection::AddressBook, vanished_path);
        }
        new_card
            .update_meta(
                ItemWrite::new(changed_by, account_id, document_id),
                card,
                batch,
            )
            .caused_by(trc::location!())?;
        Ok(())
    }

    async fn write_document(
        self,
        card: Archive<&ArchivedContactCard>,
        freed: Option<u64>,
        batch: &mut BatchBuilder,
    ) -> CardWriteResult<()> {
        let CardTransfer {
            server,
            access_token,
            from,
            to,
            mode,
        } = self;
        let metadata = CopiedMetadata::read_as(
            server,
            from.account_id,
            Collection::ContactCard,
            from.document_id,
            card.inner.metadata_kinds(),
            to.metadata_copy(access_token),
            mode.is_move(),
        )
        .await?;
        let content = server
            .store()
            .get_value::<Archive<ArchiveBytes>>(ValueKey::property(
                from.account_id,
                Collection::ContactCard,
                from.document_id,
                ContactField::Content,
            ))
            .await
            .caused_by(trc::location!())?
            .ok_or(CardWriteError::NotFound)?;
        let new_content = content
            .deserialize::<ContactCardContent>()
            .caused_by(trc::location!())?;
        let mut new_card = card
            .deserialize::<ContactCard>()
            .caused_by(trc::location!())?;
        new_card.names = vec![to.dav_name()];
        new_card.set_metadata_kinds(metadata.kinds());
        let growth = (u64::from(card.inner.size.to_native()) + metadata.stored_len())
            .saturating_sub(freed.unwrap_or_default());

        let mut vacated_account_id = None;
        if let TransferMode::Move { vanished_path } = mode {
            if card.inner.names.len() == 1 {
                vacated_account_id = Some(from.account_id);
            }
            let changed_by = server
                .charged_to(access_token.changed_by(), from.account_id)
                .await
                .caused_by(trc::location!())?;
            let cleanup = metadata.source_cleanup(server, changed_by).await?;
            CardDelete::new(server, changed_by, from.account_id, from.document_id, card)
                .with_content(Some(content))
                .with_cleanup(&cleanup)
                .with_disposal(Disposal::Discard)
                .remove_from(&[from.container_id], Some(vanished_path), batch)
                .await
                .caused_by(trc::location!())?;
        }

        let to_account = server.account(to.account_id).await?;
        if freed.is_none() {
            server.assert_object_quota(&to_account, StorageQuota::MaxContactCards, 1, || {
                to.resources.resources.count(false)
            })?;
        }
        server
            .limit_item_quota(&to_account, vacated_account_id, growth, batch)
            .await?;
        let document_id = batch.reserve_document_id(to.account_id, Collection::ContactCard);
        metadata
            .write(server, to.account_id, document_id, batch)
            .await?;
        new_card
            .insert(
                new_content,
                server.core.groupware.vcard_version,
                ItemWrite::new(
                    access_token.changed_by().charged_to(&to_account),
                    to.account_id,
                    document_id,
                ),
                batch,
            )
            .caused_by(trc::location!())?;
        Ok(())
    }

    async fn delete_overwritten(&self, batch: &mut BatchBuilder) -> trc::Result<Option<u64>> {
        let TransferTarget {
            account_id,
            container_id,
            ..
        } = self.to;
        let Some(document_id) = self.to.overwritten_other(&self.from) else {
            return Ok(None);
        };
        let Some(stored) = self.stored(account_id, document_id).await? else {
            return Ok(None);
        };
        let card = stored
            .to_unarchived::<ContactCard>()
            .caused_by(trc::location!())?;
        let freed = (card.inner.names.len() == 1).then(|| card.inner.size.to_native().into());
        let changed_by = self
            .server
            .charged_to(self.access_token.changed_by(), account_id)
            .await
            .caused_by(trc::location!())?;
        CardDelete::new(self.server, changed_by, account_id, document_id, card)
            .remove_from(&[container_id], None, batch)
            .await
            .caused_by(trc::location!())?;
        Ok(freed)
    }

    async fn stored(
        &self,
        account_id: u32,
        document_id: u32,
    ) -> trc::Result<Option<Archive<ArchiveBytes>>> {
        self.server
            .store()
            .get_value::<Archive<ArchiveBytes>>(ValueKey::archive(
                account_id,
                Collection::ContactCard,
                document_id,
            ))
            .await
            .caused_by(trc::location!())
    }
}
