/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{
    DavError,
    common::{
        assert_parent_limit,
        container::{ContainerCopy, ContainerKind, ContainerTransfer, MovedItem},
    },
};
use common::{DavName, storage::index::PresenceFlags};
use groupware::{
    Disposal,
    contact::{
        AddressBook, AddressBookPreferences, ArchivedAddressBook, ArchivedContactCard, ContactCard,
        ContactCardContent, container::AddressBookContents, delete::CardDelete,
    },
    removal::ContainerRemoval,
    write::ItemWrite,
};
use http_proto::HttpResponse;
use hyper::StatusCode;
use store::write::{Archive, ArchiveBytes, BatchBuilder, PendingId};
use trc::AddContext;
use types::{
    collection::{Collection, VanishedCollection},
    field::ContactField,
};

impl ContainerTransfer<'_> {
    pub(super) async fn commit_address_book(self) -> crate::Result<HttpResponse> {
        let book_ = self.read_source(ContainerKind::ADDRESS_BOOK).await?;
        let book = book_
            .to_unarchived::<AddressBook>()
            .caused_by(trc::location!())?;
        if self.is_relocation() {
            return self.relocate_address_book(book).await;
        }

        let server = self.server;
        let (mut copy, items) = self
            .prepare(ContainerKind::ADDRESS_BOOK, book.inner.metadata_kinds())
            .await?;
        let new_book = copy.new_address_book(&book)?;
        let mut batch = BatchBuilder::new();
        copy.remove_overwritten_address_book(&items.kept, &mut batch)
            .await?;

        let to_account_id = copy.transfer.to.account_id;
        let book_id = match copy.transfer.to.overwritten {
            Some(document_id) => PendingId::Assigned(document_id),
            None => {
                PendingId::Slot(batch.reserve_document_id(to_account_id, Collection::AddressBook))
            }
        };
        copy.metadata
            .write(server, to_account_id, book_id, &mut batch)
            .await
            .caused_by(trc::location!())?;
        new_book
            .insert(copy.to_changed_by, to_account_id, book_id, &mut batch)
            .caused_by(trc::location!())?;

        let mut moved = Vec::new();
        for chunk in items.chunks() {
            copy.copy_cards(chunk, book_id, &mut moved, &mut batch)
                .await?;
        }
        copy.assert_quota().await?;
        copy.log_lost_items(&items, &mut batch);

        let copy_commits = batch.commit_point_count();
        if copy.transfer.is_move {
            copy.log_vanishing_source(&mut batch);
            copy.delete_moved_cards(moved, &mut batch).await?;
            copy.delete_source_address_book(book, &mut batch).await?;
        }
        copy.commit(batch, copy_commits, &items).await
    }

    async fn relocate_address_book(
        self,
        book: Archive<&ArchivedAddressBook>,
    ) -> crate::Result<HttpResponse> {
        let server = self.server;
        let account_id = self.from.account_id;
        let document_id = self.from.document_id;
        let mut new_book = book
            .deserialize::<AddressBook>()
            .caused_by(trc::location!())?;
        new_book.name = self.to.name.to_string();

        let changed_by = server
            .charged_to(self.access_token.changed_by(), account_id)
            .await?;
        let mut batch = BatchBuilder::new();
        if let Some(overwritten) = self.to.overwritten {
            if let Some(replaced) = self
                .read_overwritten(ContainerKind::ADDRESS_BOOK, overwritten)
                .await?
            {
                AddressBookContents::new(
                    server,
                    changed_by,
                    account_id,
                    self.to.resources,
                    &[overwritten],
                )
                .remove(&mut batch)
                .await
                .caused_by(trc::location!())?;
                self.log_lost_items(
                    ContainerKind::ADDRESS_BOOK,
                    overwritten,
                    document_id,
                    |_| true,
                    &mut batch,
                );
                ContainerRemoval::new(server, changed_by, account_id)
                    .in_one_commit(true)
                    .pass_default_to(document_id)
                    .remove(
                        overwritten,
                        replaced
                            .to_unarchived::<AddressBook>()
                            .caused_by(trc::location!())?,
                        None,
                        &mut batch,
                    )
                    .await
                    .caused_by(trc::location!())?;
            }
            self.log_moved_items(ContainerKind::ADDRESS_BOOK, &mut batch);
        }
        batch
            .with_account_id(account_id)
            .log_vanished_item(VanishedCollection::AddressBook, self.from.vanished_path);
        new_book
            .update(changed_by, book, account_id, document_id, &mut batch)
            .caused_by(trc::location!())?;
        server
            .commit_batch(batch)
            .await
            .caused_by(trc::location!())?;

        Ok(HttpResponse::new(if self.to.overwritten.is_some() {
            StatusCode::NO_CONTENT
        } else {
            StatusCode::CREATED
        }))
    }
}

impl ContainerCopy<'_> {
    fn new_address_book(&self, source: &Archive<&ArchivedAddressBook>) -> trc::Result<AddressBook> {
        let ContainerTransfer {
            access_token,
            from,
            to,
            ..
        } = &self.transfer;
        let mut book = source
            .deserialize::<AddressBook>()
            .caused_by(trc::location!())?;
        let personal_id = access_token.personal_id(from.account_id, Collection::AddressBook);
        let preference = [personal_id, from.account_id]
            .into_iter()
            .find_map(|account_id| {
                book.preferences
                    .iter()
                    .position(|preferences| preferences.account_id == account_id)
            })
            .map(|idx| book.preferences.swap_remove(idx))
            .unwrap_or_default();
        book.set_metadata_kinds(self.metadata.kinds());
        book.name = to.name.to_string();
        book.subscribers.clear();
        book.acls.clear();
        book.preferences = vec![AddressBookPreferences {
            account_id: to.account_id,
            name: preference.name,
            description: preference.description,
            sort_order: 0,
        }];
        Ok(book)
    }

    async fn remove_overwritten_address_book(
        &mut self,
        kept_card_ids: &[u32],
        batch: &mut BatchBuilder,
    ) -> trc::Result<()> {
        let ContainerTransfer { server, to, .. } = &self.transfer;
        let Some(document_id) = to.overwritten else {
            return Ok(());
        };
        let Some(book_) = self
            .transfer
            .read_overwritten(ContainerKind::ADDRESS_BOOK, document_id)
            .await?
        else {
            return Ok(());
        };
        let book = book_
            .to_unarchived::<AddressBook>()
            .caused_by(trc::location!())?;
        self.replaced_size = AddressBookContents::new(
            server,
            self.to_changed_by,
            to.account_id,
            to.resources,
            &[document_id],
        )
        .except(kept_card_ids)
        .remove(batch)
        .await
        .caused_by(trc::location!())?;
        ContainerRemoval::new(server, self.to_changed_by, to.account_id)
            .keep_default()
            .remove(document_id, book, None, batch)
            .await
            .caused_by(trc::location!())
    }

    async fn delete_source_address_book(
        &mut self,
        book: Archive<&ArchivedAddressBook>,
        batch: &mut BatchBuilder,
    ) -> trc::Result<()> {
        let cleanup = self
            .metadata
            .source_cleanup(self.transfer.server, self.from_changed_by)
            .await
            .caused_by(trc::location!())?;
        let vanished_path = std::mem::take(&mut self.transfer.from.vanished_path);
        let ContainerTransfer { server, from, .. } = &self.transfer;
        ContainerRemoval::new(server, self.from_changed_by, from.account_id)
            .with_cleanup(&cleanup)
            .remove(from.document_id, book, Some(vanished_path), batch)
            .await
            .caused_by(trc::location!())
    }

    async fn copy_cards(
        &mut self,
        chunk: &[u32],
        book_id: PendingId,
        moved: &mut Vec<MovedItem>,
        batch: &mut BatchBuilder,
    ) -> crate::Result<()> {
        let is_cross_account = self.transfer.is_cross_account();
        let mut archives = self
            .transfer
            .server
            .archive_chunk(
                self.transfer.from.account_id,
                Collection::ContactCard,
                chunk,
                is_cross_account.then_some((ContactField::Content.field(), chunk)),
            )
            .await
            .caused_by(trc::location!())?;

        for &document_id in chunk {
            let Some(card_) = archives.take_archive(document_id) else {
                continue;
            };
            let card = card_
                .to_unarchived::<ContactCard>()
                .caused_by(trc::location!())?;
            let Some(name) = self.item_name(&card.inner.names, book_id) else {
                continue;
            };
            if is_cross_account {
                let content = archives
                    .take_value(document_id)
                    .ok_or(DavError::Code(StatusCode::NOT_FOUND))?;
                self.copy_card(document_id, card, &content, name, book_id, batch)
                    .await?;
                if self.transfer.is_move {
                    moved.push(MovedItem {
                        document_id,
                        item: card_,
                        content,
                    });
                }
            } else {
                self.link_card(document_id, card, name, book_id, batch)?;
            }
        }
        Ok(())
    }

    fn link_card(
        &self,
        document_id: u32,
        card: Archive<&ArchivedContactCard>,
        name: DavName,
        book_id: PendingId,
        batch: &mut BatchBuilder,
    ) -> crate::Result<()> {
        let ContainerTransfer { server, from, .. } = &self.transfer;
        let mut new_card = card
            .deserialize::<ContactCard>()
            .caused_by(trc::location!())?;
        self.unlink(&mut new_card.names);
        new_card.names.push(name);
        assert_parent_limit(
            card.inner.names.len(),
            new_card.names.len(),
            server.core.groupware.max_address_books_per_card,
        )?;
        new_card
            .update_meta(
                ItemWrite::new(self.from_changed_by, from.account_id, document_id)
                    .with_parent_slot(book_id.slot()),
                card,
                batch,
            )
            .caused_by(trc::location!())?;
        Ok(())
    }

    async fn copy_card(
        &mut self,
        document_id: u32,
        card: Archive<&ArchivedContactCard>,
        content: &Archive<ArchiveBytes>,
        name: DavName,
        book_id: PendingId,
        batch: &mut BatchBuilder,
    ) -> crate::Result<()> {
        let to_account_id = self.transfer.to.account_id;
        let new_content = content
            .deserialize::<ContactCardContent>()
            .caused_by(trc::location!())?;
        let mut new_card = card
            .deserialize::<ContactCard>()
            .caused_by(trc::location!())?;
        new_card.names = vec![name];
        new_card.set_metadata_kinds(self.item_metadata_kinds(document_id));

        let to_document_id = batch.reserve_document_id(to_account_id, Collection::ContactCard);
        self.write_item_metadata(document_id, to_document_id, batch)
            .await?;
        self.count_item(document_id, new_card.size, card.inner.names.len());
        new_card
            .insert(
                new_content,
                self.transfer.server.core.groupware.vcard_version,
                ItemWrite::new(self.to_changed_by, to_account_id, to_document_id)
                    .with_parent_slot(book_id.slot()),
                batch,
            )
            .caused_by(trc::location!())?;
        Ok(())
    }

    async fn delete_moved_cards(
        &self,
        moved: Vec<MovedItem>,
        batch: &mut BatchBuilder,
    ) -> trc::Result<()> {
        let ContainerTransfer { server, from, .. } = &self.transfer;
        for MovedItem {
            document_id,
            item,
            content,
        } in moved
        {
            let card = item
                .to_unarchived::<ContactCard>()
                .caused_by(trc::location!())?;
            CardDelete::new(
                server,
                self.from_changed_by,
                from.account_id,
                document_id,
                card,
            )
            .with_content(Some(content))
            .with_cleanup(self.item_cleanup())
            .with_disposal(Disposal::Discard)
            .remove_from(&[from.document_id], None, batch)
            .await
            .caused_by(trc::location!())?;
        }
        Ok(())
    }
}
