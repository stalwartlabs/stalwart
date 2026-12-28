/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{
    cache::contents::ContainerContents,
    contact::{AddressBook, ArchivedAddressBook, ContactCard, delete::CardDelete},
    removal::ContainerRemoval,
};
use common::{
    GroupwareResources, Server,
    auth::ChangedBy,
    storage::{batch::MAX_BATCH_DOCUMENTS, index::ObjectIndexBuilder},
};
use store::{
    roaring::RoaringBitmap,
    write::{Archive, ArchiveBytes, BatchBuilder, PendingId, now},
};
use trc::AddContext;
use types::{collection::Collection, field::ContactField};

impl AddressBook {
    pub fn insert(
        self,
        changed_by: ChangedBy,
        account_id: u32,
        document_id: impl Into<PendingId>,
        batch: &mut BatchBuilder,
    ) -> trc::Result<&mut BatchBuilder> {
        let mut book = self;
        let now = now() as i64;
        book.modified = now;
        book.created = now;

        batch
            .with_account_id(account_id)
            .with_collection(Collection::AddressBook)
            .with_pending_document(document_id.into())
            .custom(
                ObjectIndexBuilder::<(), _>::new()
                    .with_changes(book)
                    .with_changed_by(changed_by),
            )
            .map(|b| b.commit_point())
    }

    pub fn update<'x>(
        self,
        changed_by: ChangedBy,
        book: Archive<&ArchivedAddressBook>,
        account_id: u32,
        document_id: u32,
        batch: &'x mut BatchBuilder,
    ) -> trc::Result<&'x mut BatchBuilder> {
        let mut new_book = self;
        new_book.modified = now() as i64;

        batch
            .with_account_id(account_id)
            .with_collection(Collection::AddressBook)
            .with_document(document_id)
            .custom(
                ObjectIndexBuilder::new()
                    .with_current(book)
                    .with_changes(new_book)
                    .with_changed_by(changed_by),
            )
            .map(|b| b.commit_point())
    }
}

pub struct AddressBookContents<'x> {
    server: &'x Server,
    changed_by: ChangedBy,
    account_id: u32,
    resources: &'x GroupwareResources,
    addressbook_ids: &'x [u32],
    except: RoaringBitmap,
}

impl<'x> AddressBookContents<'x> {
    pub fn new(
        server: &'x Server,
        changed_by: ChangedBy,
        account_id: u32,
        resources: &'x GroupwareResources,
        addressbook_ids: &'x [u32],
    ) -> Self {
        AddressBookContents {
            server,
            changed_by,
            account_id,
            resources,
            addressbook_ids,
            except: RoaringBitmap::new(),
        }
    }

    pub fn except(mut self, document_ids: &[u32]) -> Self {
        self.except = document_ids.iter().collect();
        self
    }

    pub async fn remove_address_books(
        self,
        removal: &ContainerRemoval<'_>,
        address_books: &[Archive<ArchiveBytes>],
        batch: &mut BatchBuilder,
    ) -> trc::Result<()> {
        let resources = self.resources;
        let addressbook_ids = self.addressbook_ids;
        removal.log_vanishing::<ArchivedAddressBook>(resources, addressbook_ids, batch);
        self.remove(batch).await?;
        for (&document_id, address_book) in addressbook_ids.iter().zip(address_books) {
            let path = resources
                .container_resource_path_by_id(document_id)
                .map(|resource| resources.format_resource(resource));
            removal
                .remove(
                    document_id,
                    address_book
                        .to_unarchived::<AddressBook>()
                        .caused_by(trc::location!())?,
                    path,
                    batch,
                )
                .await
                .caused_by(trc::location!())?;
        }
        Ok(())
    }

    pub async fn remove(self, batch: &mut BatchBuilder) -> trc::Result<u64> {
        let AddressBookContents {
            server,
            changed_by,
            account_id,
            resources,
            addressbook_ids,
            except,
        } = self;
        let (mut card_ids, mut with_metadata) = resources.contents_of(addressbook_ids);
        if !except.is_empty() {
            card_ids.retain(|document_id| !except.contains(*document_id));
            with_metadata -= &except;
        }
        if card_ids.is_empty() {
            return Ok(0);
        }
        let cleanup = server
            .preload_container_cleanup(
                changed_by,
                account_id,
                Collection::ContactCard,
                &with_metadata,
            )
            .await
            .caused_by(trc::location!())?;
        let mut freed = 0;
        for chunk in card_ids.chunks(MAX_BATCH_DOCUMENTS) {
            let mut archives = server
                .archive_chunk(
                    account_id,
                    Collection::ContactCard,
                    chunk,
                    Some((ContactField::Content.field(), chunk)),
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
                if card
                    .inner
                    .addressbook_ids()
                    .all(|addressbook_id| addressbook_ids.contains(&addressbook_id))
                {
                    freed += u64::from(card.inner.size.to_native());
                }
                CardDelete::new(server, changed_by, account_id, document_id, card)
                    .with_content(archives.take_value(document_id))
                    .with_cleanup(&cleanup)
                    .remove_from(addressbook_ids, None, batch)
                    .await?;
            }
        }

        Ok(freed)
    }
}
