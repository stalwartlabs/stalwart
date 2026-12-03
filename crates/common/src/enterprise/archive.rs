/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: LicenseRef-SEL
 *
 * This file is subject to the Stalwart Enterprise License Agreement (SEL) and
 * is NOT open source software.
 *
 */

use crate::Server;
use registry::{
    schema::{
        prelude::{ObjectType, Property},
        structs::ArchivedItem,
    },
    types::{EnumImpl, ObjectImpl, datetime::UTCDateTime, id::ObjectId},
};
use std::time::Duration;
use store::{
    SerializeInfallible,
    write::{BatchBuilder, BlobLink, BlobOp, RegistryClass, ValueClass, blob::BlobLinkValue, now},
};
use types::{blob::BlobId, blob_hash::BlobHash, collection::Collection};

const ARCHIVE_UPLOAD_HOLD: u64 = 300;

#[derive(Debug, Clone, Copy, Default)]
pub struct DeletedItemsRetention {
    pub email: Option<Duration>,
    pub calendar_event: Option<Duration>,
    pub contact_card: Option<Duration>,
    pub file_node: Option<Duration>,
    pub sieve_script: Option<Duration>,
}

impl DeletedItemsRetention {
    pub fn get(&self, collection: Collection) -> Option<Duration> {
        match collection {
            Collection::Email => self.email,
            Collection::CalendarEvent => self.calendar_event,
            Collection::ContactCard => self.contact_card,
            Collection::FileNode => self.file_node,
            Collection::SieveScript => self.sieve_script,
            _ => None,
        }
    }
}

pub struct ArchiveSlot {
    pub blob_id: BlobId,
    pub archived_at: UTCDateTime,
    pub archived_until: UTCDateTime,
}

impl Server {
    pub fn deleted_items_retention(&self, collection: Collection) -> Option<Duration> {
        self.core
            .enterprise
            .as_ref()
            .and_then(|enterprise| enterprise.deleted_items_retention.get(collection))
    }

    pub async fn archive_contents(
        &self,
        batch: &mut BatchBuilder,
        account_id: u32,
        retention: Duration,
        contents: &[u8],
        item: impl FnOnce(ArchiveSlot) -> ArchivedItem,
    ) -> trc::Result<()> {
        let (hash, hold) = self
            .hold_blob(
                account_id,
                BlobHash::generate(contents),
                contents,
                ARCHIVE_UPLOAD_HOLD,
                &self.core.blob.file,
            )
            .await?;
        hold.release(batch);
        self.archive_blob(
            batch,
            account_id,
            now() + retention.as_secs(),
            hash,
            contents.len() as u64,
            item,
        );
        Ok(())
    }

    pub fn archive_blob(
        &self,
        batch: &mut BatchBuilder,
        account_id: u32,
        until: u64,
        hash: BlobHash,
        size: u64,
        item: impl FnOnce(ArchiveSlot) -> ArchivedItem,
    ) {
        let item = item(ArchiveSlot {
            blob_id: BlobId::new(hash.clone(), Default::default()),
            archived_at: UTCDateTime::now(),
            archived_until: UTCDateTime::from_timestamp(until as i64),
        });
        self.archive_item(batch, account_id, hash, size, until, &item);
    }

    pub fn archive_item(
        &self,
        batch: &mut BatchBuilder,
        account_id: u32,
        hash: BlobHash,
        size: u64,
        until: u64,
        item: &ArchivedItem,
    ) {
        let object_id = ObjectType::ArchivedItem.to_id();
        let item_id = self.inner.data.registry_id_gen.generate();
        batch
            .with_account_id(account_id)
            .set(
                BlobOp::Link {
                    hash,
                    to: BlobLink::Temporary { until },
                },
                BlobLinkValue::new(size)
                    .with_object_id(ObjectId::new(ObjectType::ArchivedItem, item_id.into())),
            )
            .set(
                ValueClass::Registry(RegistryClass::Index {
                    index_id: Property::AccountId.to_id(),
                    object_id,
                    item_id,
                    key: (account_id as u64).serialize(),
                }),
                vec![],
            )
            .set(
                ValueClass::Registry(RegistryClass::Item { object_id, item_id }),
                item.to_pickled_vec(),
            );
    }
}
