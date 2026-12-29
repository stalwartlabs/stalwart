/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{DestroyArchive, calendar::CalendarEventNotification, write::ItemWrite};
use common::Server;
use store::{
    IndexKey, IterateParams, U32_LEN,
    roaring::RoaringBitmap,
    write::{BatchBuilder, key::DeserializeBigEndian, now},
};
use trc::AddContext;
use types::{
    collection::Collection,
    field::{CalendarNotificationField, Field},
};

pub trait ItipAutoExpunge: Sync + Send {
    fn itip_auto_expunge(
        &self,
        account_id: u32,
        hold_period: u64,
    ) -> impl Future<Output = trc::Result<()>> + Send;
}

impl ItipAutoExpunge for Server {
    async fn itip_auto_expunge(&self, account_id: u32, hold_period: u64) -> trc::Result<()> {
        let mut destroy_ids = RoaringBitmap::new();
        let expire_before = (now().saturating_sub(hold_period) as i64).to_be_bytes();
        self.store()
            .iterate(
                IterateParams::new(
                    IndexKey {
                        account_id,
                        collection: Collection::CalendarEventNotification.into(),
                        document_id: 0,
                        field: CalendarNotificationField::Created.into(),
                        key: &[][..],
                    },
                    IndexKey {
                        account_id,
                        collection: Collection::CalendarEventNotification.into(),
                        document_id: 0,
                        field: CalendarNotificationField::Created.into(),
                        key: &expire_before[..],
                    },
                )
                .no_values()
                .ascending(),
                |key, _| {
                    destroy_ids.insert(key.deserialize_be_u32(key.len() - U32_LEN)?);

                    Ok(true)
                },
            )
            .await
            .caused_by(trc::location!())?;

        if destroy_ids.is_empty() {
            return Ok(());
        }

        trc::event!(
            Store(trc::StoreEvent::AutoExpunge),
            AccountId = account_id,
            Collection = Collection::CalendarEventNotification.as_str(),
            Total = destroy_ids.len(),
        );

        let mut batch = BatchBuilder::new();
        let changed_by = self
            .account(account_id)
            .await
            .caused_by(trc::location!())?
            .changed_by();

        self.archives(
            account_id,
            Collection::CalendarEventNotification,
            Field::ARCHIVE,
            &destroy_ids,
            |document_id, event_| {
                let event = event_
                    .to_unarchived::<CalendarEventNotification>()
                    .caused_by(trc::location!())?;
                DestroyArchive(event)
                    .delete(
                        ItemWrite::new(changed_by, account_id, document_id),
                        &mut batch,
                    )
                    .caused_by(trc::location!())?;
                Ok(true)
            },
        )
        .await
        .caused_by(trc::location!())?;

        self.commit_batch(batch).await.caused_by(trc::location!())?;

        Ok(())
    }
}
