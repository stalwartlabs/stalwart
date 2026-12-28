/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{
    DestroyArchive, cache::GroupwareCache, calendar::CalendarEventNotification, write::ItemWrite,
};
use common::{Server, auth::AccountCache};
use registry::schema::enums::StorageQuota;
use std::sync::Arc;
use store::{
    IndexKey, IterateParams, U32_LEN, ValueKey,
    write::{Archive, ArchiveBytes, BatchBuilder, key::DeserializeBigEndian},
};
use trc::AddContext;
use types::{collection::Collection, field::CalendarNotificationField};

pub struct NotificationQuota {
    account_id: u32,
    usage: Option<NotificationUsage>,
}

struct NotificationUsage {
    account: Arc<AccountCache>,
    limit: Option<usize>,
    stored: usize,
    created: usize,
    expired: usize,
    cursor: Option<NotificationCursor>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct NotificationCursor {
    created: [u8; CREATED_LEN],
    document_id: u32,
}

const CREATED_LEN: usize = std::mem::size_of::<i64>();

impl NotificationCursor {
    async fn oldest(
        server: &Server,
        account_id: u32,
        after: Option<Self>,
    ) -> trc::Result<Option<Self>> {
        let mut oldest = None;
        let (from_created, from_document_id) = after.as_ref().map_or((&[][..], 0), |after| {
            (&after.created[..], after.document_id)
        });
        server
            .store()
            .iterate(
                IterateParams::new(
                    IndexKey {
                        account_id,
                        collection: Collection::CalendarEventNotification.into(),
                        document_id: from_document_id,
                        field: CalendarNotificationField::Created.into(),
                        key: from_created,
                    },
                    IndexKey {
                        account_id,
                        collection: Collection::CalendarEventNotification.into(),
                        document_id: u32::MAX,
                        field: CalendarNotificationField::Created.into(),
                        key: &u64::MAX.to_be_bytes()[..],
                    },
                )
                .no_values()
                .ascending()
                .limit(1 + usize::from(after.is_some())),
                |key, _| {
                    let document_id = key.deserialize_be_u32(key.len() - U32_LEN)?;
                    if after.is_some_and(|after| after.document_id == document_id) {
                        return Ok(true);
                    }
                    oldest = Some(Self {
                        created: key
                            .deserialize_be_u64(key.len().saturating_sub(U32_LEN + CREATED_LEN))?
                            .to_be_bytes(),
                        document_id,
                    });
                    Ok(false)
                },
            )
            .await
            .caused_by(trc::location!())?;
        Ok(oldest)
    }
}

impl NotificationQuota {
    pub fn new(account_id: u32) -> Self {
        NotificationQuota {
            account_id,
            usage: None,
        }
    }

    pub(crate) async fn reserve(
        &mut self,
        server: &Server,
        size: u64,
        batch: &mut BatchBuilder,
    ) -> trc::Result<bool> {
        let account_id = self.account_id;
        let usage = match &mut self.usage {
            Some(usage) => usage,
            usage @ None => usage.insert(NotificationUsage::load(server, account_id).await?),
        };

        match server.has_available_quota(&usage.account, size).await {
            Ok(()) => {}
            Err(err) if err.matches(trc::EventType::Limit(trc::LimitEvent::Quota)) => {
                return Ok(false);
            }
            // SPDX-SnippetBegin
            // SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
            // SPDX-License-Identifier: LicenseRef-SEL
            #[cfg(feature = "enterprise")]
            Err(err) if err.matches(trc::EventType::Limit(trc::LimitEvent::TenantQuota)) => {
                return Ok(false);
            }
            // SPDX-SnippetEnd
            Err(err) => return Err(err.caused_by(trc::location!())),
        }

        if let Some(limit) = usage.limit
            && usage.stored + usage.created >= limit + usage.expired
        {
            if limit == 0 {
                return Ok(false);
            }
            let Some(cursor) = NotificationCursor::oldest(server, account_id, usage.cursor).await?
            else {
                return Ok(false);
            };
            let document_id = cursor.document_id;
            if let Some(notification) = server
                .store()
                .get_value::<Archive<ArchiveBytes>>(ValueKey::archive(
                    account_id,
                    Collection::CalendarEventNotification,
                    document_id,
                ))
                .await
                .caused_by(trc::location!())?
            {
                DestroyArchive(
                    notification
                        .to_unarchived::<CalendarEventNotification>()
                        .caused_by(trc::location!())?,
                )
                .delete(
                    ItemWrite::new(usage.account.changed_by(), account_id, document_id),
                    batch,
                )
                .caused_by(trc::location!())?;
            }
            usage.expired += 1;
            usage.cursor = Some(cursor);
        }

        usage.created += 1;
        Ok(true)
    }
}

impl NotificationUsage {
    async fn load(server: &Server, account_id: u32) -> trc::Result<Self> {
        let account = server
            .account(account_id)
            .await
            .caused_by(trc::location!())?;
        let limit =
            server.object_quota_limit(&account, StorageQuota::MaxCalendarEventNotifications);
        let stored = match limit {
            Some(limit) => server
                .count_documents(account_id, Collection::CalendarEventNotification, limit)
                .await
                .caused_by(trc::location!())?,
            None => 0,
        };
        Ok(NotificationUsage {
            account,
            limit,
            stored,
            created: 0,
            expired: 0,
            cursor: None,
        })
    }
}
