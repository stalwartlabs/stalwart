/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{
    index_queue::reindex::reindex_account,
    task_manager::{outcome::Outcome, tasks::rebuild_shares::RebuildSharesTask},
};
// SPDX-SnippetBegin
// SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
// SPDX-License-Identifier: LicenseRef-SEL
#[cfg(feature = "enterprise")]
use crate::index_queue::reindex::reindex_telemetry;
#[cfg(feature = "enterprise")]
use store::BlobStore;
// SPDX-SnippetEnd
use common::{
    KV_ACME, KV_GREYLIST, KV_LOCK_DAV, KV_LOCK_QUEUE_MESSAGE, KV_LOCK_TASK, KV_OAUTH,
    KV_OAUTH_CIMD, KV_QUOTA_BLOB, KV_RATE_LIMIT_AUTH, KV_RATE_LIMIT_CIMD, KV_RATE_LIMIT_CONTACT,
    KV_RATE_LIMIT_HTTP_ANONYMOUS, KV_RATE_LIMIT_HTTP_AUTHENTICATED, KV_RATE_LIMIT_IMAP,
    KV_RATE_LIMIT_LOITER, KV_RATE_LIMIT_RCPT, KV_RATE_LIMIT_SCAN, KV_RATE_LIMIT_SMTP, Server,
    storage::index::ObjectIndexBuilder,
};
use email::{
    cache::MessageCacheFetch,
    message::{
        delete::EmailDeletion,
        messagedata::{EmailMessageData, MessageData, PendingMessageData},
    },
    sieve::SieveScript,
};
#[cfg(feature = "exchange")]
use exchange::ExchangeCleanup;
use groupware::{
    calendar::{Calendar, CalendarEvent, CalendarEventNotification},
    contact::{AddressBook, ContactCard},
    file::FileNode,
};
use registry::{
    schema::{
        enums::{StorageQuota, TaskAccountMaintenanceType, TaskStoreMaintenanceType},
        prelude::{Object, ObjectInner, ObjectType, Property},
        structs::{DataRetention, Task, TaskAccountMaintenance, TaskStatus, TaskStoreMaintenance},
    },
    types::EnumImpl,
};
// SPDX-SnippetBegin
// SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
// SPDX-License-Identifier: LicenseRef-SEL
#[cfg(feature = "enterprise")]
use registry::schema::{enums::TaskTenantMaintenanceType, structs::TaskTenantMaintenance};
// SPDX-SnippetEnd
use smtp::reporting::index::ExternalReportIndex;
use std::time::Instant;
use store::{
    ValueKey,
    backup::BackupParams,
    rand::{self},
    registry::{RegistryFilter, RegistryQuery},
    roaring::RoaringBitmap,
    write::{
        Archive, ArchiveBytes, BatchBuilder, RegistryClass, ValueClass,
        blob_codec::{BlobEncryption, BlobOpts},
        now,
    },
};
use trc::{AddContext, StoreEvent};
use types::{
    collection::Collection,
    field::{EmailField, Field, MailboxField},
    id::Id,
};

pub(crate) trait MaintenanceTask: Sync + Send {
    fn store_maintenance(
        &self,
        task: &TaskStoreMaintenance,
    ) -> impl Future<Output = Outcome> + Send;
    fn account_maintenance(
        &self,
        task: &TaskAccountMaintenance,
    ) -> impl Future<Output = Outcome> + Send;
    // SPDX-SnippetBegin
    // SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
    // SPDX-License-Identifier: LicenseRef-SEL
    #[cfg(feature = "enterprise")]
    fn tenant_maintenance(
        &self,
        task: &TaskTenantMaintenance,
    ) -> impl Future<Output = Outcome> + Send;
    // SPDX-SnippetEnd
}

impl MaintenanceTask for Server {
    async fn store_maintenance(&self, task: &TaskStoreMaintenance) -> Outcome {
        match store_maintenance(self, task).await {
            Ok(outcome) => outcome,
            Err(err) => {
                let result = Outcome::error(&err);
                trc::error!(err.details("Failed to perform store maintenance task"));
                result
            }
        }
    }

    async fn account_maintenance(&self, task: &TaskAccountMaintenance) -> Outcome {
        match account_maintenance(self, task).await {
            Ok(outcome) => outcome,
            Err(err) => {
                let result = Outcome::error(&err);
                trc::error!(
                    err.account_id(task.account_id.document_id())
                        .details("Failed to perform account maintenance task")
                );
                result
            }
        }
    }

    // SPDX-SnippetBegin
    // SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
    // SPDX-License-Identifier: LicenseRef-SEL
    #[cfg(feature = "enterprise")]
    async fn tenant_maintenance(&self, task: &TaskTenantMaintenance) -> Outcome {
        match tenant_maintenance(self, task).await {
            Ok(outcome) => outcome,
            Err(err) => {
                let result = Outcome::error(&err);
                trc::error!(err.details("Failed to perform tenant maintenance task"));
                result
            }
        }
    }
    // SPDX-SnippetEnd
}

async fn store_maintenance(server: &Server, task: &TaskStoreMaintenance) -> trc::Result<Outcome> {
    match task.maintenance_type {
        // SPDX-SnippetBegin
        // SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
        // SPDX-License-Identifier: LicenseRef-SEL
        #[cfg(feature = "enterprise")]
        TaskStoreMaintenanceType::ResetTenantQuotas => {
            let mut batch = BatchBuilder::new();
            let now = now() as i64;

            for tenant_id in server
                .registry()
                .query::<RoaringBitmap>(RegistryQuery::new(ObjectType::Tenant))
                .await?
            {
                #[cfg(stalwart_tests)]
                let status = TaskStatus::at(now);

                #[cfg(not(stalwart_tests))]
                let status =
                    TaskStatus::at(now + rand::RngExt::random_range(&mut rand::rng(), 0..=300));

                batch.schedule_task(Task::TenantMaintenance(TaskTenantMaintenance {
                    tenant_id: tenant_id.into(),
                    maintenance_type: TaskTenantMaintenanceType::RecalculateQuota,
                    status,
                }));

                if batch.is_large_batch() {
                    server.commit_batch(batch).await?;
                    batch = BatchBuilder::new();
                }
            }

            if !batch.is_empty() {
                server.commit_batch(batch).await?;
            }
        }
        // SPDX-SnippetEnd
        TaskStoreMaintenanceType::ReindexAccounts
        | TaskStoreMaintenanceType::PurgeAccounts
        | TaskStoreMaintenanceType::ResetUserQuotas => {
            let mut batch = BatchBuilder::new();
            let now = now() as i64;
            let maintenance_type = match task.maintenance_type {
                TaskStoreMaintenanceType::ReindexAccounts => TaskAccountMaintenanceType::Reindex,
                TaskStoreMaintenanceType::PurgeAccounts => TaskAccountMaintenanceType::Purge,
                TaskStoreMaintenanceType::ResetUserQuotas => {
                    TaskAccountMaintenanceType::RecalculateQuota
                }
                _ => unreachable!(),
            };
            for account_id in server
                .registry()
                .query::<RoaringBitmap>(RegistryQuery::new(ObjectType::Account))
                .await?
            {
                #[cfg(stalwart_tests)]
                let status = TaskStatus::at(now);

                #[cfg(not(stalwart_tests))]
                let status =
                    TaskStatus::at(now + rand::RngExt::random_range(&mut rand::rng(), 0..=300));

                batch.schedule_task(Task::AccountMaintenance(TaskAccountMaintenance {
                    account_id: account_id.into(),
                    maintenance_type,
                    status,
                }));

                if batch.is_large_batch() {
                    server.commit_batch(batch).await?;
                    batch = BatchBuilder::new();
                }
            }

            if !batch.is_empty() {
                server.commit_batch(batch).await?;
            }
        }
        // SPDX-SnippetBegin
        // SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
        // SPDX-License-Identifier: LicenseRef-SEL
        #[cfg(feature = "enterprise")]
        TaskStoreMaintenanceType::ReindexTelemetry => {
            reindex_telemetry(server).await?;
        }
        #[cfg(feature = "enterprise")]
        TaskStoreMaintenanceType::RepairBlobMirror => {
            if let BlobStore::Mirrored(mirror) = server.blob_store() {
                let started = Instant::now();
                let repaired = mirror.repair().await.caused_by(trc::location!())?;
                if repaired > 0 {
                    trc::event!(
                        Store(StoreEvent::BlobMirrorRepair),
                        Total = repaired,
                        Elapsed = started.elapsed()
                    );
                }
            }
        }
        // SPDX-SnippetEnd
        TaskStoreMaintenanceType::PurgeData => {
            // Delete expired external reports
            let now = now();
            let mut batch = BatchBuilder::new();
            for object in [
                ObjectType::DmarcExternalReport,
                ObjectType::TlsExternalReport,
                ObjectType::ArfExternalReport,
            ] {
                let ids = server
                    .registry()
                    .query::<Vec<Id>>(RegistryQuery::new(object).filter(RegistryFilter::less_than(
                        Property::ExpiresAt,
                        now,
                        false,
                    )))
                    .await?;
                let object_id = object.to_id();
                for id in ids {
                    let item_id = id.id();
                    if let Some(report) = server
                        .store()
                        .get_value::<Object>(ValueKey::from(ValueClass::Registry(
                            RegistryClass::Item { object_id, item_id },
                        )))
                        .await?
                    {
                        match &report.inner {
                            ObjectInner::DmarcExternalReport(report) => {
                                report.write_ops(&mut batch, item_id, false);
                            }
                            ObjectInner::TlsExternalReport(report) => {
                                report.write_ops(&mut batch, item_id, false);
                            }
                            ObjectInner::ArfExternalReport(report) => {
                                report.write_ops(&mut batch, item_id, false);
                            }
                            _ => {}
                        }

                        if batch.is_large_batch() {
                            server.store().write_batch(&mut batch).await?;
                            batch = BatchBuilder::new();
                        }
                    }
                }
            }
            if !batch.is_empty() {
                server.store().write_batch(&mut batch).await?;
            }
            if let Err(err) = scheduling::registry::purge_expired(server).await {
                trc::error!(err.caused_by(trc::location!()));
            }

            let started = Instant::now();

            server
                .store()
                .purge_store()
                .await
                .caused_by(trc::location!())?;

            server
                .registry()
                .purge_dead_nodes()
                .await
                .caused_by(trc::location!())?;

            // SPDX-SnippetBegin
            // SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
            // SPDX-License-Identifier: LicenseRef-SEL
            #[cfg(feature = "enterprise")]
            {
                use common::telemetry::metrics::store::MetricsStore;
                use common::telemetry::tracers::store::TracingStore;

                if let Some(trace_retention) = server
                    .core
                    .enterprise
                    .as_ref()
                    .and_then(|e| e.trace_retention)
                    && server.tracing_store().is_active()
                {
                    server
                        .tracing_store()
                        .purge_spans(trace_retention, server.search_store().into())
                        .await
                        .caused_by(trc::location!())?;
                }

                if let Some(metrics_retention) = server
                    .core
                    .enterprise
                    .as_ref()
                    .and_then(|e| e.metrics_retention)
                    && server.metrics_store().is_active()
                {
                    server
                        .metrics_store()
                        .purge_metrics(metrics_retention)
                        .await
                        .caused_by(trc::location!())?;
                }
            }
            // SPDX-SnippetEnd

            trc::event!(
                Store(StoreEvent::DataStorePurged),
                Elapsed = started.elapsed()
            );
        }
        TaskStoreMaintenanceType::PurgeBlob => {
            if let Some(shard_index) = task.shard_index {
                server
                    .store()
                    .purge_blobs(server.blob_store().clone(), shard_index as u8)
                    .await
                    .caused_by(trc::location!())?;
            } else {
                let mut batch = BatchBuilder::new();
                let now = now() as i64;
                for shard_index in 0..=u8::MAX {
                    batch.schedule_task(Task::StoreMaintenance(TaskStoreMaintenance {
                        maintenance_type: TaskStoreMaintenanceType::PurgeBlob,
                        shard_index: Some(shard_index as u64),
                        status: TaskStatus::at(now),
                    }));

                    if batch.is_large_batch() {
                        server.commit_batch(batch).await?;
                        batch = BatchBuilder::new();
                    }
                }

                if !batch.is_empty() {
                    server.commit_batch(batch).await?;
                }
            }
        }
        TaskStoreMaintenanceType::Backup => {
            let retention = server
                .registry()
                .get(ObjectType::DataRetention.singleton())
                .await
                .caused_by(trc::location!())?
                .map(DataRetention::from)
                .unwrap_or_default();
            let encryption = match retention.backup_encryption_key {
                Some(key_id) => u32::try_from(key_id.id())
                    .ok()
                    .and_then(|id| server.core.blob.keys.get(id))
                    .map(|key| BlobEncryption::Key(key.clone()))
                    .ok_or_else(|| {
                        trc::StoreEvent::NotConfigured
                            .into_err()
                            .details("The backup encryption key is not available")
                    })?,
                None => BlobEncryption::None,
            };
            let params = BackupParams {
                target: retention.backup_target,
                opts: BlobOpts::new(retention.backup_compression, encryption),
                verify: retention.backup_verify.into(),
            };
            let started = Instant::now();
            let info = server
                .store()
                .backup(params)
                .await
                .caused_by(trc::location!())?;

            trc::event!(
                Store(StoreEvent::DataStoreBackedUp),
                Name = info.name,
                Size = info.size,
                Total = info.stored,
                Elapsed = started.elapsed()
            );
        }
        TaskStoreMaintenanceType::RemoveGreylist
        | TaskStoreMaintenanceType::RemoveLockQueueMessage
        | TaskStoreMaintenanceType::RemoveLockTask
        | TaskStoreMaintenanceType::RemoveLockDav
        | TaskStoreMaintenanceType::ResetRateLimiters
        | TaskStoreMaintenanceType::ResetBlobQuotas
        | TaskStoreMaintenanceType::RemoveAuthTokens => {
            #[cfg(stalwart_tests)]
            if let Some(test_var) = task.shard_index {
                use crate::task_manager::outcome::{Failure, RetryClass};

                return Ok(match test_var {
                    0 => Outcome::done(),
                    1 => Outcome::transient("Simulated temporary failure"),
                    2 => Outcome::fatal("Simulated permanent failure"),
                    3 => panic!("Simulated task panic"),
                    4 => Outcome::Obsolete("Simulated obsolete task"),
                    5 => {
                        Outcome::Retry(Failure::new(RetryClass::Contention, "Simulated contention"))
                    }
                    retry_at => Outcome::Retry(Failure::new(
                        RetryClass::Throttled { retry_at },
                        "Simulated throttled failure",
                    )),
                });
            }

            let prefixes = match task.maintenance_type {
                TaskStoreMaintenanceType::RemoveGreylist => &[KV_GREYLIST][..],
                TaskStoreMaintenanceType::RemoveLockQueueMessage => &[KV_LOCK_QUEUE_MESSAGE][..],
                TaskStoreMaintenanceType::RemoveLockTask => &[KV_LOCK_TASK][..],
                TaskStoreMaintenanceType::RemoveLockDav => &[KV_LOCK_DAV][..],
                TaskStoreMaintenanceType::ResetRateLimiters => &[
                    KV_RATE_LIMIT_RCPT,
                    KV_RATE_LIMIT_SCAN,
                    KV_RATE_LIMIT_LOITER,
                    KV_RATE_LIMIT_AUTH,
                    KV_RATE_LIMIT_SMTP,
                    KV_RATE_LIMIT_CONTACT,
                    KV_RATE_LIMIT_HTTP_AUTHENTICATED,
                    KV_RATE_LIMIT_HTTP_ANONYMOUS,
                    KV_RATE_LIMIT_IMAP,
                    KV_RATE_LIMIT_CIMD,
                ][..],
                TaskStoreMaintenanceType::ResetBlobQuotas => &[KV_QUOTA_BLOB][..],
                TaskStoreMaintenanceType::RemoveAuthTokens => {
                    &[KV_ACME, KV_OAUTH, KV_OAUTH_CIMD][..]
                }
                _ => unreachable!(),
            };

            for &prefix in prefixes {
                server
                    .in_memory_store()
                    .key_delete_prefix(&[prefix])
                    .await?;
            }
        }
    }

    Ok(Outcome::done())
}

async fn account_maintenance(
    server: &Server,
    task: &TaskAccountMaintenance,
) -> trc::Result<Outcome> {
    match task.maintenance_type {
        TaskAccountMaintenanceType::Purge => {
            server.purge_account(task.account_id.document_id()).await?;
            #[cfg(feature = "exchange")]
            if server.core.exchange.enabled {
                server
                    .purge_exchange_account(task.account_id.document_id())
                    .await?;
            }
        }
        TaskAccountMaintenanceType::Reindex => {
            reindex_account(server, task.account_id.document_id()).await?;
        }
        TaskAccountMaintenanceType::RecalculateImapUid => {
            reset_imap_uids(server, task.account_id.document_id()).await?;
        }
        TaskAccountMaintenanceType::RecalculateQuota => {
            recalculate_quota(server, task.account_id.document_id()).await?;
        }
        TaskAccountMaintenanceType::RebuildShares => {
            server.rebuild_shares(task.account_id.document_id()).await?;
        }
    }

    Ok(Outcome::done())
}

// SPDX-SnippetBegin
// SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
// SPDX-License-Identifier: LicenseRef-SEL
#[cfg(feature = "enterprise")]
async fn tenant_maintenance(server: &Server, task: &TaskTenantMaintenance) -> trc::Result<Outcome> {
    match task.maintenance_type {
        TaskTenantMaintenanceType::RecalculateQuota => {
            recalculate_tenant_quota(server, task.tenant_id.document_id()).await?;
        }
    }

    Ok(Outcome::done())
}
// SPDX-SnippetEnd

async fn recalculate_quota(server: &Server, account_id: u32) -> trc::Result<()> {
    let mut quota = 0;
    let mut emails = 0;
    let mut events = 0;
    let mut notifications = 0;
    let mut submissions = 0;

    server
        .message_datas(account_id, &(), |_, data| {
            quota += data.size as i64;
            emails += 1;
            Ok(true)
        })
        .await
        .caused_by(trc::location!())?;

    for collection in [
        Collection::Calendar,
        Collection::CalendarEvent,
        Collection::CalendarEventNotification,
        Collection::AddressBook,
        Collection::ContactCard,
        Collection::FileNode,
        Collection::SieveScript,
        Collection::EmailSubmission,
    ] {
        server
            .archives(account_id, collection, Field::ARCHIVE, &(), |_, archive| {
                match collection {
                    Collection::Calendar => {
                        quota += archive.unarchive::<Calendar>()?.size() as i64;
                    }
                    Collection::CalendarEvent => {
                        quota += archive.unarchive::<CalendarEvent>()?.size.to_native() as i64;
                        events += 1;
                    }
                    Collection::CalendarEventNotification => {
                        quota += archive
                            .unarchive::<CalendarEventNotification>()?
                            .size
                            .to_native() as i64;
                        notifications += 1;
                    }
                    Collection::EmailSubmission => {
                        submissions += 1;
                    }
                    Collection::AddressBook => {
                        quota += archive.unarchive::<AddressBook>()?.size() as i64;
                    }
                    Collection::ContactCard => {
                        quota += archive.unarchive::<ContactCard>()?.size.to_native() as i64;
                    }
                    Collection::FileNode => {
                        quota += archive.unarchive::<FileNode>()?.size() as i64;
                    }
                    Collection::SieveScript => {
                        quota += u32::from(archive.unarchive::<SieveScript>()?.size) as i64;
                    }
                    _ => {}
                }
                Ok(true)
            })
            .await
            .caused_by(trc::location!())?;
    }

    quota += server
        .metadata_used_quota(account_id)
        .await
        .caused_by(trc::location!())?;

    let mut batch = BatchBuilder::new();
    batch.with_account_id(account_id);
    for (object, count) in [
        (StorageQuota::MaxEmails, emails),
        (StorageQuota::MaxEmailSubmissions, submissions),
        (StorageQuota::MaxCalendarEvents, events),
        (StorageQuota::MaxCalendarEventNotifications, notifications),
    ] {
        batch
            .clear(ValueClass::ObjectCount(object))
            .add(ValueClass::ObjectCount(object), count);
    }
    batch.clear(ValueClass::Quota).add(ValueClass::Quota, quota);
    server
        .store()
        .write_batch(&mut batch)
        .await
        .caused_by(trc::location!())
        .map(|_| ())
}

// SPDX-SnippetBegin
// SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
// SPDX-License-Identifier: LicenseRef-SEL
#[cfg(feature = "enterprise")]
async fn recalculate_tenant_quota(server: &Server, tenant_id: u32) -> trc::Result<()> {
    let mut quota = 0;
    for account_id in server
        .registry()
        .query::<RoaringBitmap>(
            RegistryQuery::new(ObjectType::Account).with_tenant(tenant_id.into()),
        )
        .await?
    {
        quota += server
            .get_used_quota_account(account_id)
            .await
            .caused_by(trc::location!())?;
    }

    let mut batch = BatchBuilder::new();
    batch
        .clear(ValueClass::TenantQuota(tenant_id))
        .add(ValueClass::TenantQuota(tenant_id), quota);
    server
        .store()
        .write_batch(&mut batch)
        .await
        .caused_by(trc::location!())
        .map(|_| ())
}
// SPDX-SnippetEnd

async fn reset_imap_uids(server: &Server, account_id: u32) -> trc::Result<(u32, u32)> {
    let mut mailbox_count = 0;
    let mut email_count = 0;

    let cache = server
        .get_cached_messages(account_id)
        .await
        .caused_by(trc::location!())?;

    for &mailbox_id in cache.mailboxes.index.keys() {
        let mailbox = server
            .store()
            .get_value::<Archive<ArchiveBytes>>(ValueKey::archive(
                account_id,
                Collection::Mailbox,
                mailbox_id,
            ))
            .await
            .caused_by(trc::location!())?
            .ok_or_else(|| trc::ImapEvent::Error.into_err().caused_by(trc::location!()))?
            .into_deserialized::<email::mailbox::Mailbox>()
            .caused_by(trc::location!())?;
        let mut new_mailbox = mailbox.inner.clone();
        new_mailbox.uid_validity = rand::random::<u32>();
        let mut batch = BatchBuilder::new();
        batch
            .with_account_id(account_id)
            .with_collection(Collection::Mailbox)
            .with_document(mailbox_id)
            .custom(
                ObjectIndexBuilder::new()
                    .with_current(mailbox)
                    .with_changes(new_mailbox),
            )
            .caused_by(trc::location!())?
            .clear(MailboxField::UidCounter);
        server
            .commit_batch(batch)
            .await
            .caused_by(trc::location!())?;
        mailbox_count += 1;
    }

    // Reset all UIDs
    for message_id in cache.emails.iter().map(|i| i.document_id()) {
        let Some(data) = server
            .store()
            .get_value::<MessageData>(ValueKey::archive(account_id, Collection::Email, message_id))
            .await
            .caused_by(trc::location!())?
        else {
            continue;
        };
        let mut new_data = data.clone();
        for uid_mailbox in new_data.mailboxes.iter_mut() {
            uid_mailbox.uid = 0;
        }

        // Prepare write batch
        let mut batch = BatchBuilder::new();
        let uid_slots =
            batch.reserve_uids(account_id, new_data.mailboxes.iter().map(|m| m.mailbox_id));
        batch
            .with_account_id(account_id)
            .with_collection(Collection::Email)
            .with_document(message_id)
            .assert_value(
                ValueClass::Property(EmailField::Archive.into()),
                data.change_id,
            )
            .set(
                EmailField::Archive,
                PendingMessageData {
                    data: new_data,
                    uid_slots,
                    thread_slot: None,
                    change_id: Some(data.change_id),
                },
            );
        server
            .store()
            .write_batch(&mut batch)
            .await
            .caused_by(trc::location!())?;
        email_count += 1;
    }

    Ok((mailbox_count, email_count))
}
