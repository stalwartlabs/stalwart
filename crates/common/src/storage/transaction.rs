/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{Server, cache::invalidate::CacheInvalidationBuilder, ipc::PushNotification};
use std::time::Duration;
use store::{
    IterateParams, Key, LogKey, Subspace, U64_LEN,
    write::{
        AnyClass, AssignedIds, BatchBuilder, ChangedCollection, LogCollection, QueueNotify,
        ValueClass, key::DeserializeBigEndian,
    },
};
use trc::AddContext;
use types::{
    collection::{ChangeGroup, SyncCollection},
    type_state::{DataType, StateChange},
};
use utils::{
    map::{bitmap::Bitmap, vec_map::VecMap},
    snowflake::SnowflakeIdGenerator,
};

impl Server {
    pub async fn commit_batch(&self, mut builder: BatchBuilder) -> trc::Result<AssignedIds> {
        let mut assigned_ids = match self.store().write_batch(&mut builder).await {
            Ok(assigned_ids) => assigned_ids,
            Err(err) => {
                if let Some(changes) = builder.changes() {
                    if err.is_partial_write() {
                        for (account_id, changed) in &changes {
                            for collection in changed
                                .changed_containers
                                .into_iter()
                                .chain(changed.changed_items)
                            {
                                self.inner.mark_cache_stale(*account_id, collection);
                            }
                        }
                    }
                    self.invalidate_share_grantees(&changes).await;
                }
                return Err(err);
            }
        };
        self.inner.mark_caches_stale_from(&assigned_ids);

        if let Some(hash) = builder.last_archive_hash() {
            assigned_ids.push_archive_hash(hash);
        }

        let queues = builder.queue_notify();
        if queues != QueueNotify::default() {
            self.notify_queues(queues).await;
        }

        if let Some(changes) = builder.changes() {
            self.invalidate_share_grantees(&changes).await;
            let mut group_types =
                [Bitmap::<DataType>::default(); SyncCollection::MAX_CHANGE_GROUP as usize + 1];

            for (account_id, changed_collections) in changes {
                group_types.fill(Bitmap::default());

                for (changed_collection, is_container) in changed_collections
                    .changed_containers
                    .into_iter()
                    .map(|collection| (collection, true))
                    .chain(
                        changed_collections
                            .changed_items
                            .into_iter()
                            .map(|collection| (collection, false)),
                    )
                {
                    if let Some(data_type) =
                        DataType::try_from_sync(changed_collection, is_container)
                    {
                        group_types[changed_collection.change_group().to_u8() as usize]
                            .insert(data_type);
                    }
                }

                for (group, types) in group_types.iter().enumerate() {
                    if !types.is_empty() {
                        self.broadcast_push_notification(PushNotification::StateChange(
                            StateChange {
                                account_id,
                                change_id: assigned_ids
                                    .last_change_id(account_id, ChangeGroup::from_u8(group as u8)),
                                types: *types,
                            },
                        ))
                        .await;
                    }
                }

                if let Some(change_id) = changed_collections.share_notification_id {
                    self.broadcast_push_notification(PushNotification::StateChange(StateChange {
                        account_id,
                        change_id,
                        types: Bitmap::from_iter([DataType::ShareNotification]),
                    }))
                    .await;
                }
            }
        }

        Ok(assigned_ids)
    }

    async fn invalidate_share_grantees(&self, changes: &VecMap<u32, ChangedCollection>) {
        let mut acl_changes = CacheInvalidationBuilder::default();
        for (account_id, _) in changes
            .iter()
            .filter(|(_, changed)| changed.share_notification_id.is_some())
        {
            self.invalidate_grantee(&mut acl_changes, *account_id).await;
        }
        if let Err(err) = self.invalidate_caches(acl_changes).await {
            trc::error!(err.caused_by(trc::location!()));
        }
    }

    pub async fn delete_changes(
        &self,
        account_id: u32,
        max_entries: Option<usize>,
        max_duration: Option<Duration>,
    ) -> trc::Result<()> {
        if let Some(max_entries) = max_entries {
            for sync_collection in [
                SyncCollection::Email,
                SyncCollection::Thread,
                SyncCollection::Identity,
                SyncCollection::EmailSubmission,
                SyncCollection::SieveScript,
                SyncCollection::FileNode,
                SyncCollection::AddressBook,
                SyncCollection::Calendar,
                SyncCollection::CalendarEventNotification,
            ] {
                let Some(first_change_id) = self
                    .truncate_change_log(account_id, sync_collection.into(), max_entries)
                    .await?
                else {
                    continue;
                };

                if let Some(vanished_collection) =
                    sync_collection.vanished_collection().map(u8::from)
                {
                    self.store()
                        .delete_range(
                            LogKey {
                                account_id,
                                collection: vanished_collection,
                                change_id: 0,
                            },
                            LogKey {
                                account_id,
                                collection: vanished_collection,
                                change_id: first_change_id,
                            },
                        )
                        .await
                        .caused_by(trc::location!())?;
                }
            }
        }

        if let Some(max_duration) = max_duration {
            self.store()
                .delete_range(
                    LogKey {
                        account_id,
                        collection: SyncCollection::ShareNotification.into(),
                        change_id: 0,
                    },
                    LogKey {
                        account_id,
                        collection: SyncCollection::ShareNotification.into(),
                        change_id: SnowflakeIdGenerator::from_duration(max_duration)
                            .unwrap_or_default(),
                    },
                )
                .await
                .caused_by(trc::location!())?;
        }
        Ok(())
    }

    pub async fn truncate_change_log(
        &self,
        account_id: u32,
        collection: LogCollection,
        max_entries: usize,
    ) -> trc::Result<Option<u64>> {
        let mut first_change_id = 0;
        let mut num_changes = 0;

        self.store()
            .iterate(
                IterateParams::new(
                    collection.log_key(account_id, 0),
                    collection.log_key(account_id, u64::MAX),
                )
                .descending()
                .no_values()
                .limit(max_entries.saturating_add(1)),
                |key, _| {
                    first_change_id = key.deserialize_be_u64(key.len() - U64_LEN)?;
                    num_changes += 1;

                    Ok(num_changes <= max_entries)
                },
            )
            .await
            .caused_by(trc::location!())?;

        if num_changes <= max_entries {
            return Ok(None);
        }

        let first_key = collection.log_key(account_id, first_change_id);
        let mut batch = BatchBuilder::new();
        batch.with_account_id(account_id).set(
            ValueClass::Any(AnyClass {
                subspace: Subspace::Logs,
                key: first_key.serialize(0),
            }),
            Vec::new(),
        );
        self.store()
            .write_batch(&mut batch)
            .await
            .caused_by(trc::location!())?;

        self.store()
            .delete_range(collection.log_key(account_id, 0), first_key)
            .await
            .caused_by(trc::location!())?;

        Ok(Some(first_change_id))
    }
}
