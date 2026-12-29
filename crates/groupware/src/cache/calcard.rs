/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::{
    CachedRecord, ChunkAccumulator, GroupwareCache, loader::CacheLoader, paths::ResourcePaths,
};
use crate::{
    DavResourceName,
    calendar::{
        ArchivedCalendar, ArchivedCalendarEvent, ArchivedCalendarEventNotification, Calendar,
        CalendarEvent, CalendarEventNotification, DIRECT_NOTIFICATION_PARENT_ID,
        EVENT_NOTIFICATION_IS_DIRECT, SCHEDULE_INBOX_ID, SCHEDULE_OUTBOX_ID,
        event::writer::SupportedComponents,
    },
    contact::{AddressBook, ArchivedAddressBook, ArchivedContactCard, ContactCard},
};
use calcard::common::timezone::Tz;
use common::{
    ArenaRef, DavName, GroupwareResource, GroupwareResourceMetadata, GroupwareResources, NO_ID,
    ResourceStore, TinyCalendarPreferences, UpdateLock,
    storage::dav::{CachedUid, ResourceChunkBuilder},
};
use std::sync::Arc;
use trc::AddContext;
use types::{
    acl::AclGrant,
    collection::{Collection, SyncCollection},
    field::Field,
};
use utils::map::bitmap::Bitmap;

impl CacheLoader<'_> {
    pub(super) async fn build_calcard_resources(
        &self,
        access_account_id: u32,
        update_lock: Arc<UpdateLock>,
    ) -> trc::Result<GroupwareResources> {
        let CacheLoader {
            server,
            account_id,
            collection: sync_collection,
        } = *self;
        let is_calendar = matches!(sync_collection, SyncCollection::Calendar);
        let owner_account_info = server.account(account_id).await?;
        let access_account_info = if account_id == access_account_id {
            owner_account_info.clone()
        } else {
            server.account(access_account_id).await?
        };
        let base_path =
            DavResourceName::from(sync_collection).account_base_path(owner_account_info.name());

        let mut is_first_check = true;
        loop {
            let last_change_id = server
                .core
                .storage
                .data
                .get_last_change_id(account_id, sync_collection.into())
                .await
                .caused_by(trc::location!())?
                .unwrap_or_default();
            update_lock.set_revision(last_change_id);

            let mut containers = ChunkAccumulator::default();
            server
                .archives(
                    account_id,
                    sync_collection.collection(true),
                    Field::ARCHIVE,
                    &(),
                    |document_id, archive| {
                        let etag = archive.version.hash().unwrap_or_default();
                        let builder = containers.current();
                        if is_calendar {
                            archive.unarchive::<Calendar>()?.push_record(
                                document_id,
                                etag,
                                builder,
                            );
                        } else {
                            archive.unarchive::<AddressBook>()?.push_record(
                                document_id,
                                etag,
                                builder,
                            );
                        }
                        Ok(true)
                    },
                )
                .await
                .caused_by(trc::location!())?;

            if containers.is_empty() {
                if is_first_check {
                    let created = if is_calendar {
                        server
                            .create_default_calendar(&access_account_info, &owner_account_info)
                            .await
                    } else {
                        server
                            .create_default_addressbook(&access_account_info, &owner_account_info)
                            .await
                    };
                    if let Err(err) = created
                        && !err.is_assertion_failure()
                    {
                        return Err(err);
                    }
                    is_first_check = false;
                    continue;
                } else {
                    let mut cache = GroupwareResources {
                        base_path,
                        paths: Default::default(),
                        resources: ResourceStore::from_sorted(
                            containers.finish(),
                            Vec::new(),
                            false,
                        ),
                        item_change_id: last_change_id,
                        container_change_id: last_change_id,
                        highest_change_id: last_change_id,
                        size: 0,
                        update_lock,
                        verification: Default::default(),
                    };
                    cache.recompute_size();
                    return Ok(cache);
                }
            }

            let mut items = ChunkAccumulator::default();
            server
                .archives(
                    account_id,
                    sync_collection.collection(false),
                    Field::ARCHIVE,
                    &(),
                    |document_id, archive| {
                        let etag = archive.version.hash().unwrap_or_default();
                        let builder = items.current();
                        if is_calendar {
                            archive.unarchive::<CalendarEvent>()?.push_record(
                                document_id,
                                etag,
                                builder,
                            );
                        } else {
                            archive.unarchive::<ContactCard>()?.push_record(
                                document_id,
                                etag,
                                builder,
                            );
                        }
                        Ok(true)
                    },
                )
                .await
                .caused_by(trc::location!())?;

            let resources = ResourceStore::from_sorted(containers.finish(), items.finish(), false);
            let paths = resources.calcard_paths();
            let mut cache = GroupwareResources {
                base_path,
                paths: Arc::new(paths),
                resources,
                item_change_id: last_change_id,
                container_change_id: last_change_id,
                highest_change_id: last_change_id,
                size: 0,
                update_lock,
                verification: Default::default(),
            };
            cache.recompute_size();
            return Ok(cache);
        }
    }

    pub(super) async fn build_scheduling_resources(
        &self,
        update_lock: Arc<UpdateLock>,
    ) -> trc::Result<GroupwareResources> {
        let CacheLoader {
            server, account_id, ..
        } = *self;
        let last_change_id = server
            .core
            .storage
            .data
            .get_last_change_id(account_id, SyncCollection::CalendarEventNotification.into())
            .await
            .caused_by(trc::location!())?
            .unwrap_or_default();

        let account_info = server.account(account_id).await?;
        update_lock.set_revision(last_change_id);

        let mut containers = ChunkAccumulator::default();
        for document_id in [SCHEDULE_OUTBOX_ID, SCHEDULE_INBOX_ID] {
            containers.current().push_scheduling_container(document_id);
        }

        let mut items = ChunkAccumulator::default();
        server
            .archives(
                account_id,
                Collection::CalendarEventNotification,
                Field::ARCHIVE,
                &(),
                |document_id, archive| {
                    archive
                        .unarchive::<CalendarEventNotification>()?
                        .push_record(
                            document_id,
                            archive.version.hash().unwrap_or_default(),
                            items.current(),
                        );
                    Ok(true)
                },
            )
            .await
            .caused_by(trc::location!())?;

        let resources = ResourceStore::from_sorted(containers.finish(), items.finish(), false);
        let paths = resources.scheduling_paths();
        let mut cache = GroupwareResources {
            base_path: DavResourceName::Scheduling.account_base_path(account_info.name()),
            paths: Arc::new(paths),
            resources,
            item_change_id: last_change_id,
            container_change_id: last_change_id,
            highest_change_id: last_change_id,
            size: 0,
            update_lock,
            verification: Default::default(),
        };
        cache.recompute_size();
        Ok(cache)
    }
}

impl CachedRecord for ArchivedCalendar {
    fn push_record(&self, document_id: u32, etag: u32, builder: &mut ResourceChunkBuilder) {
        let name = builder.push_str(self.name.as_str());
        let acls = builder.push_acls(
            &self
                .acls
                .iter()
                .map(|acl| AclGrant {
                    account_id: acl.account_id.to_native(),
                    grants: Bitmap::from(&acl.grants),
                })
                .collect::<Vec<_>>(),
        );
        let preferences = builder.push_prefs(
            &self
                .preferences
                .iter()
                .map(|pref| TinyCalendarPreferences {
                    account_id: pref.account_id.to_native(),
                    flags: pref.flags.to_native(),
                    tz: pref.time_zone.tz().unwrap_or(Tz::UTC),
                })
                .collect::<Vec<_>>(),
        );
        builder.records.push(GroupwareResource {
            document_id,
            data: GroupwareResourceMetadata::Calendar {
                name,
                acls,
                preferences,
                etag,
                metadata: self.metadata_kinds(),
                components: SupportedComponents::cached(self.supported_components.to_native()),
            },
        });
    }
}

impl CachedRecord for ArchivedAddressBook {
    fn push_record(&self, document_id: u32, etag: u32, builder: &mut ResourceChunkBuilder) {
        let name = builder.push_str(self.name.as_str());
        let acls = builder.push_acls(
            &self
                .acls
                .iter()
                .map(|acl| AclGrant {
                    account_id: acl.account_id.to_native(),
                    grants: Bitmap::from(&acl.grants),
                })
                .collect::<Vec<_>>(),
        );
        builder.records.push(GroupwareResource {
            document_id,
            data: GroupwareResourceMetadata::AddressBook {
                name,
                acls,
                etag,
                metadata: self.metadata_kinds(),
            },
        });
    }
}

impl CachedRecord for ArchivedCalendarEvent {
    fn push_record(&self, document_id: u32, _etag: u32, builder: &mut ResourceChunkBuilder) {
        let created_at = self.created.to_native();
        let names = builder.push_names(
            &self
                .names
                .iter()
                .map(|name| DavName {
                    name: name.name.to_string(),
                    parent_id: name.parent_id.to_native(),
                })
                .collect::<Vec<_>>(),
        );
        let uid = builder.push_uid(&self.uid.as_str().cached_uid(), names);
        builder.records.push(GroupwareResource {
            document_id,
            data: GroupwareResourceMetadata::CalendarEvent {
                names,
                start: self.start.to_native(),
                duration: self.duration.to_native(),
                created_at,
                modified_at: self
                    .modified
                    .to_native()
                    .saturating_sub(created_at)
                    .clamp(i32::MIN as i64, i32::MAX as i64) as i32,
                uid,
                etag: self.etag.to_native(),
                flags: self.flags.to_native(),
            },
        });
    }
}

impl CachedRecord for ArchivedContactCard {
    fn push_record(&self, document_id: u32, _etag: u32, builder: &mut ResourceChunkBuilder) {
        let created_at = self.created.to_native();
        let names = builder.push_names(
            &self
                .names
                .iter()
                .map(|name| DavName {
                    name: name.name.to_string(),
                    parent_id: name.parent_id.to_native(),
                })
                .collect::<Vec<_>>(),
        );
        let uid = builder.push_uid(&self.uid.as_str().cached_uid(), names);
        builder.records.push(GroupwareResource {
            document_id,
            data: GroupwareResourceMetadata::ContactCard {
                names,
                created_at,
                modified_at: self
                    .modified
                    .to_native()
                    .saturating_sub(created_at)
                    .clamp(i32::MIN as i64, i32::MAX as i64) as i32,
                uid,
                etag: self.etag.to_native(),
                flags: self.flags.to_native(),
            },
        });
    }
}

impl CachedRecord for ArchivedCalendarEventNotification {
    fn push_record(&self, document_id: u32, _etag: u32, builder: &mut ResourceChunkBuilder) {
        let names = builder.push_names(&[DavName {
            name: format!("{document_id}.ics"),
            parent_id: if self.flags.to_native() & EVENT_NOTIFICATION_IS_DIRECT == 0 {
                SCHEDULE_INBOX_ID
            } else {
                DIRECT_NOTIFICATION_PARENT_ID
            },
        }]);
        let calendar_ids_len = self.calendar_ids.len() as u16;
        let principals = builder.push_principals(self.calendar_ids().chain(self.dismissed_ids()));
        builder.records.push(GroupwareResource {
            document_id,
            data: GroupwareResourceMetadata::CalendarEventNotification {
                names,
                created_at: self.created.to_native(),
                event_id: self
                    .event_id
                    .as_ref()
                    .map(|v| v.to_native())
                    .unwrap_or(u32::MAX),
                etag: self.etag.to_native(),
                changed_by: self.changed_by_id(),
                principals,
                calendar_ids_len,
                flags: self.flags.to_native(),
            },
        });
    }
}

trait SchedulingContainers {
    fn push_scheduling_container(&mut self, document_id: u32);
}

impl SchedulingContainers for ResourceChunkBuilder {
    fn push_scheduling_container(&mut self, document_id: u32) {
        self.records.push(GroupwareResource {
            document_id,
            data: GroupwareResourceMetadata::CalendarEventNotification {
                names: ArenaRef::default(),
                created_at: 0,
                event_id: u32::MAX,
                etag: 0,
                changed_by: NO_ID,
                principals: ArenaRef::default(),
                calendar_ids_len: 0,
                flags: 0,
            },
        });
    }
}

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../../stalwart-tests/unit/groupware/src/cache/calcard/tests.rs"]
mod tests;
