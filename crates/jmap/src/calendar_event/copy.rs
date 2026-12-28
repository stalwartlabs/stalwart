/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{
    api::{
        copy::{Copied, CopyContext},
        metadata::{
            MetadataPatches, MetadataPreload, MetadataType, MetadataWriter, NewMetadata,
            ObjectMetadata,
        },
        set::{PendingCreates, RejectUncommitted, SetAttempt, SetFailure},
    },
    calendar_event::{
        CalendarSyntheticId, EventValue, UidIndex,
        error::{EventRejection, WriteFailure},
        privacy::{UidCreate, UidPrivacyConflicts},
        server_set::PendingBlobIds,
        set::{CreatedEvent, EventSet, EventSource, UNCOMMITTED_EVENT},
        source::SourceEvents,
        uid::DuplicateCreate,
    },
    changes::state::JmapCacheState,
};
use calcard::jscalendar::JSCalendarProperty;
use common::{Server, auth::AccessToken, storage::dav::CachedUid};
use groupware::{cache::GroupwareCache, write::WriteContext};
use http_proto::HttpSessionData;
use jmap_proto::{
    method::copy::{CopyRequest, CopyResponse, CopySourceId},
    object::calendar_event,
    request::{
        Call, RequestMethod, SetRequestMethod, capability::CapabilityIds, method::MethodObject,
    },
    types::state::State,
};
use jmap_tools::{Key, Value};
use registry::schema::enums::StorageQuota;
use std::{borrow::Cow, sync::Arc};
use trc::AddContext;
use types::{collection::SyncCollection, id::Id, metadata::MetadataKinds};

pub trait JmapCalendarEventCopy: Sync + Send {
    fn calendar_event_copy<'x>(
        &self,
        request: CopyRequest<'x, calendar_event::CalendarEvent>,
        access_token: &AccessToken,
        next_call: &mut Option<Call<RequestMethod<'x>>>,
        session: &HttpSessionData,
        using: CapabilityIds,
    ) -> impl Future<Output = trc::Result<CopyResponse<calendar_event::CalendarEvent>>> + Send;

    fn apply_calendar_event_copy<'x>(
        &self,
        request: CopyRequest<'x, calendar_event::CalendarEvent>,
        access_token: &AccessToken,
        using: CapabilityIds,
        attempt: SetAttempt,
    ) -> impl Future<Output = trc::Result<Copied<'x, calendar_event::CalendarEvent>>> + Send;
}

impl JmapCalendarEventCopy for Server {
    async fn calendar_event_copy<'x>(
        &self,
        request: CopyRequest<'x, calendar_event::CalendarEvent>,
        access_token: &AccessToken,
        next_call: &mut Option<Call<RequestMethod<'x>>>,
        _session: &HttpSessionData,
        using: CapabilityIds,
    ) -> trc::Result<CopyResponse<calendar_event::CalendarEvent>> {
        let (response, destroy_originals) = SetAttempt::run(true, request, |request, attempt| {
            self.apply_calendar_event_copy(request, access_token, using, attempt)
        })
        .await?;
        *next_call = destroy_originals;
        Ok(response)
    }

    async fn apply_calendar_event_copy<'x>(
        &self,
        mut request: CopyRequest<'x, calendar_event::CalendarEvent>,
        access_token: &AccessToken,
        using: CapabilityIds,
        attempt: SetAttempt,
    ) -> trc::Result<Copied<'x, calendar_event::CalendarEvent>> {
        let account_id = request.account_id.document_id();
        let from_account_id = request.from_account_id.document_id();

        request.assert_accounts_differ()?;
        let metadata = ObjectMetadata::new(self, access_token, using, MetadataType::CalendarEvent);
        let sampled = metadata.viewer_change_id(self, account_id).await?;
        let cache = if attempt.reads_current() {
            self.fetch_current_groupware_resources(
                access_token.account_id(),
                account_id,
                SyncCollection::Calendar,
            )
            .await
        } else {
            self.fetch_groupware_resources(
                access_token.account_id(),
                account_id,
                SyncCollection::Calendar,
            )
            .await
        }
        .caused_by(trc::location!())?;
        let old_state = sampled.assert_state(cache.get_state(false), &request.if_in_state)?;
        let mut copy = CopyContext::new(&mut request, old_state);

        let from_sampled = metadata.viewer_change_id(self, from_account_id).await?;
        let from_cache = self
            .fetch_groupware_resources(
                access_token.account_id(),
                from_account_id,
                SyncCollection::Calendar,
            )
            .await
            .caused_by(trc::location!())?;
        from_sampled.assert_state(from_cache.get_state(false), &request.if_from_in_state)?;
        let is_shared = access_token.is_shared(account_id);
        let mut created_slots = PendingCreates::new();
        let mut duplicates: Vec<(String, DuplicateCreate)> = Vec::new();

        let account_info = self
            .account_info(account_id)
            .await
            .caused_by(trc::location!())?;
        let mut source = SourceEvents::new(self, access_token, from_account_id, &from_cache);
        let identities = if is_shared {
            source.identities().await?.clone()
        } else {
            Arc::default()
        };
        let viewer = metadata.viewer();
        let mut metadata_writer = MetadataWriter::new(metadata, account_id);
        let mut preload = MetadataPreload::default();
        let mut creates = Vec::with_capacity(request.create.len());
        for (create_id, mut create) in request.create {
            let source_id = create.take_source_id(JSCalendarProperty::Id);
            let patches = metadata_writer.extract(MetadataPatches::for_create(), &mut create);
            if let (Ok(source_id), Ok(_)) = (&source_id, &patches)
                && !source_id.is_synthetic()
                && source.is_readable(source_id.document_id())
            {
                let document_id = source_id.document_id();
                let kinds = from_cache
                    .item_by_id(document_id)
                    .map_or(MetadataKinds::NONE, |resource| resource.metadata_kinds());
                if viewer.is_some() || !kinds.is_empty() {
                    preload.insert_source(document_id, kinds);
                }
            }
            creates.push((create_id, source_id, create, patches));
        }
        metadata_writer
            .preload(self, from_account_id, preload)
            .await?;
        let uid_index = UidIndex::new(
            &cache,
            creates.iter().filter_map(|(_, source_id, create, _)| {
                match create.as_object_and_get(&Key::Property(JSCalendarProperty::Uid)) {
                    Some(Value::Str(uid)) => Some(uid.cached_uid()),
                    _ => source_id.as_ref().ok().and_then(|source_id| {
                        from_cache
                            .resources
                            .find(source_id.document_id(), false)
                            .and_then(|resource| resource.uid())
                            .map(Cow::Borrowed)
                    }),
                }
            }),
        );

        let privacy_conflicts = UidPrivacyConflicts::new(
            &cache,
            creates
                .iter()
                .filter_map(|(create_id, source_id, create, _)| {
                    let (uid, privacy) =
                        source.uid_and_privacy(source_id.as_ref().ok()?.document_id())?;
                    UidCreate::with_source(create_id, create, Some(uid), privacy)
                }),
            None,
            &[],
        );

        let account = self.account(account_id).await.caused_by(trc::location!())?;
        let quota = self.object_quota_usage(&account, StorageQuota::MaxCalendarEvents, || {
            cache.resources.count(false)
        });

        let disk_quota = self
            .disk_quota_budget(&account)
            .await
            .caused_by(trc::location!())?;
        let mut events = EventSet::new(
            WriteContext {
                server: self,
                access_token,
                account_id,
                resources: &cache,
                account_info: &account_info,
            },
            &identities,
            uid_index,
            metadata_writer,
            disk_quota,
        );

        for (create_id, source_id, create, patches) in creates {
            if !quota.has_room(created_slots.len()) {
                copy.reject(create_id, EventRejection::TooManyEvents.into());
                continue;
            }
            if privacy_conflicts.creates.contains(&create_id) {
                copy.reject(create_id, EventRejection::PrivacyConflict.into());
                continue;
            }
            let source_id = match source_id {
                Ok(source_id) => source_id,
                Err(err) => {
                    copy.reject(create_id, err);
                    continue;
                }
            };
            let result = match patches {
                Ok(patches) => events.copy(&mut source, source_id, create, patches).await,
                Err(err) => Err(err.into()),
            };
            match result {
                Err(WriteFailure::Duplicate(duplicate)) => {
                    duplicates.push((create_id, duplicate));
                }
                Ok(Some((slot, values))) => {
                    created_slots.push(create_id, slot, values);
                    copy.copied(source_id);
                }
                Ok(None) => copy.reject_missing_source(create_id, source_id),
                Err(WriteFailure::Failed(SetFailure::Rejected(err))) => copy.reject(create_id, err),
                Err(WriteFailure::Failed(SetFailure::Internal(err))) => return Err(err),
            }
        }

        let EventSet {
            mut metadata,
            batch,
            ..
        } = events;
        if !batch.is_empty() {
            let atomic = !batch.has_commit_points();
            let outcome = attempt
                .outcome(metadata.commit(self, batch).await, atomic)
                .caused_by(trc::location!())?;
            let Some(assigned_ids) =
                created_slots.settle(&mut copy.response, outcome, UNCOMMITTED_EVENT)
            else {
                copy.response.reject_uncommitted(
                    duplicates.into_iter().map(|(id, _)| id),
                    UNCOMMITTED_EVENT,
                );
                return Ok((copy.response, None));
            };

            for (create_id, duplicate) in duplicates {
                copy.reject(create_id, duplicate.into_rejection(&assigned_ids).into());
            }
            for mut create in created_slots {
                let document_id = assigned_ids.slot(create.slot);
                create.values.resolve_document_id(document_id);
                copy.response
                    .created_with_properties(create.id, document_id, create.values);
            }

            copy.response.new_state =
                State::Exact(assigned_ids.last_change_id(account_id, SyncCollection::Calendar));
        }

        Ok(copy.finish(MethodObject::CalendarEvent, SetRequestMethod::CalendarEvent))
    }
}

impl EventSet<'_> {
    async fn copy(
        &mut self,
        source: &mut SourceEvents<'_>,
        source_id: Id,
        updates: EventValue<'_>,
        patches: Option<MetadataPatches>,
    ) -> Result<Option<CreatedEvent>, WriteFailure> {
        let Some(copied) = source.read(source_id).await? else {
            return Ok(None);
        };
        self.insert(
            EventSource::Copy(copied),
            updates,
            Some(NewMetadata::Copy {
                patches,
                source_id: source_id.document_id(),
            }),
        )
        .await
        .map(Some)
    }
}
