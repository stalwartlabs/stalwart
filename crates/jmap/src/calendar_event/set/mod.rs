/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{
    api::{
        metadata::{MetadataType, MetadataWriter, ObjectMetadata},
        set::{PendingCreates, RecordOutcome, RejectUncommitted, SetAttempt, SetFailure},
    },
    calendar_event::{
        CalendarSyntheticId, EventValue, UidIndex,
        error::{EventRejection, WriteFailure},
        privacy::{UidCreate, UidPrivacyConflicts},
        server_set::{PendingBlobIds, ServerSetValues},
        uid::DuplicateCreate,
    },
    changes::state::JmapCacheState,
};
use calcard::{icalendar::ICalendar, jscalendar::JSCalendarProperty};
use common::{
    Server,
    auth::AccessToken,
    storage::{
        dav::CachedUid,
        quota::{DiskQuotaBudget, ObjectQuotaUsage},
    },
};
use groupware::{
    cache::GroupwareCache,
    calendar::{
        ArchivedCalendarEvent, EVENT_DRAFT, EVENT_HIDE_ATTENDEES, EVENT_INVITE_OTHERS,
        EVENT_INVITE_SELF, SupportedComponent,
        event::{
            stage::{EventStage, WriteQuota},
            writer::SupportedComponents,
        },
        identity::{CalendarAddresses, ParticipantIdentityAddresses},
        privacy::EventViewer,
        rights::EventAcl,
    },
    write::WriteContext,
};
use http_proto::HttpSessionData;
use jmap_proto::{
    error::set::SetError,
    method::set::{SetRequest, SetResponse},
    object::calendar_event,
    request::{MaybeInvalid, capability::CapabilityIds},
    types::state::State,
};
use jmap_tools::{Key, Value};
use registry::schema::enums::StorageQuota;
use std::collections::hash_map::Entry;
use store::{
    ValueKey,
    ahash::AHashMap,
    roaring::RoaringBitmap,
    write::{Archive, ArchiveBytes, BatchBuilder, Slot},
};
use trc::AddContext;
use types::{
    acl::Acl,
    collection::{Collection, SyncCollection},
    field::CalendarEventField,
    id::Id,
};
use utils::map::vec_map::VecMap;

mod collect;
mod create;
mod destroy;
mod instance;
mod patch;
mod personal;
mod scheduling;
mod update;
mod view;

pub(super) use self::{
    create::{CopiedEvent, EventSource},
    destroy::DestroyChecks,
    instance::DestroyedOccurrences,
};

pub(super) type EventFailure = SetFailure<JSCalendarProperty<Id>>;
pub(super) type CreatedEvent = (Slot, ServerSetValues);

pub(super) const UNCOMMITTED_EVENT: &str =
    "Another process modified this calendar event, please try again.";

const EVENT_METADATA_FLAGS: u16 =
    EVENT_DRAFT | EVENT_INVITE_SELF | EVENT_INVITE_OTHERS | EVENT_HIDE_ATTENDEES;

pub(super) struct EventSet<'x> {
    ctx: WriteContext<'x>,
    personal_id: u32,
    identities: &'x CalendarAddresses,
    send_scheduling_messages: bool,
    can_add: Option<RoaringBitmap>,
    can_remove: Option<RoaringBitmap>,
    uids: UidIndex<'x>,
    privacy_conflicts: RoaringBitmap,
    will_destroy: Vec<Id>,
    destroyed_occurrences: Vec<Id>,
    destroy_checks: DestroyChecks,
    supported_components: AHashMap<u32, SupportedComponents>,
    stage: EventStage<'x>,
    pub(super) metadata: MetadataWriter,
    pub(super) batch: BatchBuilder,
}

pub trait CalendarEventSet: Sync + Send {
    fn calendar_event_set(
        &self,
        request: SetRequest<'_, calendar_event::CalendarEvent>,
        access_token: &AccessToken,
        session: &HttpSessionData,
        using: CapabilityIds,
    ) -> impl Future<Output = trc::Result<SetResponse<calendar_event::CalendarEvent>>> + Send;

    fn apply_calendar_event_set(
        &self,
        request: SetRequest<'_, calendar_event::CalendarEvent>,
        access_token: &AccessToken,
        using: CapabilityIds,
        attempt: SetAttempt,
    ) -> impl Future<Output = trc::Result<SetResponse<calendar_event::CalendarEvent>>> + Send;
}

impl CalendarEventSet for Server {
    async fn calendar_event_set(
        &self,
        request: SetRequest<'_, calendar_event::CalendarEvent>,
        access_token: &AccessToken,
        _session: &HttpSessionData,
        using: CapabilityIds,
    ) -> trc::Result<SetResponse<calendar_event::CalendarEvent>> {
        let has_client_uids = request
            .create
            .iter()
            .flat_map(|create| create.values())
            .any(|object| object.client_uid().is_some());
        SetAttempt::run(has_client_uids, request, |request, attempt| {
            self.apply_calendar_event_set(request, access_token, using, attempt)
        })
        .await
    }

    async fn apply_calendar_event_set(
        &self,
        mut request: SetRequest<'_, calendar_event::CalendarEvent>,
        access_token: &AccessToken,
        using: CapabilityIds,
        attempt: SetAttempt,
    ) -> trc::Result<SetResponse<calendar_event::CalendarEvent>> {
        let account_id = request.account_id.document_id();
        let metadata = ObjectMetadata::new(self, access_token, using, MetadataType::CalendarEvent);
        let sampled = metadata.viewer_change_id(self, account_id).await?;
        let cache = if attempt.reads_current() {
            self.fetch_current_groupware_resources(
                access_token.account_id(),
                account_id,
                SyncCollection::Calendar,
            )
            .await?
        } else {
            self.fetch_groupware_resources(
                access_token.account_id(),
                account_id,
                SyncCollection::Calendar,
            )
            .await?
        };
        let account_info = self
            .account_info(account_id)
            .await
            .caused_by(trc::location!())?;
        let mut response = SetResponse::from_request(&request, self.core.jmap.set_max_objects)?
            .with_state(sampled.assert_state(cache.get_state(false), &request.if_in_state)?);
        let will_destroy = response.collect_will_destroy(request.unwrap_destroy());
        let identities = if access_token.is_member(account_id) {
            CalendarAddresses::default()
        } else {
            self.account_identity_addresses(access_token.account_id())
                .await
                .caused_by(trc::location!())?
        };
        let privacy_conflicts = UidPrivacyConflicts::new(
            &cache,
            request
                .create
                .iter()
                .flatten()
                .filter_map(|(id, object)| UidCreate::new(id, object)),
            request.update.as_ref(),
            &will_destroy,
        );
        let quota = if request.has_creates() {
            let account = self.account(account_id).await.caused_by(trc::location!())?;
            self.object_quota_usage(&account, StorageQuota::MaxCalendarEvents, || {
                cache.resources.count(false)
            })
        } else {
            ObjectQuotaUsage::unlimited()
        };
        let uids = UidIndex::new(
            &cache,
            request
                .create
                .iter()
                .flat_map(|create| create.values())
                .filter_map(|object| object.client_uid().map(CachedUid::cached_uid)),
        );
        let disk_quota = if request.has_creates() || request.has_updates() {
            self.disk_quota_budget(account_info.account())
                .await
                .caused_by(trc::location!())?
        } else {
            DiskQuotaBudget::unlimited()
        };

        let mut events = EventSet::new(
            WriteContext {
                server: self,
                access_token,
                account_id,
                resources: &cache,
                account_info: &account_info,
            },
            &identities,
            uids,
            MetadataWriter::new(metadata, account_id),
            disk_quota,
        )
        .with_changes_to_stored(
            will_destroy,
            privacy_conflicts.updates,
            request.update.as_ref(),
        );
        events.send_scheduling_messages =
            request.arguments.send_scheduling_messages.unwrap_or(false);
        let mut created = PendingCreates::new();
        let mut duplicates: Vec<(String, DuplicateCreate)> = Vec::new();

        for (id, object) in request.unwrap_create() {
            let result = if !quota.has_room(created.len()) {
                Err(EventRejection::TooManyEvents.into())
            } else if privacy_conflicts.creates.contains(&id) {
                Err(EventRejection::PrivacyConflict.into())
            } else {
                match events.create(object).await {
                    Err(WriteFailure::Duplicate(duplicate)) => {
                        duplicates.push((id, duplicate));
                        continue;
                    }
                    Err(WriteFailure::Failed(failure)) => Err(failure),
                    Ok(event) => Ok(event),
                }
            };
            if let Some((id, (slot, values))) = response.record_create(id, result)? {
                created.push(id, slot, values);
            }
        }

        let updates = events
            .collect_updates(request.unwrap_update(), &mut response)
            .await?;
        let mut duplicate_updates = Vec::new();
        for mut update in updates {
            if let Some(duplicate) = events.update(&mut update, &mut response).await? {
                duplicate_updates.push((update, duplicate));
            }
        }

        events.destroy(&mut response).await?;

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
            let Some(assigned_ids) = created.settle(&mut response, outcome, UNCOMMITTED_EVENT)
            else {
                response.reject_uncommitted(
                    duplicates.into_iter().map(|(id, _)| id),
                    UNCOMMITTED_EVENT,
                );
                for (update, _) in duplicate_updates {
                    update.fail(
                        &mut response,
                        SetError::forbidden().with_description(UNCOMMITTED_EVENT),
                    );
                }
                return Ok(response);
            };

            for (id, duplicate) in duplicates {
                response
                    .not_created
                    .append(id, duplicate.into_rejection(&assigned_ids).into());
            }
            for (update, duplicate) in duplicate_updates {
                update.fail(&mut response, duplicate.into_rejection(&assigned_ids));
            }
            for mut create in created {
                let document_id = assigned_ids.slot(create.slot);
                create.values.resolve_document_id(document_id);
                response.created_with_properties(create.id, document_id, create.values);
            }
            response.new_state =
                State::Exact(assigned_ids.last_change_id(account_id, SyncCollection::Calendar))
                    .into();
        }

        Ok(response)
    }
}

impl<'x> EventSet<'x> {
    pub fn new(
        ctx: WriteContext<'x>,
        identities: &'x CalendarAddresses,
        uids: UidIndex<'x>,
        metadata: MetadataWriter,
        disk_quota: DiskQuotaBudget,
    ) -> Self {
        EventSet {
            personal_id: ctx.personal_id(Collection::Calendar),
            identities,
            send_scheduling_messages: false,
            can_add: ctx.access_token.is_shared(ctx.account_id).then(|| {
                ctx.resources
                    .shared_containers(ctx.access_token, [Acl::AddItems], true)
            }),
            can_remove: None,
            uids,
            privacy_conflicts: RoaringBitmap::new(),
            will_destroy: Vec::new(),
            destroyed_occurrences: Vec::new(),
            destroy_checks: DestroyChecks::default(),
            supported_components: AHashMap::new(),
            stage: EventStage::new(ctx, WriteQuota::Budget(disk_quota)),
            metadata,
            batch: BatchBuilder::new(),
            ctx,
        }
    }

    fn with_changes_to_stored(
        mut self,
        will_destroy: Vec<Id>,
        privacy_conflicts: RoaringBitmap,
        updates: Option<&VecMap<MaybeInvalid<Id>, EventValue<'_>>>,
    ) -> Self {
        if self.can_add.is_some() {
            self.can_remove = Some(self.ctx.resources.shared_containers(
                self.ctx.access_token,
                [Acl::RemoveItems],
                true,
            ));
        }
        self.destroyed_occurrences = will_destroy
            .iter()
            .copied()
            .filter(|id| {
                id.is_synthetic()
                    && !updates
                        .into_iter()
                        .flat_map(|updates| updates.keys())
                        .any(|updated| {
                            matches!(updated, MaybeInvalid::Value(updated)
                                if updated.document_id() == id.document_id())
                        })
            })
            .collect();
        self.will_destroy = will_destroy;
        self.privacy_conflicts = privacy_conflicts;
        self
    }

    fn viewer(&self) -> EventViewer {
        EventViewer::new(self.ctx.is_owner())
    }

    fn may_manage_own_items(&self, calendar_id: u32) -> bool {
        EventAcl::for_calendar(self.ctx.resources, self.ctx.access_token, calendar_id)
            .may_manage_own_items()
    }

    fn assert_privacy(&self, event: &ArchivedCalendarEvent) -> Result<(), EventRejection> {
        event
            .privacy()
            .check_access(self.viewer())
            .map_err(Into::into)
    }

    async fn assert_supported_by(
        &mut self,
        ical: &ICalendar,
        calendar_ids: impl Iterator<Item = u32>,
    ) -> Result<(), EventFailure> {
        let component = ical
            .object_type()
            .map_or(SupportedComponent::Other, SupportedComponent::from);
        for calendar_id in calendar_ids {
            let supported = match self.supported_components.entry(calendar_id) {
                Entry::Occupied(entry) => entry.into_mut(),
                Entry::Vacant(entry) => entry.insert(
                    SupportedComponents::fetch(
                        self.ctx.server,
                        self.ctx.resources,
                        self.ctx.account_id,
                        calendar_id,
                    )
                    .await?,
                ),
            };
            if supported.assert_supports(component).is_err() {
                return Err(EventRejection::UnsupportedComponent(calendar_id).into());
            }
        }
        Ok(())
    }

    async fn stored_event(&self, document_id: u32) -> trc::Result<Option<Archive<ArchiveBytes>>> {
        self.ctx
            .server
            .store()
            .get_value::<Archive<ArchiveBytes>>(ValueKey::archive(
                self.ctx.account_id,
                Collection::CalendarEvent,
                document_id,
            ))
            .await
            .caused_by(trc::location!())
    }

    async fn stored_content(&self, document_id: u32) -> trc::Result<Option<Archive<ArchiveBytes>>> {
        self.ctx
            .server
            .store()
            .get_value::<Archive<ArchiveBytes>>(ValueKey::property(
                self.ctx.account_id,
                Collection::CalendarEvent,
                document_id,
                CalendarEventField::Content,
            ))
            .await
            .caused_by(trc::location!())
    }
}

trait ClientUid {
    fn client_uid(&self) -> Option<&str>;
}

impl ClientUid for EventValue<'_> {
    fn client_uid(&self) -> Option<&str> {
        match self.as_object_and_get(&Key::Property(JSCalendarProperty::Uid)) {
            Some(Value::Str(uid)) => Some(uid.as_ref()),
            _ => None,
        }
    }
}
