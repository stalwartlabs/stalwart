/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{
    api::{
        budget::GetBudget,
        metadata::{MetadataDocuments, MetadataType, ObjectMetadata},
    },
    changes::state::JmapCacheState,
};
use common::{
    Server,
    auth::AccessToken,
    network::memory::MemoryReservation,
    storage::batch::{DocumentBatch, Lookup, MAX_BATCH_BYTES, MAX_BATCH_DOCUMENTS},
};
use groupware::{
    cache::GroupwareCache,
    calendar::{
        CalendarEventContent, EVENT_SECRET,
        privacy::{CachedEventPrivacy, EventPrivacy},
    },
};
use jmap_proto::{
    method::get::{GetRequest, GetResponse, all_ids},
    object::calendar_event,
    request::capability::CapabilityIds,
};
use trc::AddContext;
use types::{
    acl::Acl,
    collection::{Collection, SyncCollection},
    field::CalendarEventField,
    id::Id,
};

mod convert;
mod instance;
mod metadata;
mod project;

pub(crate) use self::{
    instance::{EventInstanceBuilder, InstanceBinaries},
    project::{EventProjector, ProjectedEvent, ProjectionRequest, ProjectionResults},
};

pub trait CalendarEventGet: Sync + Send {
    fn calendar_event_get(
        &self,
        request: GetRequest<calendar_event::CalendarEvent>,
        access_token: &AccessToken,
        using: CapabilityIds,
        reservation: &mut MemoryReservation,
    ) -> impl Future<Output = trc::Result<GetResponse<calendar_event::CalendarEvent>>> + Send;
}

impl CalendarEventGet for Server {
    async fn calendar_event_get(
        &self,
        mut request: GetRequest<calendar_event::CalendarEvent>,
        access_token: &AccessToken,
        using: CapabilityIds,
        reservation: &mut MemoryReservation,
    ) -> trc::Result<GetResponse<calendar_event::CalendarEvent>> {
        let return_all_properties = request.properties.is_none();
        let (properties, selection) = request.select_properties(&[], using)?;
        let metadata = ObjectMetadata::new(self, access_token, using, MetadataType::CalendarEvent);
        let metadata_get = metadata.get(selection);
        let account_id = request.account_id.document_id();
        let sampled = metadata.viewer_change_id(self, account_id).await?;
        let default_tz = request.arguments.resolved_time_zone()?;
        let cache = self
            .fetch_groupware_resources(
                access_token.account_id(),
                account_id,
                SyncCollection::Calendar,
            )
            .await?;
        let is_account_member = access_token.is_member(account_id);
        let shared_event_ids = (!is_account_member).then(|| {
            let mut shared_ids = cache.shared_items(access_token, [Acl::ReadItems], true);
            shared_ids -= cache.event_ids_with_flags(EVENT_SECRET);
            shared_ids
        });
        let readable_event = |document_id: u32| {
            shared_event_ids
                .as_ref()
                .is_none_or(|ids| ids.contains(document_id))
                .then(|| cache.item_by_id(document_id))
                .flatten()
                .filter(|resource| is_account_member || resource.event_privacy().is_some())
        };
        let (ids, not_found) = request.unwrap_ids(self.core.jmap.get_max_objects)?;
        let mut ids = if let Some(ids) = ids {
            ids.into_iter()
                .enumerate()
                .map(|(index, id)| (id, index))
                .collect::<Vec<_>>()
        } else if let Some(shared_event_ids) = &shared_event_ids {
            all_ids(
                shared_event_ids
                    .iter()
                    .map(Id::from)
                    .enumerate()
                    .map(|(index, id)| (id, index)),
                self.core.jmap.get_max_objects,
            )?
        } else {
            all_ids(
                cache
                    .document_ids(false)
                    .map(Id::from)
                    .enumerate()
                    .map(|(index, id)| (id, index)),
                self.core.jmap.get_max_objects,
            )?
        };
        ids.sort_unstable_by_key(|(id, index)| (id.document_id(), u64::from(*id), *index));
        let mut metadata_values = match &metadata_get {
            Some(get) => {
                let mut documents = MetadataDocuments::default();
                for (id, _) in &ids {
                    let document_id = id.document_id();
                    if let Some(resource) = readable_event(document_id).filter(|resource| {
                        is_account_member
                            || resource
                                .event_privacy()
                                .is_some_and(EventPrivacy::is_public)
                    }) {
                        documents.insert(document_id, resource.metadata_kinds());
                    }
                }
                Some(metadata.load(self, account_id, get, &documents).await?)
            }
            None => None,
        };
        let mut response = GetResponse {
            account_id: request.account_id.into(),
            state: sampled.state(cache.get_state(false)).into(),
            list: Vec::with_capacity(ids.len()),
            not_found,
        };
        let override_range = if request.arguments.recurrence_overrides_after.is_some()
            || request.arguments.recurrence_overrides_before.is_some()
        {
            let after = request
                .arguments
                .recurrence_overrides_after
                .map(|v| v.timestamp)
                .unwrap_or(i64::MIN);
            let before = request
                .arguments
                .recurrence_overrides_before
                .map(|v| v.timestamp)
                .unwrap_or(i64::MAX);
            Some(after..before)
        } else {
            None
        };
        let projection = ProjectionRequest::new(
            (!return_all_properties).then_some(properties),
            request.arguments.reduce_participants.unwrap_or(false),
            override_range,
        )?;
        let mut projector =
            EventProjector::new(self, access_token, account_id, cache.clone(), &projection).await?;
        let mut results = ProjectionResults::with_capacity(ids.len());

        let mut budget = GetBudget::new(reservation);
        let mut batch = DocumentBatch::new(MAX_BATCH_BYTES);
        let same_document =
            |(a, _): &(Id, usize), (b, _): &(Id, usize)| a.document_id() == b.document_id();
        let mut remaining = ids.as_slice();
        while !remaining.is_empty() {
            let chunk_len = remaining
                .chunk_by(same_document)
                .take(MAX_BATCH_DOCUMENTS)
                .map(<[_]>::len)
                .sum();
            let Some((chunk, rest)) = remaining.split_at_checked(chunk_len) else {
                break;
            };
            remaining = rest;

            batch.reset();
            for group in chunk.chunk_by(same_document) {
                if let Some((first_id, _)) = group.first()
                    && projector.needs_archive(group)
                    && readable_event(first_id.document_id()).is_some()
                {
                    batch.request(first_id.document_id());
                }
            }

            loop {
                self.read_archive_batch(
                    account_id,
                    Collection::CalendarEvent,
                    CalendarEventField::Content.into(),
                    &mut batch,
                )
                .await?;

                for group in chunk.chunk_by(same_document) {
                    let Some((first_id, _)) = group.first() else {
                        continue;
                    };
                    let document_id = first_id.document_id();
                    let Some(resource) = readable_event(document_id) else {
                        if batch.is_first_round() {
                            results.push_not_found(group);
                        }
                        continue;
                    };
                    let archive = if projector.needs_archive(group) {
                        match batch.lookup(document_id) {
                            Lookup::Found(archive) => {
                                budget.add_archive(archive.as_bytes().len(), group.len())?;
                                Some(archive)
                            }
                            Lookup::Missing => {
                                results.push_not_found(group);
                                continue;
                            }
                            Lookup::Skip => continue,
                        }
                    } else if batch.is_first_round() {
                        None
                    } else {
                        continue;
                    };
                    let projected_from = results.found.len();
                    projector
                        .project(
                            ProjectedEvent {
                                document_id,
                                content: archive
                                    .map(|archive| archive.unarchive::<CalendarEventContent>())
                                    .transpose()
                                    .caused_by(trc::location!())?,
                                flags: resource.event_flags().unwrap_or_default(),
                                calendar_ids: resource.child_names(),
                                time_zone: default_tz,
                                ids: group,
                            },
                            &mut results,
                        )
                        .await?;
                    if let Some(values) = &mut metadata_values {
                        for (_, result) in results.found.iter_mut().skip(projected_from) {
                            values.insert_into(document_id, result);
                        }
                    }
                }

                if !batch.next_round() {
                    break;
                }
            }
        }

        for id in results.not_found {
            response.push_not_found(id);
        }
        let mut results = results.found;
        results.sort_unstable_by_key(|(index, _)| *index);
        response
            .list
            .extend(results.into_iter().map(|(_, result)| result.into()));

        budget.commit();
        Ok(response)
    }
}
