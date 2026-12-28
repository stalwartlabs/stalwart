/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::{
    EventSet,
    instance::{EventOp, EventUpdate, EventUpdates, InstanceAction, InstanceOp},
};
use crate::{
    api::metadata::{MetadataPatches, MetadataPreload},
    calendar_event::{CalendarSyntheticId, EventValue, error::EventRejection},
};
use calcard::jscalendar::JSCalendarProperty;
use jmap_proto::{
    error::set::SetError, method::set::SetResponse, object::calendar_event, request::MaybeInvalid,
};
use types::{id::Id, metadata::MetadataKinds};
use utils::map::vec_map::VecMap;

impl EventSet<'_> {
    pub(super) async fn collect_updates<'y>(
        &mut self,
        objects: VecMap<MaybeInvalid<Id>, EventValue<'y>>,
        response: &mut SetResponse<calendar_event::CalendarEvent>,
    ) -> trc::Result<Vec<EventUpdate<'y>>> {
        let has_synthetic_ids = self.will_destroy.iter().any(|id| id.is_synthetic())
            || objects
                .keys()
                .any(|id| matches!(id, MaybeInvalid::Value(id) if id.is_synthetic()));
        let mut updates = EventUpdates::with_capacity(objects.len());
        let mut preload = MetadataPreload::default();
        for (id, object) in objects {
            let MaybeInvalid::Value(id) = id else {
                response.not_updated.append(id, SetError::not_found());
                continue;
            };
            if self.destroys(id) {
                response.not_updated.append(id, SetError::will_destroy());
                continue;
            }
            match self.update_op(id, object, &mut preload) {
                Ok(op) => updates.push(has_synthetic_ids, op, response),
                Err(err) => response.not_updated.append(id, err),
            }
        }
        for id in &self.will_destroy {
            let Some(recurrence_key) = id.recurrence_key() else {
                continue;
            };
            if self.destroys_event(id.document_id()) {
                response.not_destroyed.append(*id, SetError::will_destroy());
                continue;
            }
            updates.push(
                has_synthetic_ids,
                EventOp::Instance(InstanceOp {
                    id: *id,
                    recurrence_key,
                    target: None,
                    action: InstanceAction::Destroy,
                }),
                response,
            );
        }
        self.metadata
            .preload(self.ctx.server, self.ctx.account_id, preload)
            .await?;
        if has_synthetic_ids {
            self.will_destroy.retain(|id| !id.is_synthetic());
        }

        Ok(updates.pending)
    }

    fn update_op<'y>(
        &self,
        id: Id,
        mut patch: EventValue<'y>,
        preload: &mut MetadataPreload,
    ) -> Result<EventOp<'y>, SetError<JSCalendarProperty<Id>>> {
        let metadata = self
            .metadata
            .extract(MetadataPatches::for_update(), &mut patch)?;
        let Some(recurrence_key) = id.recurrence_key() else {
            if let Some(patches) = &metadata {
                let document_id = id.document_id();
                preload.insert(
                    document_id,
                    patches,
                    self.ctx
                        .resources
                        .item_by_id(document_id)
                        .map_or(MetadataKinds::NONE, |resource| resource.metadata_kinds()),
                );
            }
            return Ok(EventOp::Base {
                id,
                patch,
                metadata,
            });
        };
        if let Some(patches) = metadata {
            return Err(EventRejection::InstanceMetadata(if patches.has_shared() {
                JSCalendarProperty::Metadata
            } else {
                JSCalendarProperty::PrivateMetadata
            })
            .into());
        }
        Ok(EventOp::Instance(InstanceOp {
            id,
            recurrence_key,
            target: None,
            action: InstanceAction::Update {
                patch,
                server_set: None,
            },
        }))
    }

    fn destroys(&self, id: Id) -> bool {
        self.will_destroy.iter().any(|destroyed| {
            *destroyed == id
                || (!destroyed.is_synthetic() && destroyed.document_id() == id.document_id())
        })
    }

    fn destroys_event(&self, document_id: u32) -> bool {
        self.will_destroy
            .iter()
            .any(|id| !id.is_synthetic() && id.document_id() == document_id)
    }
}
