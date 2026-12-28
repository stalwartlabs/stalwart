/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::{CalendarFailure, CalendarWriter};
use crate::api::set::RecordOutcome;
use common::sharing::EffectiveAcl;
use groupware::{
    calendar::{
        Calendar,
        attendee_view::AttendeeView,
        container::CalendarContents,
        privacy::{CachedEventPrivacy, EventPrivacy, EventViewer},
    },
    removal::ContainerRemoval,
};
use jmap_proto::{error::set::SetError, method::set::SetResponse, object::calendar};
use store::{
    ValueKey,
    write::{Archive, ArchiveBytes},
};
use trc::AddContext;
use types::{acl::Acl, collection::Collection, id::Id};

impl CalendarWriter<'_> {
    pub(super) async fn destroy(
        &mut self,
        ids: Vec<Id>,
        remove_events: bool,
        response: &mut SetResponse<calendar::Calendar>,
    ) -> trc::Result<Vec<u32>> {
        let mut destroyed = Vec::new();
        if ids.is_empty() {
            return Ok(destroyed);
        }
        let cleanup = self
            .server
            .preload_container_cleanup(
                self.changed_by,
                self.account_id,
                Collection::Calendar,
                &ids.iter()
                    .map(|id| id.document_id())
                    .filter(|&document_id| {
                        self.cache
                            .container_resource_by_id(document_id)
                            .is_some_and(|calendar| !calendar.metadata_kinds().is_empty())
                    })
                    .collect(),
            )
            .await
            .caused_by(trc::location!())?;

        let mut results = Vec::with_capacity(ids.len());
        for id in ids {
            let result = self
                .removable_calendar(id.document_id(), remove_events)
                .await;
            results.push((id, result));
        }
        let removable = AttendeeView::removable_calendars(
            EventViewer::new(!self.is_shared),
            self.cache,
            self.access_token,
            results
                .iter()
                .filter(|(_, result)| result.is_ok())
                .map(|(id, _)| id.document_id()),
        );
        let mut archives = Vec::with_capacity(results.len());
        for (id, result) in results {
            let document_id = id.document_id();
            let result = result.and_then(|archive| {
                if removable.contains(document_id) {
                    archives.push(archive);
                    destroyed.push(document_id);
                    Ok(())
                } else {
                    Err(Self::destroy_not_allowed())
                }
            });
            response.record_destroy(id, result)?;
        }
        if destroyed.is_empty() {
            return Ok(destroyed);
        }

        CalendarContents::new(
            self.server,
            self.access_token,
            self.account_id,
            self.cache,
            &destroyed,
        )
        .remove_calendars(
            &ContainerRemoval::new(self.server, self.changed_by, self.account_id)
                .with_cleanup(&cleanup)
                .keep_default(),
            &archives,
            &mut self.batch,
        )
        .await
        .caused_by(trc::location!())?;
        Ok(destroyed)
    }

    async fn removable_calendar(
        &self,
        document_id: u32,
        remove_events: bool,
    ) -> Result<Archive<ArchiveBytes>, CalendarFailure> {
        if !self.cache.has_container_id(&document_id) {
            return Err(SetError::not_found().into());
        }
        let archive = self
            .server
            .store()
            .get_value::<Archive<ArchiveBytes>>(ValueKey::archive(
                self.account_id,
                Collection::Calendar,
                document_id,
            ))
            .await
            .caused_by(trc::location!())?
            .ok_or_else(SetError::not_found)?;
        let calendar = archive
            .to_unarchived::<Calendar>()
            .caused_by(trc::location!())?;
        if self.is_shared {
            let acl = calendar.inner.acls.effective_acl(self.access_token);
            if !acl.contains_any([Acl::Read, Acl::ReadItems].into_iter()) {
                return Err(SetError::not_found().into());
            }
            if !acl.contains(Acl::Delete) {
                return Err(Self::destroy_not_allowed());
            }
        }

        let mut has_visible_children = false;
        let mut has_restricted_children = false;
        for child in self.cache.children(document_id) {
            match child.resource.event_privacy() {
                Some(EventPrivacy::Public) => has_visible_children = true,
                Some(EventPrivacy::Private) => {
                    has_visible_children = true;
                    has_restricted_children = true;
                }
                Some(EventPrivacy::Secret) | None => {
                    has_visible_children |= !self.is_shared;
                    has_restricted_children = true;
                }
            }
        }
        if has_visible_children && !remove_events {
            return Err(SetError::calendar_has_event().into());
        }
        if self.is_shared && has_restricted_children {
            return Err(Self::destroy_not_allowed());
        }

        Ok(archive)
    }

    fn destroy_not_allowed() -> CalendarFailure {
        SetError::forbidden()
            .with_description("You are not allowed to delete this calendar.")
            .into()
    }
}
