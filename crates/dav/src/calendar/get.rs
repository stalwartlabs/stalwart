/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{
    DavError, DavMethod,
    common::{precondition::ResourceState, quoted_etag, representation::Representation},
    request::DavRequest,
};
use common::GroupwareResources;
use dav_proto::schema::property::Rfc1123DateTime;
use groupware::calendar::{
    ArchivedCalendarEvent, ArchivedCalendarEventContent, CalendarEvent, CalendarEventContent,
    EVENT_HAS_ALARMS,
    event::view::{EventAudience, EventView, SharedEvent, ViewRules},
    privacy::{CachedEventPrivacy, EventPrivacy},
};
use http_proto::HttpResponse;
use hyper::StatusCode;
use std::sync::Arc;
use store::{
    ValueKey,
    write::{Archive, ArchiveBytes},
};
use trc::AddContext;
use types::{
    acl::Acl,
    collection::{Collection, SyncCollection},
    field::CalendarEventField,
};

impl DavRequest<'_> {
    pub(crate) async fn handle_calendar_get_request(
        &self,
        is_head: bool,
    ) -> crate::Result<HttpResponse> {
        let resource_ = self.request_uri().await?;
        let account_id = resource_.account_id;
        let resources = self
            .groupware_resources(account_id, SyncCollection::Calendar)
            .await?;
        let path = resource_
            .resource
            .ok_or(DavError::Code(StatusCode::METHOD_NOT_ALLOWED))?;
        let resource = resources
            .by_path(path)
            .ok_or(DavError::Code(StatusCode::NOT_FOUND))?;
        if resource.is_container() {
            return Err(DavError::Code(StatusCode::METHOD_NOT_ALLOWED));
        }

        let is_owner = self.access_token.is_member(account_id);
        if !is_owner
            && resource
                .resource
                .event_privacy()
                .is_none_or(|privacy| privacy == EventPrivacy::Secret)
        {
            return Err(DavError::Code(StatusCode::NOT_FOUND));
        }
        if !is_owner
            && !resources.has_access_to_container(
                self.access_token,
                resource
                    .parent_id()
                    .ok_or(DavError::Code(StatusCode::NOT_FOUND))?,
                Acl::ReadItems,
            )
        {
            return Err(DavError::Code(StatusCode::FORBIDDEN));
        }

        let (event_, prefetched) = if is_head || !self.headers.if_.is_empty() {
            (
                self.server
                    .store()
                    .get_value::<Archive<ArchiveBytes>>(ValueKey::archive(
                        account_id,
                        Collection::CalendarEvent,
                        resource.document_id(),
                    ))
                    .await
                    .caused_by(trc::location!())?,
                None,
            )
        } else {
            self.server
                .archive_and_field(
                    account_id,
                    Collection::CalendarEvent,
                    resource.document_id(),
                    CalendarEventField::Content.field(),
                )
                .await
                .caused_by(trc::location!())?
        };
        let event_ = event_.ok_or(DavError::Code(StatusCode::NOT_FOUND))?;
        let event = event_
            .unarchive::<CalendarEvent>()
            .caused_by(trc::location!())?;

        let etag = quoted_etag(event.etag.to_native().into());
        self.validate_headers(
            DavMethod::GET,
            &mut [ResourceState::existing(
                account_id,
                Collection::CalendarEvent,
                resource.document_id(),
                path,
            )
            .with_etag(&etag)],
        )
        .await?;

        let response = event.representation(StatusCode::OK, etag);

        let has_alarms = event.flags.to_native() & EVENT_HAS_ALARMS != 0;
        if is_head && is_owner && !has_alarms {
            return Ok(response.with_content_length(event.size.to_native() as usize));
        }

        let content_ = match prefetched {
            Some(content) => content,
            None => self
                .server
                .store()
                .get_value::<Archive<ArchiveBytes>>(ValueKey::property(
                    account_id,
                    Collection::CalendarEvent,
                    resource.document_id(),
                    CalendarEventField::Content,
                ))
                .await
                .caused_by(trc::location!())?
                .ok_or(DavError::Code(StatusCode::NOT_FOUND))?,
        };
        let content = content_
            .to_unarchived::<CalendarEventContent>()
            .caused_by(trc::location!())?;
        if is_head {
            return self
                .calendar_event_view(account_id, &resources, event, content.inner)
                .await?
                .size(event.size.to_native())
                .caused_by(trc::location!())
                .map(|size| response.with_content_length(size))
                .map_err(Into::into);
        }

        self.calendar_event_body(account_id, &resources, event, content.inner)
            .await
            .map(|body| response.with_binary_body(body))
    }

    pub(crate) async fn calendar_event_body(
        &self,
        account_id: u32,
        resources: &Arc<GroupwareResources>,
        event: &ArchivedCalendarEvent,
        content: &ArchivedCalendarEventContent,
    ) -> crate::Result<String> {
        let mut body = String::with_capacity(event.size.to_native() as usize);
        self.calendar_event_view(account_id, resources, event, content)
            .await?
            .write_to(&mut body)
            .caused_by(trc::location!())?;
        Ok(body)
    }

    async fn calendar_event_view<'c>(
        &self,
        account_id: u32,
        resources: &Arc<GroupwareResources>,
        event: &'c ArchivedCalendarEvent,
        content: &'c ArchivedCalendarEventContent,
    ) -> crate::Result<EventView<'c>> {
        let mut audience = EventAudience::new(self.server, self.access_token, ViewRules::CALDAV);
        audience.set_resources(account_id, resources.clone());
        audience
            .view(SharedEvent::of(account_id, event, content))
            .await
            .caused_by(trc::location!())?
            .ok_or(DavError::Code(StatusCode::NOT_FOUND))
    }
}

impl Representation for ArchivedCalendarEvent {
    fn representation(&self, status: StatusCode, etag: String) -> HttpResponse {
        HttpResponse::new(status)
            .with_content_type("text/calendar; charset=utf-8")
            .with_etag(etag)
            .with_schedule_tag_opt(self.schedule_tag.as_ref().map(|tag| tag.to_native()))
            .with_last_modified(Rfc1123DateTime::new(i64::from(self.modified)).to_string())
    }
}
