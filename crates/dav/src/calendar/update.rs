/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{
    DavError, DavErrorCondition, DavMethod,
    common::{
        precondition::ResourceState,
        quoted_etag,
        representation::{PutCondition, Representation},
    },
    request::DavRequest,
};
use calcard::{Entry, Parser};
use dav_proto::schema::response::CalCondition;
use groupware::{
    calendar::{
        event::writer::{EventCreate, EventWrite, EventWriter, ItipMode},
        participants::AttendeeCount,
        privacy::{CachedEventPrivacy, EventPrivacy},
    },
    write::WriteContext,
};
use http_proto::HttpResponse;
use hyper::StatusCode;
use registry::schema::enums::Permission;
use trc::AddContext;
use types::{
    acl::Acl,
    collection::{Collection, SyncCollection},
};

impl DavRequest<'_> {
    pub(crate) async fn handle_calendar_update_request(
        &self,
        bytes: &[u8],
    ) -> crate::Result<HttpResponse> {
        let resource = self.request_uri().await?;
        let account_id = resource.account_id;
        let resources = self
            .groupware_resources(account_id, SyncCollection::Calendar)
            .await?;
        let resource_name = resource
            .resource
            .ok_or(DavError::Code(StatusCode::CONFLICT))?;

        if bytes.len() > self.server.core.groupware.max_ical_size {
            return Err(DavError::Condition(DavErrorCondition::new(
                StatusCode::PRECONDITION_FAILED,
                CalCondition::MaxResourceSize(self.server.core.groupware.max_ical_size as u32),
            )));
        }
        let ical_raw = std::str::from_utf8(bytes).map_err(|_| {
            DavError::Condition(
                DavErrorCondition::new(
                    StatusCode::PRECONDITION_FAILED,
                    CalCondition::SupportedCalendarData,
                )
                .with_details("Invalid UTF-8 in iCalendar data"),
            )
        })?;

        let ical = match Parser::new(ical_raw).entry() {
            Entry::ICalendar(ical) => ical,
            _ => {
                return Err(DavError::Condition(
                    DavErrorCondition::new(
                        StatusCode::PRECONDITION_FAILED,
                        CalCondition::SupportedCalendarData,
                    )
                    .with_details("Failed to parse iCalendar data"),
                ));
            }
        };
        let attachments_size = ical.embedded_size();
        if self.server.core.groupware.max_attachments_size != 0
            && attachments_size > self.server.core.groupware.max_attachments_size
        {
            return Err(DavError::Condition(
                DavErrorCondition::new(
                    StatusCode::PRECONDITION_FAILED,
                    CalCondition::MaxResourceSize(self.server.core.groupware.max_attachments_size as u32),
                )
                .with_details(format!(
                    "The size of the embedded attachments ({attachments_size} bytes) exceeds the maximum of {} bytes.",
                    self.server.core.groupware.max_attachments_size
                )),
            ));
        }
        let account_info = self
            .server
            .account_info(account_id)
            .await
            .caused_by(trc::location!())?;
        let max_attendees = self.server.core.groupware.max_ical_attendees_per_instance;
        let attendees = ical.max_attendees_per_component();
        let writer = EventWriter::new(WriteContext {
            server: self.server,
            access_token: self.access_token,
            account_id,
            resources: &resources,
            account_info: &account_info,
        });

        if let Some(resource) = resources.by_path(resource_name) {
            if resource.is_container() {
                return Err(DavError::Code(StatusCode::METHOD_NOT_ALLOWED));
            }

            let parent_id = resource
                .parent_id()
                .ok_or(DavError::Code(StatusCode::NOT_FOUND))?;
            let stored = writer
                .prepare_update(parent_id, resource.document_id(), &ical)
                .await?;
            let event = stored.event().caused_by(trc::location!())?;
            if attendees > max_attendees
                && attendees
                    > stored
                        .content()
                        .caused_by(trc::location!())?
                        .inner
                        .unfiltered()
                        .event
                        .max_attendees_per_component()
            {
                return Err(too_many_attendees(max_attendees));
            }

            let etag = || quoted_etag(event.inner.etag.to_native().into());
            let condition = self
                .validate_replacement(
                    ResourceState::existing(
                        account_id,
                        Collection::CalendarEvent,
                        stored.document_id(),
                        resource_name,
                    )
                    .with_etag(etag()),
                    Permission::DavCalGet,
                    || {
                        self.access_token.is_member(account_id)
                            || (resource
                                .resource
                                .event_privacy()
                                .is_some_and(|privacy| privacy != EventPrivacy::Secret)
                                && resources.has_access_to_container(
                                    self.access_token,
                                    parent_id,
                                    Acl::ReadItems,
                                ))
                    },
                )
                .await?;
            if condition == PutCondition::ReturnStored {
                let content = stored.content().caused_by(trc::location!())?;
                let body = self
                    .calendar_event_body(account_id, &resources, event.inner, content.inner)
                    .await?;
                return Ok(event
                    .inner
                    .conflicting_representation(etag())
                    .with_binary_body(body));
            }

            let schedule_tag = event.inner.schedule_tag.as_ref().map(|tag| tag.to_native());
            match writer
                .update(stored, ical, self.headers.if_schedule_tag, ItipMode::Send)
                .await?
            {
                EventWrite::Unchanged => {
                    Ok(HttpResponse::new(StatusCode::NO_CONTENT)
                        .with_schedule_tag_opt(schedule_tag))
                }
                EventWrite::Written(written) => Ok(HttpResponse::new(StatusCode::NO_CONTENT)
                    .with_etag_opt(written.serves_submitted.then_some(written.etag))
                    .with_schedule_tag_opt(written.schedule_tag)),
            }
        } else if let Some((Some(parent), name)) = resources.map_parent(resource_name) {
            if !parent.is_container() {
                return Err(DavError::Code(StatusCode::METHOD_NOT_ALLOWED));
            }

            if attendees > max_attendees {
                return Err(too_many_attendees(max_attendees));
            }
            let new = writer.prepare_create(parent.document_id(), &ical).await?;

            self.validate_headers(
                DavMethod::PUT,
                &mut [ResourceState::missing(
                    account_id,
                    resource.collection,
                    resource_name,
                )],
            )
            .await?;

            let written = writer
                .create(
                    new,
                    EventCreate {
                        name: name.to_string(),
                        ical,
                        size: Some(bytes.len()),
                        itip: ItipMode::Send,
                    },
                )
                .await?;

            Ok(HttpResponse::new(StatusCode::CREATED)
                .with_etag_opt(written.serves_submitted.then_some(written.etag))
                .with_schedule_tag_opt(written.schedule_tag))
        } else {
            Err(DavError::Code(StatusCode::CONFLICT))?
        }
    }
}

#[cold]
pub(super) fn too_many_attendees(max_attendees: usize) -> DavError {
    DavError::Condition(
        DavErrorCondition::new(StatusCode::FORBIDDEN, CalCondition::MaxAttendeesPerInstance)
            .with_details(format!(
                "An event cannot have more than {max_attendees} attendees per instance."
            )),
    )
}
