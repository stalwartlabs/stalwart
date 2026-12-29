/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{
    DavError, DavErrorCondition, DavMethod,
    calendar::freebusy::FreeBusyScope,
    common::{precondition::ResourceState, quoted_etag},
    request::DavRequest,
};
use calcard::{
    Entry, Parser,
    common::PartialDateTime,
    icalendar::{
        ICalendar, ICalendarComponentType, ICalendarEntry, ICalendarMethod, ICalendarProperty,
        ICalendarValue, Uri,
    },
};
use dav_proto::schema::{
    property::Rfc1123DateTime,
    request::FreeBusyQuery,
    response::{CalCondition, Href, ScheduleResponse, ScheduleResponseItem},
};
use groupware::{
    DestroyArchive,
    calendar::{
        CalendarEventNotification, CalendarEventNotificationContent,
        availability::{AvailabilityCalendars, DefaultFreeBusy},
    },
    strip_mailto_scheme,
    write::ItemWrite,
};
use http_proto::HttpResponse;
use hyper::StatusCode;
use store::{
    ValueKey,
    write::{Archive, ArchiveBytes},
};
use store::{ahash::AHashMap, write::BatchBuilder};
use trc::AddContext;
use types::{
    collection::{Collection, SyncCollection},
    field::CalendarNotificationField,
};
use utils::sanitize_email;

impl DavRequest<'_> {
    pub(crate) async fn handle_scheduling_get_request(
        &self,
        is_head: bool,
    ) -> crate::Result<HttpResponse> {
        let resource_ = self.request_uri().await?;
        let account_id = resource_.account_id;
        let resources = self
            .groupware_resources(account_id, SyncCollection::CalendarEventNotification)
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

        if !self.access_token.is_member(account_id) {
            return Err(DavError::Code(StatusCode::FORBIDDEN));
        }

        let event_ = self
            .server
            .store()
            .get_value::<Archive<ArchiveBytes>>(ValueKey::archive(
                account_id,
                Collection::CalendarEventNotification,
                resource.document_id(),
            ))
            .await
            .caused_by(trc::location!())?
            .ok_or(DavError::Code(StatusCode::NOT_FOUND))?;
        let event = event_
            .unarchive::<CalendarEventNotification>()
            .caused_by(trc::location!())?;

        let etag = quoted_etag(event.etag.to_native().into());
        self.validate_headers(
            DavMethod::GET,
            &mut [ResourceState::existing(
                account_id,
                Collection::CalendarEventNotification,
                resource.document_id(),
                path,
            )
            .with_etag(&etag)],
        )
        .await?;

        let response = HttpResponse::new(StatusCode::OK)
            .with_content_type("text/calendar; charset=utf-8")
            .with_etag(etag)
            .with_last_modified(Rfc1123DateTime::new(i64::from(event.modified)).to_string());

        if is_head {
            return Ok(response.with_content_length(event.size.to_native() as usize));
        }

        let content_ = self
            .server
            .store()
            .get_value::<Archive<ArchiveBytes>>(ValueKey::property(
                account_id,
                Collection::CalendarEventNotification,
                resource.document_id(),
                CalendarNotificationField::Content,
            ))
            .await
            .caused_by(trc::location!())?
            .ok_or(DavError::Code(StatusCode::NOT_FOUND))?;
        let content = content_
            .unarchive::<CalendarEventNotificationContent>()
            .caused_by(trc::location!())?;

        let mut body = String::with_capacity(event.size.to_native() as usize);
        if let Some(ical) = content.calendar_data() {
            let _ = ical.write_to(&mut body);
        }
        Ok(response.with_binary_body(body))
    }

    pub(crate) async fn handle_scheduling_delete_request(&self) -> crate::Result<HttpResponse> {
        let resource = self.request_uri().await?;
        let account_id = resource.account_id;
        let delete_path = resource
            .resource
            .filter(|r| !r.is_empty())
            .ok_or(DavError::Code(StatusCode::FORBIDDEN))?;
        let resources = self
            .groupware_resources(account_id, SyncCollection::CalendarEventNotification)
            .await?;

        let resource = resources
            .by_path(delete_path)
            .ok_or(DavError::Code(StatusCode::NOT_FOUND))?;
        if resource.is_container() {
            return Err(DavError::Code(StatusCode::METHOD_NOT_ALLOWED));
        }

        if !self.access_token.is_member(account_id) {
            return Err(DavError::Code(StatusCode::FORBIDDEN));
        }

        let document_id = resource.document_id();
        let event_ = self
            .server
            .store()
            .get_value::<Archive<ArchiveBytes>>(ValueKey::archive(
                account_id,
                Collection::CalendarEventNotification,
                document_id,
            ))
            .await
            .caused_by(trc::location!())?
            .ok_or(DavError::Code(StatusCode::NOT_FOUND))?;
        let event = event_
            .to_unarchived::<CalendarEventNotification>()
            .caused_by(trc::location!())?;

        self.validate_headers(
            DavMethod::DELETE,
            &mut [ResourceState::existing(
                account_id,
                Collection::CalendarEventNotification,
                document_id,
                delete_path,
            )
            .with_etag(quoted_etag(event.inner.etag.to_native().into()))],
        )
        .await?;

        let mut batch = BatchBuilder::new();
        DestroyArchive(event)
            .delete(
                ItemWrite::new(self.changed_by(account_id).await?, account_id, document_id),
                &mut batch,
            )
            .caused_by(trc::location!())?;

        self.server
            .commit_batch(batch)
            .await
            .caused_by(trc::location!())?;

        Ok(HttpResponse::new(StatusCode::NO_CONTENT))
    }

    pub(crate) async fn handle_scheduling_post_request(
        &self,
        bytes: &[u8],
    ) -> crate::Result<HttpResponse> {
        let resource = self.request_uri().await?;
        if resource.resource.is_none_or(|r| r != "outbox") {
            return Err(DavError::Code(StatusCode::FORBIDDEN));
        }

        if bytes.len() > self.server.core.groupware.max_ical_size {
            return Err(DavError::Condition(DavErrorCondition::new(
                StatusCode::PRECONDITION_FAILED,
                CalCondition::MaxResourceSize(self.server.core.groupware.max_ical_size as u32),
            )));
        }
        let itip_raw = std::str::from_utf8(bytes)
            .map_err(|_| invalid_message("Invalid UTF-8 in iCalendar data"))?;
        let itip = match Parser::new(itip_raw).entry() {
            Entry::ICalendar(ical) if ical.components.len() > 1 => ical,
            _ => return Err(invalid_message("Failed to parse iCalendar data")),
        };
        let message = FreeBusyMessage::parse(&itip).map_err(invalid_message)?;

        let mut response = ScheduleResponse::default();
        for (email, &attendee) in &message.attendees {
            let (request_status, calendar_data) =
                match self.attendee_freebusy(&message, email, attendee).await? {
                    Ok(calendar_data) => ("2.0;Success", Some(calendar_data)),
                    Err(request_status) => (request_status, None),
                };
            response.items.0.push(ScheduleResponseItem {
                recipient: Href(format!("mailto:{email}")),
                request_status: request_status.into(),
                calendar_data,
            });
        }

        Ok(HttpResponse::new(StatusCode::OK).with_xml_body(response.to_xml()))
    }

    async fn attendee_freebusy(
        &self,
        message: &FreeBusyMessage<'_>,
        email: &str,
        attendee: &ICalendarEntry,
    ) -> crate::Result<Result<String, &'static str>> {
        let target = match self
            .server
            .account_id_from_email(email, true)
            .await
            .caused_by(trc::location!())?
        {
            Some(account_id) => self
                .server
                .try_account(account_id)
                .await
                .caused_by(trc::location!())?
                .and_then(|account| {
                    if self.access_token.is_member(account_id) {
                        return Some((account, DefaultFreeBusy::Granted));
                    }
                    let same_tenant = account.is_same_tenant(self.access_token);
                    (same_tenant || self.access_token.may_query_any_account()).then(|| {
                        (
                            account,
                            DefaultFreeBusy::of(
                                same_tenant && self.server.core.groupware.share_free_busy,
                            ),
                        )
                    })
                }),
            None => None,
        };
        let Some((account, default)) = target else {
            return Ok(Err("3.7;Invalid calendar user or insufficient permissions"));
        };
        let account_id = account.account_id();
        let resources = self
            .groupware_resources(account_id, SyncCollection::Calendar)
            .await?;
        let calendars = if account.resource_kind().is_some() {
            Some(AvailabilityCalendars::published(
                &resources,
                account_id,
                self.access_token,
            ))
        } else {
            AvailabilityCalendars::owner(&resources, account_id, self.access_token, default)
        };
        let Some(calendars) = calendars else {
            return Ok(Err("3.8;No authority"));
        };
        let mut free_busy = match self
            .build_freebusy_object(
                FreeBusyQuery::new(message.start, message.end),
                &resources,
                account_id,
                FreeBusyScope::Account(calendars),
            )
            .await
        {
            Ok(free_busy) => free_busy,
            Err(DavError::Code(StatusCode::PAYLOAD_TOO_LARGE)) => {
                return Ok(Err("3.10;Request entity too large"));
            }
            Err(err) => return Err(err),
        };

        if let [calendar, component, ..] = free_busy.components.as_mut_slice() {
            calendar.entries.push(
                ICalendarEntry::new(ICalendarProperty::Method).with_value(ICalendarMethod::Reply),
            );
            component.entries.extend(
                [message.organizer, attendee]
                    .into_iter()
                    .chain(message.uid)
                    .cloned(),
            );
        }

        Ok(Ok(free_busy.to_string()))
    }
}

struct FreeBusyMessage<'x> {
    start: i64,
    end: i64,
    organizer: &'x ICalendarEntry,
    attendees: AHashMap<String, &'x ICalendarEntry>,
    uid: Option<&'x ICalendarEntry>,
}

impl<'x> FreeBusyMessage<'x> {
    fn parse(itip: &'x ICalendar) -> Result<Self, &'static str> {
        let mut components = itip
            .components
            .iter()
            .filter(|component| component.component_type == ICalendarComponentType::VFreebusy);
        let component = components.next();
        if components.next().is_some() {
            return Err("Multiple VFREEBUSY components found");
        }

        let tz_resolver = itip.build_tz_resolver();
        let mut start = None;
        let mut end = None;
        let mut organizer = None;
        let mut attendees = AHashMap::new();
        let mut uid = None;
        for entry in component.iter().flat_map(|component| &component.entries) {
            let timestamp = |dt: &PartialDateTime| {
                dt.to_date_time_with_tz(tz_resolver.resolve_or_default(entry.tz_id()))
                    .map(|date| date.timestamp())
            };
            match (&entry.name, entry.values.first()) {
                (ICalendarProperty::Dtstart, Some(ICalendarValue::PartialDateTime(dt))) => {
                    start = timestamp(dt);
                }
                (ICalendarProperty::Dtend, Some(ICalendarValue::PartialDateTime(dt))) => {
                    end = timestamp(dt);
                }
                (ICalendarProperty::Uid, Some(ICalendarValue::Text(_))) => {
                    uid = Some(entry);
                }
                (
                    ICalendarProperty::Organizer,
                    Some(ICalendarValue::Text(_) | ICalendarValue::Uri(Uri::Location(_))),
                ) => {
                    organizer = Some(entry);
                }
                (
                    ICalendarProperty::Attendee,
                    Some(ICalendarValue::Text(value) | ICalendarValue::Uri(Uri::Location(value))),
                ) => {
                    if let Some(email) = sanitize_email(strip_mailto_scheme(value.as_str())) {
                        attendees.insert(email, entry);
                    }
                }
                _ => {}
            }
        }

        let (Some(start), Some(end)) = (start, end) else {
            return Err("Missing DTSTART or DTEND in VFREEBUSY component");
        };
        let Some(organizer) = organizer else {
            return Err("Missing ORGANIZER in VFREEBUSY component");
        };
        if attendees.is_empty() {
            return Err("Missing ATTENDEE in VFREEBUSY component");
        }

        Ok(FreeBusyMessage {
            start,
            end,
            organizer,
            attendees,
            uid,
        })
    }
}

fn invalid_message(details: &'static str) -> DavError {
    DavErrorCondition::new(
        StatusCode::BAD_REQUEST,
        CalCondition::ValidSchedulingMessage,
    )
    .with_details(details)
    .into()
}
