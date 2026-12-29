/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

mod busy;

pub(crate) use busy::FreeBusyPeriods;

use super::query::EventTimeRange;
use crate::{DavError, request::DavRequest};
use busy::BusyIntervals;
use calcard::{
    common::{PartialDateTime, timezone::Tz},
    icalendar::{
        ICalendar, ICalendarComponent, ICalendarComponentType, ICalendarEntry, ICalendarProperty,
    },
};
use common::{DavResourcePath, GroupwareResourceRef, GroupwareResources, PROD_ID};
use dav_proto::schema::request::FreeBusyQuery;
use groupware::calendar::{
    CalendarEventContent,
    availability::{AvailabilityCalendars, Inclusion, PrincipalRole},
    identity::ParticipantIdentityAddresses,
    privacy::{CachedEventPrivacy, EventPrivacy},
    working_hours::WorkingHoursHandler,
};
use http_proto::HttpResponse;
use hyper::StatusCode;
use store::{ahash::AHashMap, roaring::RoaringBitmap, write::now};
use trc::AddContext;
use types::{
    TimeRange,
    acl::Acl,
    collection::{Collection, SyncCollection},
    field::CalendarEventField,
};
use utils::map::bitmap::Bitmap;

pub(crate) enum FreeBusyScope<'x> {
    Collection(DavResourcePath<'x>),
    Account(AvailabilityCalendars<'x>),
}

#[derive(Clone, Copy)]
struct SelectedEvent {
    privacy: EventPrivacy,
    tz: Tz,
    attending_only: bool,
}

struct EventSelection {
    events: AHashMap<u32, SelectedEvent>,
    role: PrincipalRole,
}

impl DavRequest<'_> {
    pub(crate) async fn handle_calendar_freebusy_request(
        &self,
        request: FreeBusyQuery,
    ) -> crate::Result<HttpResponse> {
        let resource_ = self
            .parse_uri(self.headers.uri, StatusCode::NOT_FOUND)
            .await?
            .into_owned_uri()?;
        let account_id = resource_.account_id;
        let has_account_access = self
            .access_token
            .has_access(account_id, resource_.collection);
        let access_error = if has_account_access {
            StatusCode::NOT_FOUND
        } else {
            StatusCode::FORBIDDEN
        };
        let resources = self
            .groupware_resources(account_id, SyncCollection::Calendar)
            .await?;
        let resource = resources
            .by_path(
                resource_
                    .resource
                    .ok_or(DavError::Code(StatusCode::METHOD_NOT_ALLOWED))?,
            )
            .filter(|resource| {
                has_account_access
                    || (resource.is_container()
                        && resources.has_access_to_container(
                            self.access_token,
                            resource.document_id(),
                            Bitmap::from_iter([Acl::ReadItems, Acl::SchedulingReadFreeBusy]),
                        ))
            })
            .ok_or(DavError::Code(access_error))?;
        if !resource.is_container() {
            return Err(DavError::Code(StatusCode::METHOD_NOT_ALLOWED));
        }

        self.build_freebusy_object(
            request,
            &resources,
            account_id,
            FreeBusyScope::Collection(resource),
        )
        .await
        .map(|ical| {
            HttpResponse::new(StatusCode::OK)
                .with_content_type("text/calendar; charset=utf-8")
                .with_text_body(ical.to_string())
        })
    }

    pub(crate) async fn build_freebusy_object(
        &self,
        request: FreeBusyQuery,
        resources: &GroupwareResources,
        account_id: u32,
        scope: FreeBusyScope<'_>,
    ) -> crate::Result<ICalendar> {
        let mut freebusy = ICalendarComponent::new(ICalendarComponentType::VFreebusy);
        if let Some(range) = request.range {
            let busy = self
                .busy_intervals(range, resources, account_id, scope)
                .await?;
            freebusy.entries = [
                (ICalendarProperty::Dtstart, range.start),
                (ICalendarProperty::Dtend, range.end),
                (ICalendarProperty::Dtstamp, now() as i64),
            ]
            .into_iter()
            .map(|(name, timestamp)| {
                ICalendarEntry::new(name).with_value(PartialDateTime::from_utc_timestamp(timestamp))
            })
            .chain(busy.into_entries())
            .collect();
        }
        let mut calendar = ICalendarComponent::vcalendar(PROD_ID);
        calendar.component_ids.push(1);

        Ok(ICalendar {
            components: vec![calendar, freebusy],
        })
    }

    async fn busy_intervals(
        &self,
        range: TimeRange,
        resources: &GroupwareResources,
        account_id: u32,
        scope: FreeBusyScope<'_>,
    ) -> crate::Result<BusyIntervals> {
        let is_itip = matches!(scope, FreeBusyScope::Account(_));
        let EventSelection { events, role } =
            self.select_busy_events(&range, resources, account_id, scope);
        let identities = if events.values().any(|event| event.attending_only) {
            Some(
                self.server
                    .account_identity_addresses(account_id)
                    .await
                    .caused_by(trc::location!())?,
            )
        } else {
            None
        };

        let mut busy = BusyIntervals::new(range, self.server.core.groupware.max_ical_instances);
        if !events.is_empty() {
            self.server
                .archives(
                    account_id,
                    Collection::CalendarEvent,
                    CalendarEventField::Content.field(),
                    &events.keys().copied().collect::<RoaringBitmap>(),
                    |document_id, archive| {
                        if let Some(selected) = events.get(&document_id) {
                            let content = archive
                                .unarchive::<CalendarEventContent>()
                                .caused_by(trc::location!())?;
                            busy.add_event(content, *selected, identities.as_ref(), role);
                        }
                        Ok(!busy.is_exceeded())
                    },
                )
                .await
                .caused_by(trc::location!())?;
        }

        if is_itip
            && !busy.is_exceeded()
            && let Some(account) = self
                .server
                .try_account(account_id)
                .await
                .caused_by(trc::location!())?
            && let Some(schedule) = self
                .server
                .working_schedule(&account)
                .await
                .caused_by(trc::location!())?
        {
            busy.add_unavailable(schedule.unavailable(range.start, range.end));
        }

        if busy.is_exceeded() {
            Err(DavError::Code(StatusCode::PAYLOAD_TOO_LARGE))
        } else {
            Ok(busy)
        }
    }

    fn select_busy_events(
        &self,
        range: &TimeRange,
        resources: &GroupwareResources,
        account_id: u32,
        scope: FreeBusyScope<'_>,
    ) -> EventSelection {
        let is_owner = self.access_token.is_member(account_id);
        let visible_privacy = |resource: &GroupwareResourceRef<'_>| {
            if is_owner {
                Some(EventPrivacy::Public)
            } else {
                resource
                    .event_privacy()
                    .filter(|privacy| *privacy != EventPrivacy::Secret)
            }
        };

        match scope {
            FreeBusyScope::Collection(collection) => {
                let shared_acls = Bitmap::from_iter([Acl::ReadItems, Acl::SchedulingReadFreeBusy]);
                let tz = collection
                    .resource
                    .calendar_preferences(account_id)
                    .map_or(Tz::UTC, |p| p.tz);
                EventSelection {
                    events: resources
                        .children(collection.document_id())
                        .filter_map(|child| {
                            let privacy = visible_privacy(&child.resource)?;
                            ((is_owner
                                || resources.is_shared_item(
                                    &child.resource,
                                    self.access_token,
                                    &shared_acls,
                                    true,
                                ))
                                && child.resource.resource.is_in_time_range(range))
                            .then_some((
                                child.document_id(),
                                SelectedEvent {
                                    privacy,
                                    tz,
                                    attending_only: false,
                                },
                            ))
                        })
                        .collect(),
                    role: PrincipalRole::Owner,
                }
            }
            FreeBusyScope::Account(mut calendars) => EventSelection {
                role: calendars.role(),
                events: resources
                    .resources
                    .iter()
                    .filter(|resource| resource.resource.is_in_time_range(range))
                    .filter_map(|resource| {
                        let privacy = visible_privacy(&resource)?;
                        let calendar = calendars.relevant_calendar(resource.child_names())?;
                        Some((
                            resource.document_id(),
                            SelectedEvent {
                                privacy,
                                tz: calendar.tz,
                                attending_only: calendar.inclusion == Inclusion::Attending,
                            },
                        ))
                    })
                    .collect(),
            },
        }
    }
}
