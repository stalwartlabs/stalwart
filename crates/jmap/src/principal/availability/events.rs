/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::timeline::BusyInterval;
use crate::calendar_event::{
    CalendarSyntheticId,
    get::{EventProjector, ProjectedEvent, ProjectionRequest, ProjectionResults},
};
use calcard::jscalendar::JSCalendar;
use common::{GroupwareResources, Server, auth::AccessToken};
use groupware::{
    cache::GroupwareCache,
    calendar::{
        ArchivedCalendarEventContent, CalendarEventContent,
        availability::{
            AvailabilityCalendars, BusyLevel, ComponentBusy, DefaultFreeBusy, PrincipalRole,
            RelevantCalendar,
        },
        expand::RecurrenceKey,
        identity::CalendarAddresses,
        privacy::{EventPrivacy, EventViewer},
        user::BASE_INSTANCE,
    },
};
use jmap_proto::method::availability::BusyStatus;
use jmap_tools::Value;
use store::{
    ValueKey,
    ahash::AHashMap,
    write::{Archive, ArchiveBytes},
};
use trc::AddContext;
use types::{
    OverlapRule, TimeRange,
    blob::BlobId,
    collection::{Collection, SyncCollection},
    field::CalendarEventField,
    id::Id,
};

pub(super) struct BusyEvents<'x> {
    pub(super) server: &'x Server,
    pub(super) access_token: &'x AccessToken,
    pub(super) principal: &'x AccessToken,
    pub(super) identities: &'x CalendarAddresses,
    pub(super) is_resource: bool,
    pub(super) projection: Option<&'x ProjectionRequest>,
    pub(super) filter: TimeRange,
    pub(super) candidates: TimeRange,
    pub(super) components: Vec<Option<ComponentBusy>>,
    pub(super) intervals: Vec<BusyInterval<(u32, Id)>>,
    pub(super) details: AHashMap<(u32, Id), JSCalendar<'static, Id, BlobId>>,
}

struct BusyEvent<'x> {
    account_id: u32,
    document_id: u32,
    content: &'x ArchivedCalendarEventContent,
    calendar: RelevantCalendar,
    role: PrincipalRole,
    may_read_details: bool,
}

impl BusyEvents<'_> {
    pub(super) async fn collect(&mut self, account_id: u32) -> trc::Result<bool> {
        let server = self.server;
        let resources = server
            .fetch_groupware_resources(
                self.access_token.account_id(),
                account_id,
                SyncCollection::Calendar,
            )
            .await
            .caused_by(trc::location!())?;
        let Some(mut calendars) = self.calendars(&resources, account_id).await? else {
            return Ok(false);
        };
        let mut projector = match self.projection {
            Some(projection) => Some(
                EventProjector::new(
                    server,
                    self.access_token,
                    account_id,
                    resources.clone(),
                    projection,
                )
                .await?,
            ),
            None => None,
        };

        let viewer = EventViewer::of(self.access_token, account_id);
        for resource in resources.resources.iter() {
            let (Some((start, end)), Some(flags)) =
                (resource.event_time_range(), resource.event_flags())
            else {
                continue;
            };
            let privacy = EventPrivacy::from_flags(flags);
            if (privacy == EventPrivacy::Secret && !viewer.is_owner())
                || !self.candidates.overlaps(start, end)
            {
                continue;
            }
            let calendar_ids = resource.child_names();
            let Some(calendar) = calendars.relevant_calendar(calendar_ids) else {
                continue;
            };

            let document_id = resource.document_id();
            let Some(archive) = server
                .store()
                .get_value::<Archive<ArchiveBytes>>(ValueKey::property(
                    account_id,
                    Collection::CalendarEvent,
                    document_id,
                    CalendarEventField::Content,
                ))
                .await
                .caused_by(trc::location!())?
            else {
                continue;
            };
            let content = archive
                .unarchive::<CalendarEventContent>()
                .caused_by(trc::location!())?;
            let role = calendars.role();
            if !self.parse_components(content, &calendar, role) {
                continue;
            }

            let detail_ids = self.push_intervals(BusyEvent {
                account_id,
                document_id,
                content,
                calendar,
                role,
                may_read_details: self.projection.is_some()
                    && privacy != EventPrivacy::Private
                    && calendars.may_read_items(calendar_ids),
            })?;
            if let Some(projector) = projector.as_mut().filter(|_| !detail_ids.is_empty()) {
                let mut projected = ProjectionResults::default();
                projector
                    .project(
                        ProjectedEvent {
                            document_id,
                            content: Some(content),
                            flags,
                            calendar_ids,
                            time_zone: calendar.tz,
                            ids: &detail_ids,
                        },
                        &mut projected,
                    )
                    .await?;
                self.details
                    .extend(projected.found.into_iter().filter_map(|(index, object)| {
                        detail_ids
                            .get(index)
                            .map(|(id, _)| ((account_id, *id), JSCalendar(Value::Object(object))))
                    }));
            }
        }

        Ok(true)
    }

    async fn calendars<'y>(
        &self,
        resources: &'y GroupwareResources,
        account_id: u32,
    ) -> trc::Result<Option<AvailabilityCalendars<'y>>>
    where
        Self: 'y,
    {
        if self.is_resource && account_id == self.principal.account_id() {
            return Ok(Some(AvailabilityCalendars::published(
                resources,
                account_id,
                self.access_token,
            )));
        }
        let default = if self.principal.is_member(account_id) {
            DefaultFreeBusy::resolve(self.server, self.access_token, account_id).await?
        } else {
            DefaultFreeBusy::Denied
        };
        Ok(AvailabilityCalendars::new(
            resources,
            account_id,
            self.access_token,
            self.principal,
            default,
        ))
    }

    fn parse_components(
        &mut self,
        content: &ArchivedCalendarEventContent,
        calendar: &RelevantCalendar,
        role: PrincipalRole,
    ) -> bool {
        self.components.clear();
        self.components.extend(
            content
                .unfiltered()
                .event
                .components
                .iter()
                .map(|component| {
                    ComponentBusy::parse(component, self.identities, role)
                        .filter(|busy| calendar.includes(busy) && !busy.is_declined_or_delegated())
                }),
        );
        self.components.iter().any(Option::is_some)
    }

    fn push_intervals(&mut self, event: BusyEvent<'_>) -> trc::Result<Vec<(Id, usize)>> {
        let max_instances = self.server.core.groupware.max_ical_instances;
        let preferences = match event.role {
            PrincipalRole::Owner => None,
            PrincipalRole::Sharee => event.content.preferences(self.principal.account_id()),
        };
        let mut detail_ids: Vec<(Id, usize)> = Vec::new();

        for expansion in event
            .content
            .unfiltered()
            .expand(event.calendar.tz, self.filter, OverlapRule::Jmap)
            .unwrap_or_default()
        {
            let Some(Some(busy)) = self.components.get(expansion.comp_id as usize) else {
                continue;
            };
            if expansion.end <= expansion.start {
                continue;
            }
            let recurrence_key = (preferences.is_some()
                || (event.may_read_details && busy.is_recurrent_or_override()))
            .then(|| expansion.recurrence_key())
            .flatten();
            if preferences
                .and_then(|preferences| {
                    preferences.is_free(recurrence_key.map_or(BASE_INSTANCE, RecurrenceKey::prefix))
                })
                .unwrap_or(false)
            {
                continue;
            }
            if self.intervals.len() == max_instances {
                return Err(trc::JmapEvent::TooLarge
                    .into_err()
                    .details("The number of expanded instances exceeds the server limit"));
            }
            let event_id = match (event.may_read_details, busy.is_recurrent_or_override()) {
                (false, _) => None,
                (true, true) => recurrence_key
                    .map(|key| <Id as CalendarSyntheticId>::new(key, event.document_id)),
                (true, false) => Some(Id::from(event.document_id)),
            };
            detail_ids.extend(event_id.map(|id| (id, 0)));
            self.intervals.push(BusyInterval {
                start: expansion.start,
                end: expansion.end,
                status: busy.busy_status(),
                event: event_id.map(|id| (event.account_id, id)),
            });
        }

        detail_ids.sort_unstable_by_key(|(id, _)| *id);
        detail_ids.dedup_by_key(|(id, _)| *id);
        for (position, (_, index)) in detail_ids.iter_mut().enumerate() {
            *index = position;
        }
        Ok(detail_ids)
    }
}

trait JmapBusyStatus {
    fn busy_status(&self) -> BusyStatus;
}

impl JmapBusyStatus for ComponentBusy {
    fn busy_status(&self) -> BusyStatus {
        match self.busy_level() {
            BusyLevel::Confirmed => BusyStatus::Confirmed,
            BusyLevel::Tentative => BusyStatus::Tentative,
            BusyLevel::Unavailable
                if self.is_confirmed()
                    && (!self.is_participant() || self.is_unanswered_owner()) =>
            {
                BusyStatus::Confirmed
            }
            BusyLevel::Unavailable => BusyStatus::Unavailable,
        }
    }
}
