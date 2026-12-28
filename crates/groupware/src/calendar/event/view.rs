/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{
    SizeWriter,
    cache::GroupwareCache,
    calendar::{
        ArchivedCalendarEvent, ArchivedCalendarEventContent, CalendarEventContent,
        CalendarEventData, EVENT_HAS_ALARMS, EVENT_HIDE_ATTENDEES, EventPreferences,
        alarm::alerts::{
            DefaultAlerts, DefaultAlertsResolver, DefaultAlertsView, ICalendarDefaultAlerts,
        },
        attendee_view::{AttendeeView, VisibleAttendees},
        event::writer::{EventWriteError, EventWriteResult},
        identity::{CalendarAddresses, ParticipantIdentityAddresses},
        privacy::{EventPrivacy, EventViewer, PrivacyDenied},
        rights::EventAcl,
        user::UserDataView,
    },
};
use calcard::icalendar::ICalendar;
use common::{ArchivedDavName, CachedName, GroupwareResources, Server, auth::AccessToken};
use std::{fmt, sync::Arc};
use store::write::serialize::rkyv_deserialize;
use trc::AddContext;
use types::collection::{Collection, SyncCollection};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ViewRules {
    user_data: UserDataView,
    default_alerts: Option<DefaultAlertsView>,
    attendees: AttendeeFilter,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AttendeeFilter {
    ICalendar,
    JSCalendar,
    RemoveAll,
}

pub struct EventAudience<'x> {
    server: &'x Server,
    access_token: &'x AccessToken,
    rules: ViewRules,
    resources: Option<(u32, Arc<GroupwareResources>)>,
    identities: Option<Arc<CalendarAddresses>>,
    default_alerts: DefaultAlertsResolver,
}

#[derive(Clone, Copy)]
pub struct LoadedAudience<'x> {
    access_token: &'x AccessToken,
    resources: &'x GroupwareResources,
    identities: Option<&'x Arc<CalendarAddresses>>,
    rules: ViewRules,
}

#[derive(Clone, Copy)]
pub struct SharedEvent<'c> {
    account_id: u32,
    is_sharee: bool,
    flags: u16,
    names: EventNames<'c>,
    content: &'c ArchivedCalendarEventContent,
}

#[derive(Clone, Copy)]
enum EventNames<'c> {
    Record(&'c [ArchivedDavName]),
    Cache(&'c [CachedName]),
}

pub enum EventView<'c> {
    Stored(&'c ArchivedCalendarEventContent),
    Adapted(AdaptedEvent),
}

pub struct AdaptedEvent {
    data: CalendarEventData,
    hidden_from: Option<Arc<CalendarAddresses>>,
    is_times_only: bool,
}

pub struct CopiedEvent {
    pub content: CalendarEventContent,
    pub must_expand: bool,
    pub hides_attendees: bool,
}

impl ViewRules {
    pub const CALDAV: ViewRules = ViewRules {
        user_data: UserDataView::AlertsOnly,
        default_alerts: Some(DefaultAlertsView::ICalendar),
        attendees: AttendeeFilter::ICalendar,
    };
    pub const JMAP: ViewRules = ViewRules {
        user_data: UserDataView::Full,
        default_alerts: Some(DefaultAlertsView::Replace),
        attendees: AttendeeFilter::JSCalendar,
    };
    pub const EXCHANGE: ViewRules = ViewRules {
        user_data: UserDataView::AlertsOnly,
        default_alerts: None,
        attendees: AttendeeFilter::ICalendar,
    };

    pub const fn without_default_alerts(self) -> Self {
        ViewRules {
            default_alerts: None,
            ..self
        }
    }

    pub const fn without_attendees(self) -> Self {
        ViewRules {
            attendees: AttendeeFilter::RemoveAll,
            ..self
        }
    }

    fn matches_stored(
        self,
        flags: u16,
        content: &ArchivedCalendarEventContent,
        personal_id: u32,
    ) -> bool {
        self.user_data == UserDataView::AlertsOnly
            && flags & EVENT_HAS_ALARMS == 0
            && content.preferences(personal_id).is_none()
            && !content
                .data
                .event
                .components
                .iter()
                .any(|component| component.component_type.is_alarm())
    }
}

impl EventNames<'_> {
    fn calendar_ids(&self) -> impl Iterator<Item = u32> + Clone {
        let (stored, cached) = match self {
            EventNames::Record(names) => (*names, &[][..]),
            EventNames::Cache(names) => (&[][..], *names),
        };
        stored
            .iter()
            .map(ArchivedDavName::parent_id)
            .chain(cached.iter().map(|name| name.parent_id))
    }
}

impl<'c> SharedEvent<'c> {
    pub fn of(
        account_id: u32,
        event: &'c ArchivedCalendarEvent,
        content: &'c ArchivedCalendarEventContent,
    ) -> Self {
        SharedEvent {
            account_id,
            is_sharee: false,
            flags: event.flags.to_native(),
            names: EventNames::Record(&event.names),
            content,
        }
    }

    pub fn cached(
        account_id: u32,
        flags: u16,
        names: &'c [CachedName],
        content: &'c ArchivedCalendarEventContent,
    ) -> Self {
        SharedEvent {
            account_id,
            is_sharee: false,
            flags,
            names: EventNames::Cache(names),
            content,
        }
    }

    pub fn seen_by(self, viewer: EventViewer) -> Self {
        SharedEvent {
            is_sharee: self.is_sharee || !viewer.is_owner(),
            ..self
        }
    }

    fn viewer(&self, access_token: &AccessToken) -> EventViewer {
        if self.is_sharee {
            EventViewer::Sharee
        } else {
            EventViewer::of(access_token, self.account_id)
        }
    }

    fn privacy(&self, viewer: EventViewer) -> EventPrivacy {
        if viewer.is_owner() {
            return EventPrivacy::Public;
        }
        let privacy = EventPrivacy::from_flags(self.flags);
        match self.names {
            EventNames::Record(_) => privacy,
            EventNames::Cache(_) => privacy.max(EventPrivacy::of_event(&self.content.data.event)),
        }
    }

    fn may_hide_attendees(&self, viewer: EventViewer) -> bool {
        !viewer.is_owner() && self.flags & EVENT_HIDE_ATTENDEES != 0
    }

    fn restricted_acl(
        &self,
        viewer: EventViewer,
        resources: &GroupwareResources,
        access_token: &AccessToken,
    ) -> Option<EventAcl> {
        let acl = EventAcl::for_calendars(resources, access_token, self.names.calendar_ids());
        AttendeeView::is_restricted(self.flags, viewer, &acl).then_some(acl)
    }

    fn hidden_from(
        &self,
        acl: &EventAcl,
        identities: &Arc<CalendarAddresses>,
    ) -> Option<Arc<CalendarAddresses>> {
        (!acl.may_write(identities.archived_event_ownership(&self.content.data.event)))
            .then(|| identities.clone())
    }
}

struct EventAdapter {
    viewer: EventViewer,
    personal_id: u32,
    rules: ViewRules,
    default_alerts: Option<(DefaultAlerts, DefaultAlertsView)>,
    hidden_from: Option<Arc<CalendarAddresses>>,
}

impl EventAdapter {
    fn adapt<'c>(self, event: SharedEvent<'c>) -> trc::Result<EventView<'c>> {
        let content = event.content;
        if self.default_alerts.is_none()
            && self.hidden_from.is_none()
            && (self.viewer.is_owner()
                || self
                    .rules
                    .matches_stored(event.flags, content, self.personal_id))
        {
            return Ok(EventView::Stored(content));
        }

        let mut data =
            rkyv_deserialize::<_, CalendarEventData>(&content.data).caused_by(trc::location!())?;
        if !self.viewer.is_owner() {
            data.apply_user_data(
                content.personal_data(self.personal_id)?.as_ref(),
                self.rules.user_data,
            );
        }
        if let Some((alerts, view)) = &self.default_alerts {
            data.event.apply_default_alerts(alerts, *view);
        }
        let mut hidden_from = self.hidden_from;
        if self.rules.attendees != AttendeeFilter::JSCalendar
            && let Some(identities) = hidden_from.take()
        {
            data.event.hide_attendees(&identities);
        }
        data.alarms = Box::default();

        Ok(EventView::Adapted(AdaptedEvent {
            data,
            hidden_from,
            is_times_only: false,
        }))
    }
}

impl ArchivedCalendarEventContent {
    fn personal_data(&self, personal_id: u32) -> trc::Result<Option<EventPreferences>> {
        self.preferences(personal_id)
            .map(rkyv_deserialize)
            .transpose()
            .caused_by(trc::location!())
    }

    fn times_only(&self, personal_id: u32, user_data: UserDataView) -> trc::Result<EventView<'_>> {
        let mut data =
            rkyv_deserialize::<_, CalendarEventData>(&self.data).caused_by(trc::location!())?;
        if user_data == UserDataView::Full {
            data.apply_user_data(self.personal_data(personal_id)?.as_ref(), user_data);
        }
        let content = CalendarEventContent {
            data,
            preferences: vec![],
        };
        Ok(EventView::Adapted(AdaptedEvent {
            data: content.into_private_view().data,
            hidden_from: None,
            is_times_only: true,
        }))
    }
}

impl<'x> LoadedAudience<'x> {
    pub fn new(
        access_token: &'x AccessToken,
        resources: &'x GroupwareResources,
        identities: Option<&'x Arc<CalendarAddresses>>,
        rules: ViewRules,
    ) -> Self {
        LoadedAudience {
            access_token,
            resources,
            identities,
            rules: rules.without_default_alerts(),
        }
    }

    pub fn view<'c>(&self, event: SharedEvent<'c>) -> trc::Result<Option<EventView<'c>>> {
        let viewer = event.viewer(self.access_token);
        let personal_id = self
            .access_token
            .personal_id(event.account_id, Collection::Calendar);
        match event.privacy(viewer).check_access(viewer) {
            Ok(()) => {}
            Err(PrivacyDenied::NotFound) => return Ok(None),
            Err(PrivacyDenied::Forbidden) => {
                return event
                    .content
                    .times_only(personal_id, self.rules.user_data)
                    .map(Some);
            }
        }
        let hidden_from = event
            .may_hide_attendees(viewer)
            .then(|| event.restricted_acl(viewer, self.resources, self.access_token))
            .flatten()
            .and_then(|acl| match self.identities {
                Some(identities) if self.rules.attendees != AttendeeFilter::RemoveAll => {
                    event.hidden_from(&acl, identities)
                }
                _ => Some(Arc::default()),
            });

        EventAdapter {
            viewer,
            personal_id,
            rules: self.rules,
            default_alerts: None,
            hidden_from,
        }
        .adapt(event)
        .map(Some)
    }
}

impl<'x> EventAudience<'x> {
    pub fn new(server: &'x Server, access_token: &'x AccessToken, rules: ViewRules) -> Self {
        EventAudience {
            server,
            access_token,
            rules,
            resources: None,
            identities: None,
            default_alerts: DefaultAlertsResolver::default(),
        }
    }

    pub fn set_resources(&mut self, account_id: u32, resources: Arc<GroupwareResources>) {
        self.resources = Some((account_id, resources));
    }

    pub async fn identities(&mut self) -> trc::Result<&Arc<CalendarAddresses>> {
        match &mut self.identities {
            Some(identities) => Ok(identities),
            identities => Ok(identities.insert(Arc::new(
                self.server
                    .account_identity_addresses(self.access_token.account_id())
                    .await
                    .caused_by(trc::location!())?,
            ))),
        }
    }

    pub fn loaded_identities(&self) -> Option<&Arc<CalendarAddresses>> {
        self.identities.as_ref()
    }

    pub async fn view<'c>(&mut self, event: SharedEvent<'c>) -> trc::Result<Option<EventView<'c>>> {
        let viewer = event.viewer(self.access_token);
        let account_id = event.account_id;
        let content = event.content;
        let personal_id = self
            .access_token
            .personal_id(account_id, Collection::Calendar);
        match event.privacy(viewer).check_access(viewer) {
            Ok(()) => {}
            Err(PrivacyDenied::NotFound) => return Ok(None),
            Err(PrivacyDenied::Forbidden) => {
                return content
                    .times_only(personal_id, self.rules.user_data)
                    .map(Some);
            }
        }

        let default_alerts = match self.rules.default_alerts {
            Some(view)
                if content
                    .preferences(personal_id)
                    .is_some_and(|preferences| preferences.use_default_alerts()) =>
            {
                let ids = event.names.calendar_ids();
                let (server, resolver) = (self.server, &mut self.default_alerts);
                let alerts = if view == DefaultAlertsView::ICalendar {
                    resolver
                        .resolve_for_ical_view(server, account_id, personal_id, content, ids)
                        .await
                } else {
                    resolver
                        .resolve_for_content(server, account_id, personal_id, content, ids)
                        .await
                }
                .caused_by(trc::location!())?;
                alerts.is_enabled().then_some((alerts, view))
            }
            _ => None,
        };
        let hidden_from = self.hidden_from(&event, viewer).await?;

        EventAdapter {
            viewer,
            personal_id,
            rules: self.rules,
            default_alerts,
            hidden_from,
        }
        .adapt(event)
        .map(Some)
    }

    pub async fn copy(
        &mut self,
        event: SharedEvent<'_>,
        to_account_id: u32,
    ) -> EventWriteResult<CopiedEvent> {
        let viewer = event.viewer(self.access_token);
        event.privacy(viewer).check_access(viewer)?;
        let hidden_from = self.hidden_from(&event, viewer).await?;
        let mut content = rkyv_deserialize::<_, CalendarEventContent>(event.content)
            .caused_by(trc::location!())?;
        let has_new_alerts = content
            .transfer_alerts(self.access_token, event.account_id, to_account_id)
            .map_err(EventWriteError::UserData)?;
        let mut hides_dates = false;
        if let Some(identities) = &hidden_from {
            hides_dates = content.remove_hidden_attendees(identities);
        }
        Ok(CopiedEvent {
            content,
            must_expand: has_new_alerts || hides_dates,
            hides_attendees: hidden_from.is_some(),
        })
    }

    async fn hidden_from(
        &mut self,
        event: &SharedEvent<'_>,
        viewer: EventViewer,
    ) -> trc::Result<Option<Arc<CalendarAddresses>>> {
        if !event.may_hide_attendees(viewer) {
            return Ok(None);
        }
        let account_id = event.account_id;
        let resources = match &self.resources {
            Some((loaded_id, resources)) if *loaded_id == account_id => resources,
            _ => {
                let resources = self
                    .server
                    .fetch_groupware_resources(
                        self.access_token.account_id(),
                        account_id,
                        SyncCollection::Calendar,
                    )
                    .await
                    .caused_by(trc::location!())?;
                &self.resources.insert((account_id, resources)).1
            }
        };
        let Some(acl) = event.restricted_acl(viewer, resources, self.access_token) else {
            return Ok(None);
        };
        if self.rules.attendees == AttendeeFilter::RemoveAll {
            return Ok(Some(Arc::default()));
        }
        Ok(event.hidden_from(&acl, self.identities().await?))
    }
}

impl EventView<'_> {
    pub fn is_times_only(&self) -> bool {
        matches!(self, EventView::Adapted(event) if event.is_times_only)
    }

    pub fn size(self, stored_size: u32) -> trc::Result<usize> {
        match self {
            EventView::Stored(_) => Ok(stored_size as usize),
            view => view.into_ical().map(|event| SizeWriter::ical(&event)),
        }
    }

    pub fn write_to(self, out: &mut impl fmt::Write) -> trc::Result<()> {
        let result = match self {
            EventView::Stored(content) => content.data.event.write_to(out),
            view => view.into_ical()?.write_to(out),
        };
        result.map_err(|err| {
            trc::StoreEvent::UnexpectedError
                .into_err()
                .reason(err)
                .caused_by(trc::location!())
        })
    }

    pub fn into_ical(self) -> trc::Result<ICalendar> {
        match self {
            EventView::Stored(content) => {
                rkyv_deserialize(&content.data.event).caused_by(trc::location!())
            }
            EventView::Adapted(adapted) => {
                let mut data = adapted.data;
                if let Some(identities) = adapted.hidden_from {
                    data.event.hide_attendees(&identities);
                }
                Ok(if adapted.is_times_only {
                    data.event
                } else {
                    data.into_reachable()
                })
            }
        }
    }

    pub fn into_event(self) -> trc::Result<(ICalendar, Option<Arc<CalendarAddresses>>)> {
        match self {
            EventView::Stored(content) => rkyv_deserialize(&content.data.event)
                .caused_by(trc::location!())
                .map(|event| (event, None)),
            EventView::Adapted(event) => Ok((event.data.event, event.hidden_from)),
        }
    }

    pub fn into_adapted(self) -> Option<CalendarEventData> {
        match self {
            EventView::Stored(_) => None,
            EventView::Adapted(AdaptedEvent {
                mut data,
                hidden_from,
                ..
            }) => {
                if let Some(identities) = hidden_from {
                    data.event.hide_attendees(&identities);
                }
                Some(data)
            }
        }
    }

    pub fn into_parts(self) -> trc::Result<(CalendarEventData, Option<Arc<CalendarAddresses>>)> {
        match self {
            EventView::Stored(content) => {
                let mut data = rkyv_deserialize::<_, CalendarEventData>(&content.data)
                    .caused_by(trc::location!())?;
                data.alarms = Box::default();
                Ok((data, None))
            }
            EventView::Adapted(event) => Ok((event.data, event.hidden_from)),
        }
    }
}

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../../../stalwart-tests/unit/groupware/src/calendar/event/view/tests.rs"]
mod tests;
