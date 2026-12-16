/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::{
    EVENT_HIDE_ATTENDEES,
    identity::{CalendarAddresses, EventOwnership, OwnerRoleEntry, ParticipantIdentityAddresses},
    participants::ParticipantVisibility,
    privacy::EventViewer,
    rights::EventAcl,
};
use crate::cache::GroupwareCache;
use calcard::{
    icalendar::{
        ArchivedICalendarEntry, ICalendar, ICalendarComponent, ICalendarComponentType,
        ICalendarEntry, ICalendarParameterName, ICalendarProperty,
    },
    jscalendar::uuid5,
};
use common::{GroupwareResources, Server, auth::AccessToken};
use std::{borrow::Cow, sync::Arc};
use trc::AddContext;
use types::collection::SyncCollection;

const PARTICIPANTS_POINTER: &str = "participants/";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AttendeeView {
    All,
    OwnersAndSelf(CalendarAddresses),
}

impl AttendeeView {
    pub fn is_restricted(flags: u16, viewer: EventViewer, acl: &EventAcl) -> bool {
        !viewer.is_owner()
            && flags & EVENT_HIDE_ATTENDEES != 0
            && !acl.may_write(EventOwnership::NotOwner)
    }

    pub fn is_widened_by_refiling(
        flags: u16,
        viewer: EventViewer,
        resources: &GroupwareResources,
        access_token: &AccessToken,
        from_calendar_ids: impl IntoIterator<Item = u32>,
        to_calendar_ids: impl IntoIterator<Item = u32>,
    ) -> bool {
        flags & EVENT_HIDE_ATTENDEES != 0
            && !viewer.is_owner()
            && !EventAcl::for_calendars(resources, access_token, from_calendar_ids)
                .may_write(EventOwnership::NotOwner)
            && EventAcl::for_calendars(resources, access_token, to_calendar_ids)
                .may_write(EventOwnership::NotOwner)
    }

    pub fn resolve(acl: &EventAcl, identities: CalendarAddresses, event: &ICalendar) -> Self {
        if acl.may_write(identities.event_ownership(event)) {
            AttendeeView::All
        } else {
            AttendeeView::OwnersAndSelf(identities)
        }
    }

    pub fn apply_for(acl: &EventAcl, identities: &CalendarAddresses, event: &mut ICalendar) {
        if !acl.may_write(identities.event_ownership(event)) {
            event.retain_visible_attendees(identities);
        }
    }

    pub fn includes(&self, entry: &ArchivedICalendarEntry) -> bool {
        match self {
            AttendeeView::All => true,
            AttendeeView::OwnersAndSelf(identities) => entry.is_visible_participant(identities),
        }
    }
}

#[derive(Default)]
pub struct AttendeeViewResolver {
    identities: Option<CalendarAddresses>,
    resources: Option<(u32, Arc<GroupwareResources>)>,
}

pub struct AttendeeViewTarget<'x, I> {
    pub resources: Option<&'x GroupwareResources>,
    pub account_id: u32,
    pub flags: u16,
    pub calendar_ids: I,
}

impl AttendeeViewResolver {
    pub async fn apply<I: IntoIterator<Item = u32>>(
        &mut self,
        server: &Server,
        access_token: &AccessToken,
        target: AttendeeViewTarget<'_, I>,
        event: &mut ICalendar,
    ) -> trc::Result<()> {
        let viewer = EventViewer::of(access_token, target.account_id);
        if target.flags & EVENT_HIDE_ATTENDEES == 0 || viewer.is_owner() {
            return Ok(());
        }
        let resources = match target.resources {
            Some(resources) => resources,
            None => match &self.resources {
                Some((account_id, resources)) if *account_id == target.account_id => resources,
                _ => {
                    let resources = server
                        .fetch_groupware_resources(
                            access_token.account_id(),
                            target.account_id,
                            SyncCollection::Calendar,
                        )
                        .await
                        .caused_by(trc::location!())?;
                    &self.resources.insert((target.account_id, resources)).1
                }
            },
        };
        let acl = EventAcl::for_calendars(resources, access_token, target.calendar_ids);
        if !AttendeeView::is_restricted(target.flags, viewer, &acl) {
            return Ok(());
        }
        let identities = match &self.identities {
            Some(identities) => identities,
            None => self.identities.insert(
                server
                    .account_identity_addresses(access_token.account_id())
                    .await
                    .caused_by(trc::location!())?,
            ),
        };
        AttendeeView::apply_for(&acl, identities, event);
        Ok(())
    }
}

pub trait VisibleAttendees {
    fn retain_visible_attendees(&mut self, identities: &CalendarAddresses);
}

impl VisibleAttendees for ICalendar {
    fn retain_visible_attendees(&mut self, identities: &CalendarAddresses) {
        let has_pointers = self
            .components
            .iter()
            .flat_map(|component| component.entries.iter())
            .any(ICalendarEntry::is_participant_pointer);
        let mut hidden_ids: Vec<String> = Vec::new();
        let mut hidden_components: Vec<u32> = Vec::new();

        for component in self
            .components
            .iter()
            .filter(|component| component.component_type.is_scheduling_object())
        {
            let organizer = component.organizer_address();
            for &id in &component.component_ids {
                let Some(child) = self
                    .components
                    .get(id as usize)
                    .filter(|child| child.component_type == ICalendarComponentType::Participant)
                else {
                    continue;
                };
                if !child.is_visible_participant_component(identities, organizer.as_deref()) {
                    hidden_components.push(id);
                    if has_pointers {
                        hidden_ids.extend(child.participant_component_id());
                    }
                }
            }
        }

        for component in self
            .components
            .iter_mut()
            .filter(|component| component.component_type.is_scheduling_object())
        {
            let organizer = component.organizer_address();
            let owner_ids = component
                .entries
                .iter()
                .filter_map(OwnerRoleEntry::owner_participant_id)
                .map(unescape_pointer)
                .map(Cow::into_owned)
                .collect::<Vec<_>>();
            component.entries.retain(|entry| {
                let is_visible = entry.is_visible_participant(identities)
                    || entry.is_organizer_attendee(organizer.as_deref())
                    || entry.has_participant_id(&owner_ids);
                if !is_visible && has_pointers {
                    hidden_ids.extend(entry.participant_id().map(Cow::into_owned));
                }
                is_visible
            });
            let visible = component
                .entries
                .iter()
                .filter(|entry| entry.name == ICalendarProperty::Attendee)
                .filter_map(ICalendarEntry::calendar_address)
                .map(|address| CalendarAddresses::normalize(address).into_owned())
                .chain(organizer)
                .collect::<Vec<_>>();
            for entry in component
                .entries
                .iter_mut()
                .filter(|entry| entry.name == ICalendarProperty::Attendee)
            {
                entry.params.retain(|param| {
                    !matches!(
                        param.name,
                        ICalendarParameterName::DelegatedTo | ICalendarParameterName::DelegatedFrom
                    ) || param.value.as_text().is_some_and(|address| {
                        let address = CalendarAddresses::normalize(address);
                        identities.contains(&address)
                            || visible.iter().any(|visible| *visible == address)
                    })
                });
            }
            if !hidden_components.is_empty() {
                component
                    .component_ids
                    .retain(|id| !hidden_components.contains(id));
            }
        }

        for &id in &hidden_components {
            if let Some(component) = self.components.get_mut(id as usize) {
                *component = ICalendarComponent {
                    component_type: ICalendarComponentType::Other(Default::default()),
                    entries: vec![],
                    component_ids: vec![],
                };
            }
        }
        if !hidden_ids.is_empty() {
            for component in &mut self.components {
                component
                    .entries
                    .retain(|entry| !entry.points_to_participant(&hidden_ids));
            }
        }
    }
}

fn unescape_pointer(segment: &str) -> Cow<'_, str> {
    if segment.contains('~') {
        Cow::Owned(segment.replace("~1", "/").replace("~0", "~"))
    } else {
        Cow::Borrowed(segment)
    }
}

trait ParticipantComponent {
    fn organizer_address(&self) -> Option<String>;

    fn is_visible_participant_component(
        &self,
        identities: &CalendarAddresses,
        organizer: Option<&str>,
    ) -> bool;

    fn participant_component_id(&self) -> Option<String>;
}

impl ParticipantComponent for ICalendarComponent {
    fn organizer_address(&self) -> Option<String> {
        self.entries
            .iter()
            .find(|entry| entry.name == ICalendarProperty::Organizer)
            .and_then(ICalendarEntry::calendar_address)
            .map(|address| CalendarAddresses::normalize(address).into_owned())
    }

    fn is_visible_participant_component(
        &self,
        identities: &CalendarAddresses,
        organizer: Option<&str>,
    ) -> bool {
        self.entries.iter().any(|entry| {
            entry.sets_participant_owner_role()
                || (entry.name == ICalendarProperty::CalendarAddress
                    && entry.calendar_address().is_some_and(|address| {
                        is_self_or_organizer(address, identities, organizer)
                    }))
        })
    }

    fn participant_component_id(&self) -> Option<String> {
        let entry_value = |name: ICalendarProperty| {
            self.entries
                .iter()
                .find(|entry| entry.name == name)
                .and_then(|entry| entry.values.first())
                .and_then(|value| value.as_text())
        };
        entry_value(ICalendarProperty::Jsid)
            .map(str::to_string)
            .or_else(|| entry_value(ICalendarProperty::CalendarAddress).map(uuid5))
    }
}

fn is_self_or_organizer(
    address: &str,
    identities: &CalendarAddresses,
    organizer: Option<&str>,
) -> bool {
    identities.contains(address)
        || organizer.is_some_and(|organizer| CalendarAddresses::normalize(address) == organizer)
}

trait AttendeeEntry {
    fn is_organizer_attendee(&self, organizer: Option<&str>) -> bool;

    fn has_participant_id(&self, ids: &[String]) -> bool;

    fn is_participant_pointer(&self) -> bool;

    fn points_to_participant(&self, ids: &[String]) -> bool;
}

impl AttendeeEntry for ICalendarEntry {
    fn is_organizer_attendee(&self, organizer: Option<&str>) -> bool {
        self.name == ICalendarProperty::Attendee
            && organizer.is_some_and(|organizer| {
                self.calendar_address()
                    .is_some_and(|address| CalendarAddresses::normalize(address) == organizer)
            })
    }

    fn has_participant_id(&self, ids: &[String]) -> bool {
        self.name == ICalendarProperty::Attendee
            && !ids.is_empty()
            && self
                .participant_id()
                .is_some_and(|id| ids.iter().any(|owner| *owner == id))
    }

    fn is_participant_pointer(&self) -> bool {
        self.participant_pointer_id().is_some()
    }

    fn points_to_participant(&self, ids: &[String]) -> bool {
        self.participant_pointer_id()
            .is_some_and(|id| ids.iter().any(|hidden| *hidden == id))
    }
}

trait PointerEntry {
    fn participant_pointer_id(&self) -> Option<Cow<'_, str>>;
}

impl PointerEntry for ICalendarEntry {
    fn participant_pointer_id(&self) -> Option<Cow<'_, str>> {
        if self.name != ICalendarProperty::Jsprop {
            return None;
        }
        self.parameter(&ICalendarParameterName::Jsptr)
            .and_then(|pointer| pointer.as_text())
            .map(|pointer| pointer.strip_prefix('/').unwrap_or(pointer))
            .and_then(|pointer| pointer.strip_prefix(PARTICIPANTS_POINTER))
            .map(|rest| unescape_pointer(rest.split_once('/').map_or(rest, |(id, _)| id)))
    }
}

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../../stalwart-tests/unit/groupware/src/calendar/attendee_view/tests.rs"]
mod tests;
