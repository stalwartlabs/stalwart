/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::{
    ArchivedCalendarEvent, EVENT_HIDE_ATTENDEES,
    compare::{ComparisonScope, RecurrenceComponents, RedundantOverrides, ScopedCalendar},
    identity::{CalendarAddresses, EventOwnership, OwnerEntry, OwnerParticipant},
    jsprop::{JspropEntry, JspropTarget, PointerSegment},
    participants::{GuestReference, ParticipantVisibility},
    privacy::{EventViewer, OverrideRemoval},
    rights::EventAcl,
};
use calcard::{
    icalendar::{
        ArchivedICalendarEntry, ICalendar, ICalendarComponent, ICalendarComponentType,
        ICalendarEntry, ICalendarParameter, ICalendarParameterName, ICalendarProperty,
    },
    jscalendar::uuid5,
};
use common::{GroupwareResources, auth::AccessToken};
use std::{borrow::Cow, cell::LazyCell};
use store::roaring::RoaringBitmap;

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
        if flags & EVENT_HIDE_ATTENDEES == 0 || viewer.is_owner() {
            return false;
        }
        let from = EventAcl::for_calendars(resources, access_token, from_calendar_ids);
        let to = EventAcl::for_calendars(resources, access_token, to_calendar_ids);
        [EventOwnership::NotOwner, EventOwnership::Owner]
            .into_iter()
            .any(|ownership| to.may_write(ownership) && !from.may_write(ownership))
    }

    pub fn is_widened_by_removal(
        event: &ArchivedCalendarEvent,
        viewer: EventViewer,
        resources: &GroupwareResources,
        access_token: &AccessToken,
        calendar_id: u32,
    ) -> bool {
        Self::is_widened_by_refiling(
            event.flags.to_native(),
            viewer,
            resources,
            access_token,
            event.calendar_ids(),
            event.calendar_ids().filter(|id| *id != calendar_id),
        )
    }

    pub fn removable_calendars(
        viewer: EventViewer,
        resources: &GroupwareResources,
        access_token: &AccessToken,
        calendar_ids: impl IntoIterator<Item = u32>,
    ) -> RoaringBitmap {
        let mut removable = calendar_ids.into_iter().collect::<RoaringBitmap>();
        if viewer.is_owner() {
            return removable;
        }
        let shared_events = removable
            .iter()
            .flat_map(|calendar_id| resources.children(calendar_id))
            .map(|child| child.resource)
            .filter(|event| {
                event
                    .event_flags()
                    .is_some_and(|flags| flags & EVENT_HIDE_ATTENDEES != 0)
                    && event.child_names().len() > 1
            })
            .collect::<Vec<_>>();
        loop {
            let previous_len = removable.len();
            for event in &shared_events {
                let calendar_ids = event.child_names().iter().map(|name| name.parent_id);
                if calendar_ids.clone().any(|id| removable.contains(id))
                    && Self::is_widened_by_refiling(
                        event.event_flags().unwrap_or_default(),
                        viewer,
                        resources,
                        access_token,
                        calendar_ids.clone(),
                        calendar_ids.clone().filter(|id| !removable.contains(*id)),
                    )
                {
                    for calendar_id in calendar_ids {
                        removable.remove(calendar_id);
                    }
                }
            }
            if removable.len() == previous_len {
                return removable;
            }
        }
    }

    pub fn resolve(acl: &EventAcl, identities: CalendarAddresses, event: &ICalendar) -> Self {
        if acl.may_write(identities.event_ownership(event)) {
            AttendeeView::All
        } else {
            AttendeeView::OwnersAndSelf(identities)
        }
    }

    pub fn includes(&self, entry: &ArchivedICalendarEntry) -> bool {
        match self {
            AttendeeView::All => true,
            AttendeeView::OwnersAndSelf(identities) => entry.is_visible_participant(identities),
        }
    }
}

pub trait VisibleAttendees {
    fn hide_attendees(&mut self, identities: &CalendarAddresses) -> bool;

    fn retain_visible_attendees(&mut self, identities: &CalendarAddresses);
}

impl VisibleAttendees for ICalendar {
    fn hide_attendees(&mut self, identities: &CalendarAddresses) -> bool {
        let base_id = self.base_component_id();
        let mut override_ids = base_id.map_or_else(Vec::new, |base_id| {
            self.overrides_with_own_attendees(base_id)
        });
        self.retain_visible_attendees(identities);
        let Some(base_id) = base_id.filter(|_| !override_ids.is_empty()) else {
            return false;
        };
        let visible = ScopedCalendar::new(self, ComparisonScope::AllData);
        let Some(overrides) = RedundantOverrides::new(&visible) else {
            return false;
        };
        override_ids.retain(|id| overrides.is_redundant(*id));
        let override_ids = self.overrides_on_series_dates(base_id, &override_ids);
        self.remove_overrides(&override_ids);
        !override_ids.is_empty()
    }

    fn retain_visible_attendees(&mut self, identities: &CalendarAddresses) {
        let has_pointers = self
            .components
            .iter()
            .flat_map(|component| component.entries.iter())
            .filter(|entry| entry.name == ICalendarProperty::Jsprop)
            .any(|entry| entry.jsprop_target().has_participants() || entry.may_name_guests());
        let mut hidden_ids: Vec<String> = Vec::new();
        let mut hidden_components: Vec<u32> = Vec::new();

        for component in self
            .components
            .iter()
            .filter(|component| component.component_type.is_scheduling_object())
        {
            let organizer = LazyCell::new(|| component.organizer_address());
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

        hidden_components.sort_unstable();

        for component in self
            .components
            .iter_mut()
            .filter(|component| component.component_type.is_scheduling_object())
        {
            let organizer = component.organizer_address();
            let owner_ids = component
                .entries
                .iter()
                .filter_map(OwnerEntry::owner_participant_id)
                .map(str::unescape_segment)
                .map(Cow::into_owned)
                .collect::<Vec<_>>();
            component.entries.retain(|entry| {
                let is_visible = !matches!(entry.name, ICalendarProperty::Attendee)
                    || entry.is_owner()
                    || entry.calendar_address().is_some_and(|address| {
                        identities.is_self_or_organizer(address, organizer.as_deref())
                    })
                    || entry.has_participant_id(&owner_ids);
                if !is_visible && has_pointers {
                    hidden_ids.extend(entry.participant_id().map(Cow::into_owned));
                }
                is_visible
            });
            if component.attendees().any(ICalendarEntry::has_delegations) {
                let visible = component
                    .attendees()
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
                        !param.is_delegation()
                            || param.value.as_text().is_some_and(|address| {
                                let address = CalendarAddresses::normalize(address);
                                identities.contains(&address)
                                    || visible.iter().any(|visible| *visible == address)
                            })
                    });
                }
            }
            if !hidden_components.is_empty() {
                component
                    .component_ids
                    .retain(|id| hidden_components.binary_search(id).is_err());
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
        if has_pointers {
            hidden_ids.sort_unstable();
            hidden_ids.dedup();
            let mut visible_ids = self
                .components
                .iter()
                .flat_map(ParticipantComponent::participant_ids)
                .filter(|id| hidden_ids.binary_search(id).is_err())
                .collect::<Vec<_>>();
            visible_ids.sort_unstable();
            visible_ids.dedup();
            let mut has_guest_references = false;
            for component in &mut self.components {
                component.entries.retain(|entry| {
                    let is_visible = match entry.jsprop_target() {
                        JspropTarget::Participant(id) => visible_ids
                            .binary_search_by(|visible| visible.as_str().cmp(&id))
                            .is_ok(),
                        JspropTarget::AnyParticipant => false,
                        JspropTarget::Occurrence | JspropTarget::Other => true,
                    };
                    has_guest_references =
                        has_guest_references || (is_visible && entry.may_name_guests());
                    is_visible
                });
            }
            if !has_guest_references {
                return;
            }
            let mut addresses = self
                .components
                .iter()
                .flat_map(|component| &component.entries)
                .filter(|entry| {
                    matches!(
                        entry.name,
                        ICalendarProperty::Attendee
                            | ICalendarProperty::Organizer
                            | ICalendarProperty::CalendarAddress
                    )
                })
                .filter_map(ICalendarEntry::calendar_address)
                .map(|address| CalendarAddresses::normalize(address).into_owned())
                .collect::<Vec<_>>();
            addresses.sort_unstable();
            addresses.dedup();
            let is_visible = |reference: GuestReference, name: &str| match reference {
                GuestReference::Address => {
                    let address = CalendarAddresses::normalize(name);
                    identities.contains(&address)
                        || addresses
                            .binary_search_by(|visible| visible.as_str().cmp(&address))
                            .is_ok()
                }
                GuestReference::Id => visible_ids
                    .binary_search_by(|visible| visible.as_str().cmp(name))
                    .is_ok(),
            };
            for component in &mut self.components {
                let component_type = &component.component_type;
                component.entries.retain(|entry| {
                    !entry.may_name_guests()
                        || entry.names_only_visible_guests(component_type, is_visible)
                });
            }
        }
    }
}

trait OverrideAttendees {
    fn overrides_with_own_attendees(&self, base_id: u32) -> Vec<u32>;

    fn has_participant_data(&self, component: &ICalendarComponent) -> bool;
}

impl OverrideAttendees for ICalendar {
    fn overrides_with_own_attendees(&self, base_id: u32) -> Vec<u32> {
        let mut overrides = self
            .components
            .iter()
            .enumerate()
            .filter(|(_, component)| {
                component.component_type.is_event_or_todo() && component.is_recurrence_override()
            })
            .peekable();
        let Some(base) = self
            .component_by_id(base_id)
            .filter(|_| overrides.peek().is_some())
        else {
            return Vec::new();
        };
        let has_participant_data = self.has_participant_data(base);
        let base_attendees = base.attendees().collect::<Vec<_>>();
        overrides
            .filter(|(_, component)| {
                has_participant_data
                    || !component.attendees().eq(base_attendees.iter().copied())
                    || self.has_participant_data(component)
            })
            .map(|(id, _)| id as u32)
            .collect()
    }

    fn has_participant_data(&self, component: &ICalendarComponent) -> bool {
        component
            .entries
            .iter()
            .any(|entry| entry.jsprop_target().has_participants())
            || component.component_ids.iter().any(|id| {
                self.component_by_id(*id).is_some_and(|child| {
                    child.component_type == ICalendarComponentType::Participant
                })
            })
    }
}

pub(super) trait ParticipantComponent {
    fn attendees(&self) -> impl Iterator<Item = &ICalendarEntry>;

    fn organizer_address(&self) -> Option<String>;

    fn is_visible_participant_component(
        &self,
        identities: &CalendarAddresses,
        organizer: Option<&str>,
    ) -> bool;

    fn participant_component_id(&self) -> Option<String>;

    fn participant_ids(&self) -> impl Iterator<Item = String>;
}

impl ParticipantComponent for ICalendarComponent {
    fn attendees(&self) -> impl Iterator<Item = &ICalendarEntry> {
        self.entries
            .iter()
            .filter(|entry| matches!(entry.name, ICalendarProperty::Attendee))
    }

    fn organizer_address(&self) -> Option<String> {
        self.property(&ICalendarProperty::Organizer)
            .filter(|organizer| organizer.organizer_is_participant(self.has_stated_owner()))
            .and_then(ICalendarEntry::calendar_address)
            .map(|address| CalendarAddresses::normalize(address).into_owned())
    }

    fn is_visible_participant_component(
        &self,
        identities: &CalendarAddresses,
        organizer: Option<&str>,
    ) -> bool {
        self.is_owner_participant()
            || self.entries.iter().any(|entry| {
                entry.name == ICalendarProperty::CalendarAddress
                    && entry
                        .calendar_address()
                        .is_some_and(|address| identities.is_self_or_organizer(address, organizer))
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

    fn participant_ids(&self) -> impl Iterator<Item = String> {
        let component_id = if self.component_type == ICalendarComponentType::Participant {
            self.participant_component_id()
        } else {
            None
        };
        let has_participants = self.component_type.is_scheduling_object();
        self.entries
            .iter()
            .filter(move |entry| {
                has_participants
                    && matches!(
                        entry.name,
                        ICalendarProperty::Attendee | ICalendarProperty::Organizer
                    )
            })
            .filter_map(ICalendarEntry::participant_id)
            .map(Cow::into_owned)
            .chain(component_id)
    }
}

impl CalendarAddresses {
    fn is_self_or_organizer(&self, address: &str, organizer: Option<&str>) -> bool {
        let address = Self::normalize(address);
        self.contains_normalized(&address)
            || organizer.is_some_and(|organizer| address == organizer)
    }
}

trait AttendeeEntry {
    fn has_participant_id(&self, ids: &[String]) -> bool;

    fn has_delegations(&self) -> bool;
}

impl AttendeeEntry for ICalendarEntry {
    fn has_participant_id(&self, ids: &[String]) -> bool {
        self.name == ICalendarProperty::Attendee
            && !ids.is_empty()
            && self
                .participant_id()
                .is_some_and(|id| ids.iter().any(|owner| *owner == id))
    }

    fn has_delegations(&self) -> bool {
        self.params.iter().any(ICalendarParameter::is_delegation)
    }
}

trait DelegationParameter {
    fn is_delegation(&self) -> bool;
}

impl DelegationParameter for ICalendarParameter {
    fn is_delegation(&self) -> bool {
        matches!(
            self.name,
            ICalendarParameterName::DelegatedTo | ICalendarParameterName::DelegatedFrom
        )
    }
}

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../../stalwart-tests/unit/groupware/src/calendar/attendee_view/tests.rs"]
mod tests;
