/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::{CalendarReaders, NotificationAudience};
use crate::calendar::{
    EVENT_HIDE_ATTENDEES,
    attendee_view::VisibleAttendees,
    compare::{ComparedCalendar, ComparisonScope, EntryEquivalence, EntryList, ScopedCalendar},
    identity::{CalendarAddresses, EventOwnership, ParticipantIdentityAddresses},
    privacy::OverrideRemoval,
    rights::SHARED_EVENT_FLAGS,
    user::{ICalendarUserData, UserDataView},
};
use calcard::icalendar::{
    ICalendar, ICalendarComponent, ICalendarComponentType, ICalendarEntry, ICalendarProperty,
};
use common::Server;
use store::ahash::AHashMap;
use trc::AddContext;

const PREVIOUS_FLAGS_SHIFT: u32 = 6;
const CURRENT_FLAGS_SHIFT: u32 = 10;

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct VersionFlags {
    pub previous: u16,
    pub current: u16,
}

pub struct HiddenChange<'x> {
    pub server: &'x Server,
    pub readers: CalendarReaders<'x>,
    pub limited_viewers: Vec<u32>,
    pub previous: &'x ICalendar,
    pub current: &'x ICalendar,
}

#[derive(Debug, PartialEq, Eq)]
pub struct ChangeAudience {
    pub audience: NotificationAudience,
    pub unaffected: Vec<u32>,
}

impl VersionFlags {
    pub fn from_notification(flags: u16) -> Self {
        VersionFlags {
            previous: (flags >> PREVIOUS_FLAGS_SHIFT) & SHARED_EVENT_FLAGS,
            current: (flags >> CURRENT_FLAGS_SHIFT) & SHARED_EVENT_FLAGS,
        }
    }

    pub fn notification_flags(self) -> u16 {
        ((self.previous & SHARED_EVENT_FLAGS) << PREVIOUS_FLAGS_SHIFT)
            | ((self.current & SHARED_EVENT_FLAGS) << CURRENT_FLAGS_SHIFT)
    }

    pub fn has_changes(self) -> bool {
        (self.previous ^ self.current) & SHARED_EVENT_FLAGS != 0
    }

    pub fn hides_attendees(self) -> bool {
        (self.previous | self.current) & EVENT_HIDE_ATTENDEES != 0
    }

    pub fn may_hide_changes(self) -> bool {
        self.hides_attendees() && !self.has_changes()
    }
}

impl From<NotificationAudience> for ChangeAudience {
    fn from(audience: NotificationAudience) -> Self {
        ChangeAudience {
            audience,
            unaffected: Vec::new(),
        }
    }
}

impl HiddenChange<'_> {
    pub async fn audience(self) -> trc::Result<ChangeAudience> {
        let nobody = CalendarAddresses::default();
        if self.limited_viewers.is_empty() {
            return Ok(NotificationAudience::Writers.into());
        } else if self.is_visible_to(&nobody) {
            return Ok(NotificationAudience::Readers.into());
        }

        let mut unaffected = self.limited_viewers.clone();
        if nobody.event_ownership(self.current) == EventOwnership::NoOwner {
            unaffected.retain(|viewer_id| !self.readers.may_modify_own(*viewer_id));
        }
        let mut unchecked = unaffected.clone();
        for address in self.affected_addresses() {
            if unchecked.is_empty() {
                break;
            }
            let Some(viewer_id) = self
                .server
                .account_id_from_email(address, false)
                .await
                .caused_by(trc::location!())?
            else {
                continue;
            };
            let Some(position) = unchecked.iter().position(|id| *id == viewer_id) else {
                continue;
            };
            unchecked.swap_remove(position);
            let identities = self
                .server
                .account_identity_addresses(viewer_id)
                .await
                .caused_by(trc::location!())?;
            if (self.readers.may_modify_own(viewer_id)
                && identities.event_ownership(self.current).may_write_own())
                || self.is_visible_to(&identities)
            {
                unaffected.retain(|id| *id != viewer_id);
            }
        }

        Ok(if unaffected.len() < self.limited_viewers.len() {
            ChangeAudience {
                audience: NotificationAudience::Readers,
                unaffected,
            }
        } else {
            NotificationAudience::Writers.into()
        })
    }

    fn is_visible_to(&self, identities: &CalendarAddresses) -> bool {
        let [previous, current] = [self.previous, self.current].map(|event| {
            let mut event = event.clone();
            event.retain_visible_data(identities);
            event
        });
        current.has_visible_changes(&previous, identities)
    }

    fn affected_addresses(&self) -> Vec<&str> {
        let previous = self.previous.attendee_entries();
        let current = self.current.attendee_entries();
        let mut addresses = previous
            .iter()
            .filter(|(address, entries)| {
                current
                    .get(*address)
                    .is_none_or(|current| !entries.same_attendee(current))
            })
            .map(|(address, _)| *address)
            .chain(
                current
                    .keys()
                    .filter(|address| !previous.contains_key(*address))
                    .copied(),
            )
            .chain(self.previous.structured_addresses())
            .chain(self.current.structured_addresses())
            .collect::<Vec<_>>();
        addresses.sort_unstable();
        addresses.dedup();
        addresses
    }
}

pub trait VisibleChanges {
    fn retain_visible_data(&mut self, identities: &CalendarAddresses);

    fn has_visible_changes(&self, previous: &Self, identities: &CalendarAddresses) -> bool;
}

impl VisibleChanges for ICalendar {
    fn retain_visible_data(&mut self, identities: &CalendarAddresses) {
        self.retain_visible_attendees(identities);
        self.apply_user_data(None, UserDataView::Full);
        let redundant = VisibleCalendar::new(self, identities).redundant_overrides();
        self.remove_overrides(&redundant);
    }

    fn has_visible_changes(&self, previous: &Self, identities: &CalendarAddresses) -> bool {
        let [current, previous] =
            [self, previous].map(|event| VisibleCalendar::new(event, identities));
        !current.component_eq(0, &previous, 0)
    }
}

struct VisibleCalendar<'x> {
    calendar: ScopedCalendar<'x>,
    identities: &'x CalendarAddresses,
}

impl<'x> VisibleCalendar<'x> {
    fn new(event: &'x ICalendar, identities: &'x CalendarAddresses) -> Self {
        VisibleCalendar {
            calendar: ScopedCalendar::new(event, ComparisonScope::VisibleData),
            identities,
        }
    }
}

impl ComparedCalendar for VisibleCalendar<'_> {
    fn ical(&self) -> &ICalendar {
        self.calendar.ical()
    }

    fn entries<'x>(
        &self,
        comp_id: u32,
        component: &'x ICalendarComponent,
    ) -> Vec<&'x ICalendarEntry> {
        self.calendar.entries(comp_id, component)
    }

    fn children(&self, comp_id: u32, component: &ICalendarComponent) -> Vec<u32> {
        self.calendar.children(comp_id, component)
    }

    fn entries_eq(&self, entries: &[&ICalendarEntry], other: &[&ICalendarEntry]) -> bool {
        let (with_organizer, without_organizer, address) =
            match (entries.organizer(), other.organizer()) {
                (Some(address), None) => (entries, other, address),
                (None, Some(address)) => (other, entries, address),
                _ => return entries.same_entries(other),
            };
        if self.identities.contains(address) {
            return false;
        }
        let address = &CalendarAddresses::normalize(address);
        let is_known_attendee = without_organizer.has_attendee(address);
        with_organizer
            .iter()
            .copied()
            .filter(|entry| {
                entry.name != ICalendarProperty::Organizer
                    && (is_known_attendee || !entry.is_attendee(address))
            })
            .collect::<Vec<_>>()
            .same_entries(without_organizer)
    }
}

trait OrganizerEntries {
    fn organizer(&self) -> Option<&str>;

    fn has_attendee(&self, address: &str) -> bool;
}

impl OrganizerEntries for [&ICalendarEntry] {
    fn organizer(&self) -> Option<&str> {
        self.iter()
            .find(|entry| entry.name == ICalendarProperty::Organizer)
            .map(|entry| entry.calendar_address().unwrap_or_default())
    }

    fn has_attendee(&self, address: &str) -> bool {
        self.iter().any(|entry| entry.is_attendee(address))
    }
}

trait AttendeeAddress {
    fn is_attendee(&self, address: &str) -> bool;
}

impl AttendeeAddress for ICalendarEntry {
    fn is_attendee(&self, address: &str) -> bool {
        self.name == ICalendarProperty::Attendee
            && self
                .calendar_address()
                .is_some_and(|attendee| CalendarAddresses::normalize(attendee) == address)
    }
}

type AttendeeEntries<'x> = Vec<(Option<&'x ICalendarEntry>, &'x ICalendarEntry)>;

trait EventAddresses {
    fn attendee_entries(&self) -> AHashMap<&str, AttendeeEntries<'_>>;

    fn structured_addresses(&self) -> impl Iterator<Item = &str>;
}

impl EventAddresses for ICalendar {
    fn attendee_entries(&self) -> AHashMap<&str, AttendeeEntries<'_>> {
        let mut attendees: AHashMap<&str, AttendeeEntries<'_>> = AHashMap::new();
        for component in self
            .components
            .iter()
            .filter(|component| component.component_type.is_scheduling_object())
        {
            let recurrence_id = component.property(&ICalendarProperty::RecurrenceId);
            for entry in component
                .entries
                .iter()
                .filter(|entry| entry.name == ICalendarProperty::Attendee)
            {
                if let Some(address) = entry.calendar_address() {
                    attendees
                        .entry(address)
                        .or_default()
                        .push((recurrence_id, entry));
                }
            }
        }
        attendees
    }

    fn structured_addresses(&self) -> impl Iterator<Item = &str> {
        self.components
            .iter()
            .flat_map(|component| {
                let is_participant =
                    component.component_type == ICalendarComponentType::Participant;
                component.entries.iter().filter(move |entry| {
                    entry.name == ICalendarProperty::Organizer
                        || entry.is_owner()
                        || (is_participant && entry.name == ICalendarProperty::CalendarAddress)
                })
            })
            .filter_map(ICalendarEntry::calendar_address)
    }
}

trait SameAttendee {
    fn same_attendee(&self, other: &Self) -> bool;
}

impl SameAttendee for AttendeeEntries<'_> {
    fn same_attendee(&self, other: &Self) -> bool {
        self.len() == other.len()
            && self
                .iter()
                .zip(other)
                .all(|((id, entry), (other_id, other))| {
                    id == other_id && entry.is_equivalent(other)
                })
    }
}
