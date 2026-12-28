/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{
    common::{
        budget::CopyBudget,
        jsprop::{MAX_UNCHARGED_ID_LENGTH, ordered::MEMBER_SCAN_LIMIT},
    },
    icalendar::{
        ICalendar, ICalendarComponentType, ICalendarEntry, ICalendarParameter,
        ICalendarParameterName, ICalendarParameterValue, ICalendarParticipationStatus,
        ICalendarProperty,
    },
    jscalendar::{
        JSCalendarId, JSCalendarProgress, JSCalendarProperty, JSCalendarType, JSCalendarValue,
        ext::JSCalendarObjectExt,
        import::{AddressIndex, EntryState, State, members::MemberId},
    },
};
use ahash::{AHashMap, AHashSet};
use jmap_tools::{Key, Map, Value};
use smallvec::SmallVec;
use std::{borrow::Cow, mem};

pub(super) const ROLES: &str = "roles";
pub(super) const OWNER_ROLE: &str = "owner";

pub(super) trait ParticipantExt {
    fn calendar_address(&self) -> Option<&str>;
    fn has_address(&self, address: &str) -> bool;
    fn remove_component_address(&mut self);
    fn take_owner_role(&mut self) -> bool;
    fn convert_owner_role(&mut self, has_owner_role: bool);
}

impl<I: JSCalendarId, B: JSCalendarId> ParticipantExt
    for Map<'_, JSCalendarProperty<I>, JSCalendarValue<I, B>>
{
    fn calendar_address(&self) -> Option<&str> {
        match self.lookup(&Key::Property(JSCalendarProperty::CalendarAddress))? {
            Value::Str(address) => Some(address.as_ref()),
            _ => None,
        }
    }

    fn has_address(&self, address: &str) -> bool {
        self.calendar_address() == Some(address)
    }

    fn remove_component_address(&mut self) {
        let converted_key = Key::Property(JSCalendarProperty::ConvertedProperties);
        if let Some(converted) = self
            .lookup_mut(&converted_key)
            .and_then(Value::as_object_mut)
        {
            let address = JSCalendarProperty::<I>::CalendarAddress.to_string();
            converted
                .as_mut_vec()
                .retain(|(key, _)| key.to_string() != address);
            if converted.is_empty() {
                self.as_mut_vec().retain(|(key, _)| *key != converted_key);
            }
        }
    }

    fn take_owner_role(&mut self) -> bool {
        let roles_key = Key::Borrowed(ROLES);
        let Some(roles) = self.lookup_mut(&roles_key).and_then(Value::as_object_mut) else {
            return false;
        };
        let role_count = roles.len();
        roles
            .as_mut_vec()
            .retain(|(role, is_set)| *role != OWNER_ROLE || is_set.as_bool() != Some(true));
        if roles.len() == role_count {
            return false;
        }
        if roles.is_empty() {
            self.as_mut_vec().retain(|(key, _)| *key != roles_key);
        }
        true
    }

    fn convert_owner_role(&mut self, has_owner_role: bool) {
        let is_owner = Key::Property(JSCalendarProperty::IsOwner);
        if (self.take_owner_role() || has_owner_role) && self.lookup(&is_owner).is_none() {
            self.insert_unchecked(is_owner, Value::Bool(true));
        }
    }
}

impl<I: JSCalendarId, B: JSCalendarId> State<I, B> {
    pub(super) fn import_attendee(&mut self, entry: &mut EntryState, address: String) {
        let is_task = self.component_type == ICalendarComponentType::VTodo;
        let mut progress = None;
        self.has_stated_owner |= entry.entry.is_stated_owner();

        for param in &mut entry.entry.params {
            match (&param.name, &mut param.value) {
                (ICalendarParameterName::Partstat, ICalendarParameterValue::Partstat(partstat))
                    if is_task =>
                {
                    if let Some(status) = JSCalendarProgress::from_partstat(partstat) {
                        *partstat = ICalendarParticipationStatus::Accepted;
                        progress = Some((
                            Key::Property(JSCalendarProperty::Progress),
                            Value::Element(JSCalendarValue::Progress(status)),
                        ));
                    }
                }
                _ => {}
            }
        }

        self.map_named_entry(
            entry,
            &[
                ICalendarParameterName::Cn,
                ICalendarParameterName::Cutype,
                ICalendarParameterName::DelegatedFrom,
                ICalendarParameterName::DelegatedTo,
                ICalendarParameterName::Email,
                ICalendarParameterName::Member,
                ICalendarParameterName::Owner,
                ICalendarParameterName::Partstat,
                ICalendarParameterName::Role,
                ICalendarParameterName::Rsvp,
                ICalendarParameterName::SentBy,
                ICalendarParameterName::Jsid,
            ],
            JSCalendarProperty::Participants,
            (
                JSCalendarProperty::CalendarAddress,
                Value::Str(address.into()),
            ),
            [
                Some((
                    Key::Property(JSCalendarProperty::Type),
                    Value::Element(JSCalendarValue::Type(JSCalendarType::Participant)),
                )),
                progress,
            ]
            .into_iter()
            .flatten(),
            None,
        );
        if !entry.entry.params.is_empty() {
            entry.set_map_name();
        }
    }

    pub(super) fn import_organizer(
        &mut self,
        entry: &mut EntryState,
        address: String,
        copy_budget: &mut CopyBudget,
    ) {
        self.convert_text(
            entry,
            JSCalendarProperty::OrganizerCalendarAddress,
            address.clone(),
        );

        if let Some(sent_by) = entry
            .entry
            .parameter(&ICalendarParameterName::SentBy)
            .and_then(ICalendarParameterValue::to_mail_address)
        {
            self.entries
                .insert(JSCalendarProperty::SentBy, Value::Str(sent_by.into()));
        }

        if entry.entry.organizer_is_participant(self.has_stated_owner) {
            let participant_id = self.find_participant_by_address(&address, copy_budget);

            self.map_named_entry(
                entry,
                &[
                    ICalendarParameterName::Cn,
                    ICalendarParameterName::Email,
                    ICalendarParameterName::SentBy,
                    ICalendarParameterName::Jsid,
                ],
                JSCalendarProperty::Participants,
                (
                    JSCalendarProperty::CalendarAddress,
                    Value::Str(address.into()),
                ),
                [
                    (
                        Key::Property(JSCalendarProperty::Type),
                        Value::Element(JSCalendarValue::Type(JSCalendarType::Participant)),
                    ),
                    (
                        Key::Property(JSCalendarProperty::IsOwner),
                        Value::Bool(true),
                    ),
                ],
                participant_id,
            );
            entry.set_converted_to_property(&JSCalendarProperty::<I>::OrganizerCalendarAddress);
        }
    }

    fn find_participant_by_address(
        &mut self,
        address: &str,
        copy_budget: &mut CopyBudget,
    ) -> Option<String> {
        let participants = self
            .entries
            .get(JSCalendarProperty::Participants)?
            .as_object()?;
        let position = if participants.len() <= MEMBER_SCAN_LIMIT
            || !mem::replace(&mut self.has_address_lookup, true)
        {
            participants.iter().position(|(_, participant)| {
                participant
                    .as_object()
                    .is_some_and(|participant| participant.has_address(address))
            })
        } else {
            self.participants_by_address
                .get_or_insert_default()
                .find(participants, address)
        }?;
        participants
            .as_vec()
            .get(position)
            .map(|(key, _)| key.to_string())
            .filter(|id| id.len() <= MAX_UNCHARGED_ID_LENGTH || copy_budget.take(id.len()))
            .map(Cow::into_owned)
    }
}

struct ParticipantSource<'x> {
    position: usize,
    address: &'x str,
    id: Option<&'x str>,
}

#[derive(PartialEq, Eq, Hash)]
enum ParticipantKey<'x> {
    Id(&'x str),
    Address(&'x str),
}

impl<'x> ParticipantSource<'x> {
    fn key(&self) -> ParticipantKey<'x> {
        self.id
            .map_or(ParticipantKey::Address(self.address), ParticipantKey::Id)
    }
}

impl ICalendarEntry {
    fn replace_jsid(&mut self, id: String) {
        self.params
            .retain(|param| param.name != ICalendarParameterName::Jsid);
        self.add_param(ICalendarParameter::jsid(id));
    }
}

trait AttendeeSources {
    fn attendee_sources(&self, max_id_length: usize)
    -> impl Iterator<Item = ParticipantSource<'_>>;
}

impl AttendeeSources for [ICalendarEntry] {
    fn attendee_sources(
        &self,
        max_id_length: usize,
    ) -> impl Iterator<Item = ParticipantSource<'_>> {
        self.iter()
            .enumerate()
            .filter(|(_, entry)| entry.name == ICalendarProperty::Attendee)
            .filter_map(move |(position, entry)| {
                Some(ParticipantSource {
                    position,
                    address: entry.values.first()?.as_text()?,
                    id: entry.member_id(max_id_length),
                })
            })
    }
}

enum SharedId {
    OfComponent { attendee: usize, id: String },
    OfAttendee { component: usize, id: String },
}

impl ICalendar {
    pub(super) fn link_participants(
        &mut self,
        component_ids: &[u32],
        entries: &mut [ICalendarEntry],
        max_id_length: usize,
    ) {
        self.link_organizer(component_ids, entries, max_id_length);
        for shared_id in self.shared_participant_ids(component_ids, entries, max_id_length) {
            match shared_id {
                SharedId::OfComponent { attendee, id } => {
                    if let Some(attendee) = entries.get_mut(attendee) {
                        attendee.replace_jsid(id);
                    }
                }
                SharedId::OfAttendee { component, id } => {
                    if let Some(component) = self.components.get_mut(component) {
                        component
                            .entries
                            .push(ICalendarEntry::new(ICalendarProperty::Jsid).with_value(id));
                    }
                }
            }
        }
    }

    fn link_organizer(
        &self,
        component_ids: &[u32],
        entries: &mut [ICalendarEntry],
        max_id_length: usize,
    ) {
        let Some((address, id)) = entries
            .iter()
            .find(|entry| entry.name == ICalendarProperty::Organizer)
            .and_then(|organizer| {
                Some((
                    organizer.values.first()?.as_text()?,
                    organizer.member_id(max_id_length)?,
                ))
            })
        else {
            return;
        };
        let has_other_link = entries
            .attendee_sources(max_id_length)
            .chain(self.component_sources(component_ids, max_id_length))
            .any(|source| {
                source
                    .id
                    .is_some_and(|other| other == id || source.address == address)
            });
        if has_other_link {
            return;
        }
        let attendees = entries
            .attendee_sources(max_id_length)
            .filter(|attendee| attendee.address == address)
            .map(|attendee| attendee.position)
            .collect::<SmallVec<usize, 2>>();
        let id = id.to_string();
        for position in attendees {
            if let Some(attendee) = entries.get_mut(position) {
                attendee.replace_jsid(id.clone());
            }
        }
    }

    fn component_sources<'x>(
        &'x self,
        component_ids: &'x [u32],
        max_id_length: usize,
    ) -> impl Iterator<Item = ParticipantSource<'x>> {
        component_ids.iter().filter_map(move |&id| {
            let position = id as usize;
            let component = self
                .components
                .get(position)
                .filter(|component| component.component_type.is_participant())?;
            Some(ParticipantSource {
                position,
                address: component
                    .property(&ICalendarProperty::CalendarAddress)?
                    .values
                    .first()?
                    .as_text()?,
                id: component.jsid().filter(|id| id.is_member_id(max_id_length)),
            })
        })
    }

    fn shared_participant_ids(
        &self,
        component_ids: &[u32],
        entries: &[ICalendarEntry],
        max_id_length: usize,
    ) -> Vec<SharedId> {
        let components = self
            .component_sources(component_ids, max_id_length)
            .collect::<Vec<_>>();
        if components.is_empty() {
            return Vec::new();
        }

        let attendees = entries.attendee_sources(max_id_length).collect::<Vec<_>>();
        let attendee_keys = attendees
            .iter()
            .map(ParticipantSource::key)
            .collect::<AHashSet<_>>();
        let mut unlinked_components = components
            .iter()
            .rev()
            .filter(|component| !attendee_keys.contains(&component.key()))
            .peekable();
        if unlinked_components.peek().is_none() {
            return Vec::new();
        }

        let mut unlinked = AHashMap::<_, SmallVec<_, 1>>::with_capacity(components.len());
        for component in unlinked_components {
            unlinked
                .entry((component.address, component.id.is_some()))
                .or_default()
                .push(component);
        }

        let component_keys = components
            .iter()
            .map(ParticipantSource::key)
            .collect::<AHashSet<_>>();
        attendees
            .iter()
            .filter(|attendee| !component_keys.contains(&attendee.key()))
            .filter_map(|attendee| {
                let component = unlinked
                    .get_mut(&(attendee.address, attendee.id.is_none()))?
                    .pop()?;
                match (component.id, attendee.id) {
                    (Some(id), None) => Some(SharedId::OfComponent {
                        attendee: attendee.position,
                        id: id.to_string(),
                    }),
                    (None, Some(id)) => Some(SharedId::OfAttendee {
                        component: component.position,
                        id: id.to_string(),
                    }),
                    _ => None,
                }
            })
            .collect()
    }
}

impl AddressIndex {
    pub(super) fn entry<I: JSCalendarId, B: JSCalendarId>(
        &self,
        participant: &Map<'_, JSCalendarProperty<I>, JSCalendarValue<I, B>>,
        position: usize,
    ) -> Option<(u64, usize)> {
        participant
            .calendar_address()
            .map(|address| (self.state.hash_one(address), position))
    }

    pub(super) fn replace(&mut self, old: Option<(u64, usize)>, new: Option<(u64, usize)>) {
        if old != new {
            if let Some(old) = old {
                self.positions.remove(&old);
            }
            self.positions.extend(new);
        }
    }

    fn find<I: JSCalendarId, B: JSCalendarId>(
        &mut self,
        participants: &Map<'_, JSCalendarProperty<I>, JSCalendarValue<I, B>>,
        address: &str,
    ) -> Option<usize> {
        let participants = participants.as_vec();
        for (position, (_, participant)) in participants.iter().enumerate().skip(self.indexed) {
            let entry = participant
                .as_object()
                .and_then(|participant| self.entry(participant, position));
            self.positions.extend(entry);
        }
        self.indexed = participants.len();

        let hash = self.state.hash_one(address);
        self.positions
            .range((hash, 0)..=(hash, usize::MAX))
            .map(|(_, position)| *position)
            .find(|position| {
                participants
                    .get(*position)
                    .and_then(|(_, participant)| participant.as_object())
                    .is_some_and(|participant| participant.has_address(address))
            })
    }
}

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../../../stalwart-tests/unit/calcard/src/jscalendar/import/participants/tests.rs"]
mod tests;
