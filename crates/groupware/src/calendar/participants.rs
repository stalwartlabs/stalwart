/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::{
    identity::CalendarAddresses,
    jsprop::{JspropTarget, PointerSegment},
};
use calcard::{
    icalendar::{
        ArchivedICalendar, ArchivedICalendarEntry, ArchivedICalendarParameterValue,
        ArchivedICalendarProperty, ArchivedICalendarValue, ICalendar, ICalendarComponent,
        ICalendarComponentType, ICalendarEntry, ICalendarParameterName, ICalendarProperty,
    },
    jscalendar::{JSCalendarProperty, JSCalendarValue},
};
use jmap_tools::{JsonPointer, JsonPointerHandler, JsonPointerItem, Key, Map, Value};
use std::{borrow::Cow, mem};
use types::{blob::BlobId, id::Id};

type EventKey<'x> = Key<'x, JSCalendarProperty<Id>>;
type EventMap<'x> = Map<'x, JSCalendarProperty<Id>, JSCalendarValue<Id, BlobId>>;
type EventValue<'x> = Value<'x, JSCalendarProperty<Id>, JSCalendarValue<Id, BlobId>>;
type EventPointerItem = JsonPointerItem<JSCalendarProperty<Id>>;

const JSPROP: &str = "jsprop";
const JSPTR: &str = "jsptr";

pub trait AttendeeCount {
    fn max_attendees_per_component(&self) -> usize;
}

impl AttendeeCount for ICalendar {
    fn max_attendees_per_component(&self) -> usize {
        self.components
            .iter()
            .map(|component| {
                component
                    .entries
                    .iter()
                    .filter(|entry| entry.name == ICalendarProperty::Attendee)
                    .count()
            })
            .max()
            .unwrap_or_default()
    }
}

impl AttendeeCount for ArchivedICalendar {
    fn max_attendees_per_component(&self) -> usize {
        self.components
            .iter()
            .map(|component| {
                component
                    .entries
                    .iter()
                    .filter(|entry| matches!(entry.name, ArchivedICalendarProperty::Attendee))
                    .count()
            })
            .max()
            .unwrap_or_default()
    }
}

pub trait UnaddressedParticipants {
    fn unaddressed_participants<'x>(
        &'x self,
        component: &'x ICalendarComponent,
    ) -> impl Iterator<Item = &'x ICalendarComponent>;

    fn max_participants_per_component(&self) -> usize;
}

impl UnaddressedParticipants for ICalendar {
    fn unaddressed_participants<'x>(
        &'x self,
        component: &'x ICalendarComponent,
    ) -> impl Iterator<Item = &'x ICalendarComponent> {
        component
            .component_ids
            .iter()
            .filter_map(|component_id| self.components.get(*component_id as usize))
            .filter(|child| {
                child.component_type == ICalendarComponentType::Participant
                    && !child.has_property(&ICalendarProperty::CalendarAddress)
            })
    }

    fn max_participants_per_component(&self) -> usize {
        self.components
            .iter()
            .map(|component| {
                component
                    .entries
                    .iter()
                    .filter(|entry| entry.name == ICalendarProperty::Attendee)
                    .count()
                    + self.unaddressed_participants(component).count()
            })
            .max()
            .unwrap_or_default()
    }
}

pub trait ParticipantVisibility {
    fn is_visible_participant(&self, identities: &CalendarAddresses) -> bool;
}

pub trait VisibleParticipants {
    fn retain_visible_participants(&mut self, identities: &CalendarAddresses);
}

impl ParticipantVisibility for ICalendarEntry {
    fn is_visible_participant(&self, identities: &CalendarAddresses) -> bool {
        self.name != ICalendarProperty::Attendee
            || self.is_owner()
            || self
                .calendar_address()
                .is_some_and(|address| identities.contains(address))
    }
}

impl ParticipantVisibility for ArchivedICalendarEntry {
    fn is_visible_participant(&self, identities: &CalendarAddresses) -> bool {
        !matches!(self.name, ArchivedICalendarProperty::Attendee)
            || self.is_owner()
            || self
                .values
                .first()
                .and_then(|value| value.as_text())
                .is_some_and(|address| identities.contains(address))
    }
}

pub(crate) trait ArchivedParticipantEntry {
    fn name_and_address(&self) -> impl Iterator<Item = &str>;
}

impl ArchivedParticipantEntry for ArchivedICalendarEntry {
    fn name_and_address(&self) -> impl Iterator<Item = &str> {
        self.values
            .iter()
            .filter_map(|value| match value {
                ArchivedICalendarValue::Text(value) => Some(value.as_str()),
                ArchivedICalendarValue::Uri(uri) => uri.as_str(),
                _ => None,
            })
            .chain(
                self.parameters(&ICalendarParameterName::Cn)
                    .filter_map(|value| match value {
                        ArchivedICalendarParameterValue::Text(value) => Some(value.as_str()),
                        _ => None,
                    }),
            )
    }
}

impl ParticipantVisibility for EventValue<'_> {
    fn is_visible_participant(&self, identities: &CalendarAddresses) -> bool {
        self.is_owner()
            || self
                .calendar_address()
                .is_some_and(|address| identities.contains(&address))
    }
}

impl VisibleParticipants for EventValue<'_> {
    fn retain_visible_participants(&mut self, identities: &CalendarAddresses) {
        let Some(event) = self.as_object_mut() else {
            return;
        };
        event.remove_participant_pointers();
        let participants_key = Key::Property(JSCalendarProperty::Participants);
        let position = event.position(&participants_key);
        let participants = position.map(|position| event.as_mut_vec().remove(position));
        let base = participants
            .as_ref()
            .and_then(|(_, participants)| participants.as_object());
        let base_hidden = base.map_or_else(Vec::new, |base| base.hidden_ids(identities));
        let base_visible = base.map_or_else(Vec::new, |base| base.visible_addresses(identities));

        let overrides_key = Key::Property(JSCalendarProperty::RecurrenceOverrides);
        if let Some(mut overrides) = event
            .get_mut(&overrides_key)
            .map(|overrides| mem::replace(overrides, Value::Null))
        {
            let visible_series = VisibleSeries {
                num_participants: base.map_or(0, Map::len) - base_hidden.len(),
                members_before: position
                    .and_then(|position| event.as_vec().get(..position))
                    .unwrap_or_default(),
            };
            if let Some(overrides) = overrides.as_object_mut() {
                overrides.as_mut_vec().retain_mut(|(_, patch)| {
                    let Some(patch) = patch.as_object_mut() else {
                        return true;
                    };
                    let is_empty = patch.is_empty();
                    patch.retain_visible_patches(base, &base_hidden, identities);
                    patch.patch_visible_series(&visible_series);
                    patch.retain_visible_patch_references(base, &base_visible, identities);
                    is_empty || !patch.is_empty()
                });
            }
            if overrides.as_object().is_some_and(Map::is_empty) {
                event.as_mut_vec().retain(|(key, _)| key != &overrides_key);
            } else {
                event.insert(overrides_key, overrides);
            }
        }

        if let Some(ical) = event.get_mut(&Key::Property(JSCalendarProperty::ICalendar)) {
            ical.remove_participant_lines();
            ical.remove_participant_properties(&base_hidden);
        }

        if let Some((key, mut value)) = participants {
            if let Some(participants) = value.as_object_mut() {
                participants.remove_hidden(identities);
                participants.retain_visible_references(identities);
            }
            if value
                .as_object()
                .is_none_or(|participants| !participants.is_empty())
            {
                event.insert_unchecked(key, value);
            }
        }
    }
}

pub(crate) trait ParticipantObject {
    fn is_owner(&self) -> bool;

    fn calendar_address(&self) -> Option<Cow<'_, str>>;
}

impl ParticipantObject for EventValue<'_> {
    fn is_owner(&self) -> bool {
        self.as_object_and_get(&Key::Property(JSCalendarProperty::IsOwner))
            .and_then(Value::as_bool)
            .unwrap_or_default()
    }

    fn calendar_address(&self) -> Option<Cow<'_, str>> {
        self.as_object_and_get(&Key::Property(JSCalendarProperty::CalendarAddress))
            .and_then(Value::as_str)
    }
}

trait ParticipantMap<'x> {
    fn hidden_ids(&self, identities: &CalendarAddresses) -> Vec<Cow<'_, str>>;

    fn visible_addresses(&self, identities: &CalendarAddresses) -> Vec<Cow<'_, str>>;

    fn retain_visible_references(&mut self, identities: &CalendarAddresses);

    fn remove_hidden(&mut self, identities: &CalendarAddresses);

    fn remove_participant_pointers(&mut self);

    fn participant(&self, id: &str) -> Option<&EventValue<'x>>;
}

impl<'x> ParticipantMap<'x> for EventMap<'x> {
    fn hidden_ids(&self, identities: &CalendarAddresses) -> Vec<Cow<'_, str>> {
        self.iter()
            .filter(|(_, participant)| !participant.is_visible_participant(identities))
            .map(|(key, _)| key.to_string())
            .collect()
    }

    fn visible_addresses(&self, identities: &CalendarAddresses) -> Vec<Cow<'_, str>> {
        self.iter()
            .filter(|(_, participant)| participant.is_visible_participant(identities))
            .filter_map(|(_, participant)| participant.calendar_address())
            .collect()
    }

    fn retain_visible_references(&mut self, identities: &CalendarAddresses) {
        if !self.values().any(EventValue::has_guest_references) {
            return;
        }
        let participants = self.as_mut_vec();
        for index in 0..participants.len() {
            let (before, rest) = participants.split_at_mut(index);
            let Some(((key, participant), after)) = rest.split_first_mut() else {
                break;
            };
            participant.retain_visible_references(|reference, name| match reference {
                GuestReference::Address => {
                    identities.contains(name) || {
                        let address = CalendarAddresses::normalize(name);
                        before
                            .iter()
                            .chain(after.iter())
                            .filter_map(|(_, participant)| participant.calendar_address())
                            .any(|own| CalendarAddresses::normalize(&own) == address)
                    }
                }
                GuestReference::Id => {
                    key.to_string() == name
                        || before
                            .iter()
                            .chain(after.iter())
                            .any(|(key, _)| key.to_string() == name)
                }
            });
        }
    }

    fn remove_hidden(&mut self, identities: &CalendarAddresses) {
        self.as_mut_vec()
            .retain(|(_, participant)| participant.is_visible_participant(identities));
    }

    fn remove_participant_pointers(&mut self) {
        self.as_mut_vec().retain(|(key, _)| match key {
            Key::Property(JSCalendarProperty::Pointer(pointer)) => {
                !JspropTarget::of_items(pointer.as_slice()).has_participants()
            }
            _ => true,
        });
    }

    fn participant(&self, id: &str) -> Option<&EventValue<'x>> {
        self.as_vec()
            .iter()
            .find(|(key, _)| key.to_string() == id)
            .map(|(_, participant)| participant)
    }
}

trait ParticipantReferences {
    fn has_guest_references(&self) -> bool;

    fn retain_visible_references(
        &mut self,
        is_visible: impl Fn(GuestReference, &str) -> bool + Copy,
    );

    fn retain_visible_names(&mut self, is_visible: impl Fn(&str) -> bool + Copy) -> bool;
}

impl ParticipantReferences for EventValue<'_> {
    fn has_guest_references(&self) -> bool {
        self.as_object().is_some_and(|participant| {
            participant
                .keys()
                .any(|key| key.guest_reference().is_some())
        })
    }

    fn retain_visible_references(
        &mut self,
        is_visible: impl Fn(GuestReference, &str) -> bool + Copy,
    ) {
        if let Some(participant) = self.as_object_mut() {
            participant
                .as_mut_vec()
                .retain_mut(|(key, value)| match key {
                    Key::Property(JSCalendarProperty::Pointer(pointer)) => {
                        match pointer.as_slice() {
                            [member, name @ ..] => {
                                member.guest_reference().is_none_or(|reference| {
                                    matches!(name, [name] if name
                                        .as_name()
                                        .is_some_and(|name| is_visible(reference, &name)))
                                })
                            }
                            [] => true,
                        }
                    }
                    key => key.guest_reference().is_none_or(|reference| {
                        value.retain_visible_names(|name| is_visible(reference, name))
                    }),
                });
        }
    }

    fn retain_visible_names(&mut self, is_visible: impl Fn(&str) -> bool + Copy) -> bool {
        match self {
            Value::Str(address) => is_visible(address),
            Value::Array(addresses) => {
                addresses
                    .retain(|address| address.as_str().is_none_or(|address| is_visible(&address)));
                !addresses.is_empty()
            }
            Value::Object(addresses) => {
                addresses
                    .as_mut_vec()
                    .retain(|(address, _)| is_visible(&address.to_string()));
                !addresses.is_empty()
            }
            _ => true,
        }
    }
}

trait VisibleAddress {
    fn is_visible_address(&self, visible: &[Cow<'_, str>], identities: &CalendarAddresses) -> bool;
}

impl VisibleAddress for str {
    fn is_visible_address(&self, visible: &[Cow<'_, str>], identities: &CalendarAddresses) -> bool {
        let address = CalendarAddresses::normalize(self);
        visible
            .iter()
            .any(|visible| CalendarAddresses::normalize(visible) == address)
            || identities.contains(&address)
    }
}

struct VisibleSeries<'a, 'x> {
    num_participants: usize,
    members_before: &'a [(EventKey<'x>, EventValue<'x>)],
}

trait ParticipantPatch<'x> {
    fn retain_visible_patches(
        &mut self,
        base: Option<&EventMap<'x>>,
        base_hidden: &[Cow<'_, str>],
        identities: &CalendarAddresses,
    );

    fn patch_visible_series(&mut self, series: &VisibleSeries<'_, 'x>);

    fn retain_visible_patch_references(
        &mut self,
        base: Option<&EventMap<'x>>,
        base_visible: &[Cow<'_, str>],
        identities: &CalendarAddresses,
    );

    fn participant_patches<'y>(
        &'y self,
        id: &'y str,
    ) -> impl Iterator<Item = (&'y [EventPointerItem], &'y EventValue<'x>)>
    where
        'x: 'y;
}

impl<'x> ParticipantPatch<'x> for EventMap<'x> {
    fn retain_visible_patches(
        &mut self,
        base: Option<&EventMap<'x>>,
        base_hidden: &[Cow<'_, str>],
        identities: &CalendarAddresses,
    ) {
        if let Some(participants) = self.get_mut(&Key::Property(JSCalendarProperty::Participants))
            && let Some(map) = participants.as_object_mut()
        {
            map.remove_hidden(identities);
            if map.is_empty() {
                *participants = Value::Null;
            }
        }

        let mut ids = self
            .iter()
            .filter_map(|(key, _)| key.participant_pointer())
            .map(|(id, _)| id.into_owned())
            .collect::<Vec<_>>();
        ids.sort_unstable();
        ids.dedup();

        let mut hidden = Cow::Borrowed(base_hidden);
        for id in ids {
            let base_participant = base.and_then(|base| base.participant(&id));
            let is_base_visible = base_participant
                .is_some_and(|participant| participant.is_visible_participant(identities));
            let replacement = self
                .participant_patches(&id)
                .find(|(pointer, _)| pointer.is_empty())
                .map(|(_, value)| value);
            let is_visible = match replacement {
                Some(replacement) => replacement.is_visible_participant(identities),
                None => base_participant.is_some_and(|participant| {
                    participant.is_patched_visible(self.participant_patches(&id), identities)
                }),
            };
            let new_patch = match (is_base_visible, is_visible) {
                (true, true) => continue,
                (false, true) if replacement.is_some() => {
                    hidden
                        .to_mut()
                        .retain(|hidden_id| hidden_id.as_ref() != id.as_str());
                    continue;
                }
                (false, true) => base_participant.map(|participant| {
                    let mut participant = participant.clone();
                    for (pointer, value) in self.participant_patches(&id) {
                        participant.patch_jptr(pointer.iter().peekable(), value.clone());
                    }
                    participant
                }),
                (true, false) => Some(Value::Null),
                (false, false) => None,
            };

            self.as_mut_vec().retain(|(key, _)| {
                key.participant_pointer()
                    .is_none_or(|(patch_id, _)| patch_id != id.as_str())
            });
            if new_patch.as_ref().is_some_and(|patch| !patch.is_null()) {
                hidden
                    .to_mut()
                    .retain(|hidden_id| hidden_id.as_ref() != id.as_str());
            } else if !hidden
                .iter()
                .any(|hidden_id| hidden_id.as_ref() == id.as_str())
            {
                hidden.to_mut().push(Cow::Owned(id.clone()));
            }
            if let Some(new_patch) = new_patch {
                self.insert_unchecked(
                    Key::Property(JSCalendarProperty::Pointer(JsonPointer::new(vec![
                        JsonPointerItem::Key(Key::Property(JSCalendarProperty::Participants)),
                        JsonPointerItem::Key(Key::Owned(id)),
                    ]))),
                    new_patch,
                );
            }
        }

        if let Some(ical) = self.get_mut(&Key::Property(JSCalendarProperty::ICalendar)) {
            ical.remove_participant_lines();
            ical.remove_participant_properties(&hidden);
        }
    }

    fn patch_visible_series(&mut self, series: &VisibleSeries<'_, 'x>) {
        let participants_key = Key::Property(JSCalendarProperty::Participants);
        let is_empty_series = series.num_participants == 0;
        if let Some(position) = self.position(&participants_key) {
            if is_empty_series
                && self
                    .as_vec()
                    .get(position)
                    .is_some_and(|(_, participants)| participants.is_null())
            {
                self.as_mut_vec().remove(position);
            }
            return;
        }

        let mut first_entry = None;
        let mut num_entries = 0;
        for (position, (key, participant)) in self.iter().enumerate() {
            let Some((_, pointer)) = key.participant_pointer() else {
                continue;
            };
            if !pointer.is_empty() || participant.is_null() == is_empty_series {
                return;
            }
            first_entry.get_or_insert(position);
            num_entries += 1;
        }
        let Some(first_entry) = first_entry else {
            return;
        };

        if is_empty_series {
            let mut participants = Map::with_capacity(num_entries);
            for (key, participant) in self
                .as_mut_vec()
                .extract_if(.., |(key, _)| key.participant_pointer().is_some())
            {
                if let Some((id, _)) = key.participant_pointer() {
                    participants.insert_unchecked(Key::Owned(id.into_owned()), participant);
                }
            }
            self.as_mut_vec()
                .insert(first_entry, (participants_key, Value::Object(participants)));
        } else if num_entries == series.num_participants {
            self.as_mut_vec()
                .retain(|(key, _)| key.participant_pointer().is_none());
            let position = self
                .iter()
                .take_while(|(key, value)| {
                    value.is_null()
                        && **key != Key::Property(JSCalendarProperty::ICalendar)
                        && series
                            .members_before
                            .iter()
                            .any(|(member, _)| member == *key)
                })
                .count();
            self.as_mut_vec()
                .insert(position, (participants_key, Value::Null));
        }
    }

    fn retain_visible_patch_references(
        &mut self,
        base: Option<&EventMap<'x>>,
        base_visible: &[Cow<'_, str>],
        identities: &CalendarAddresses,
    ) {
        let participants_key = Key::Property(JSCalendarProperty::Participants);
        if !self.iter().any(|(key, value)| {
            if key == &participants_key {
                value.as_object().is_some_and(|participants| {
                    participants.values().any(EventValue::has_guest_references)
                })
            } else {
                match key.participant_pointer() {
                    Some((_, [])) => value.has_guest_references(),
                    Some((_, [member, ..])) => member.guest_reference().is_some(),
                    _ => false,
                }
            }
        }) {
            return;
        }

        let mut visible = Cow::Borrowed(base_visible);
        let mut visible_ids = Vec::new();
        for (key, value) in self.iter() {
            if key == &participants_key {
                if let Some(participants) = value.as_object() {
                    visible_ids.extend(participants.keys().map(|id| id.to_string().into_owned()));
                    visible.to_mut().extend(
                        participants
                            .visible_addresses(identities)
                            .into_iter()
                            .map(|address| Cow::Owned(address.into_owned())),
                    );
                }
            } else if let Some((id, [])) = key.participant_pointer()
                && value.is_visible_participant(identities)
            {
                visible_ids.push(id.into_owned());
                if let Some(address) = value.calendar_address() {
                    visible.to_mut().push(Cow::Owned(address.into_owned()));
                }
            }
        }

        let is_visible_in_series = |reference: GuestReference, name: &str| match reference {
            GuestReference::Address => name.is_visible_address(base_visible, identities),
            GuestReference::Id => base
                .and_then(|base| base.participant(name))
                .is_some_and(|participant| participant.is_visible_participant(identities)),
        };
        let is_visible = |reference: GuestReference, name: &str| match reference {
            GuestReference::Address => name.is_visible_address(&visible, identities),
            GuestReference::Id => {
                visible_ids.iter().any(|id| id == name) || is_visible_in_series(reference, name)
            }
        };
        let is_shown_in_series = |id: &str, member: &EventPointerItem, reference| {
            let JsonPointerItem::Key(member) = member else {
                return false;
            };
            base.and_then(|base| base.participant(id))
                .filter(|participant| participant.is_visible_participant(identities))
                .and_then(|participant| participant.as_object()?.get(member))
                .is_some_and(|names| {
                    names
                        .clone()
                        .retain_visible_names(|name| is_visible_in_series(reference, name))
                })
        };
        self.as_mut_vec().retain_mut(|(key, value)| {
            if key == &participants_key {
                if let Some(participants) = value.as_object_mut() {
                    participants.retain_visible_references(identities);
                }
            } else if let Some((id, pointer)) = key.participant_pointer() {
                match pointer {
                    [] => value.retain_visible_references(is_visible),
                    [member, name @ ..] => match (member.guest_reference(), name) {
                        (Some(reference), []) => {
                            if value.is_null()
                                || !value.retain_visible_names(|name| is_visible(reference, name))
                            {
                                *value = Value::Null;
                                return is_shown_in_series(&id, member, reference);
                            }
                        }
                        (Some(reference), [name]) => {
                            return name
                                .as_name()
                                .is_none_or(|name| is_visible(reference, &name));
                        }
                        (Some(_), _) => return false,
                        (None, _) => {}
                    },
                }
            }
            true
        });
    }

    fn participant_patches<'y>(
        &'y self,
        id: &'y str,
    ) -> impl Iterator<Item = (&'y [EventPointerItem], &'y EventValue<'x>)>
    where
        'x: 'y,
    {
        self.iter().filter_map(move |(key, value)| {
            key.participant_pointer()
                .filter(|(patch_id, _)| patch_id == id)
                .map(|(_, pointer)| (pointer, value))
        })
    }
}

trait PatchedParticipant {
    fn is_patched_visible<'a, 'v: 'a>(
        &'a self,
        patches: impl Iterator<Item = (&'a [EventPointerItem], &'a EventValue<'v>)>,
        identities: &CalendarAddresses,
    ) -> bool;
}

impl PatchedParticipant for EventValue<'_> {
    fn is_patched_visible<'a, 'v: 'a>(
        &'a self,
        patches: impl Iterator<Item = (&'a [EventPointerItem], &'a EventValue<'v>)>,
        identities: &CalendarAddresses,
    ) -> bool {
        let mut is_owner = self.is_owner();
        let mut address = self.calendar_address();

        for (pointer, value) in patches {
            match pointer {
                [is_owner_key] if is_owner_key.is_property(&JSCalendarProperty::IsOwner) => {
                    is_owner = value.as_bool().unwrap_or_default();
                }
                [calendar_address]
                    if calendar_address.is_property(&JSCalendarProperty::CalendarAddress) =>
                {
                    address = value.as_str();
                }
                _ => {}
            }
        }

        is_owner || address.is_some_and(|address| identities.contains(&address))
    }
}

pub(crate) trait ParticipantPointer {
    fn participant_pointer(&self) -> Option<(Cow<'_, str>, &[EventPointerItem])>;
}

impl ParticipantPointer for EventKey<'_> {
    fn participant_pointer(&self) -> Option<(Cow<'_, str>, &[EventPointerItem])> {
        let Key::Property(JSCalendarProperty::Pointer(pointer)) = self else {
            return None;
        };
        match pointer.as_slice() {
            [participants, id, rest @ ..]
                if participants.is_property(&JSCalendarProperty::Participants) =>
            {
                let id = match id {
                    JsonPointerItem::Key(key) => key.to_string(),
                    JsonPointerItem::Number(number) => Cow::Owned(number.to_string()),
                    JsonPointerItem::Root
                    | JsonPointerItem::Wildcard
                    | JsonPointerItem::Invalid(_) => return None,
                };
                Some((id, rest))
            }
            _ => None,
        }
    }
}

trait PointerProperty {
    fn is_property(&self, property: &JSCalendarProperty<Id>) -> bool;

    fn as_name(&self) -> Option<Cow<'_, str>>;
}

impl PointerProperty for EventPointerItem {
    fn is_property(&self, property: &JSCalendarProperty<Id>) -> bool {
        matches!(self, JsonPointerItem::Key(Key::Property(item)) if item == property)
    }

    fn as_name(&self) -> Option<Cow<'_, str>> {
        match self {
            JsonPointerItem::Key(key) => Some(key.to_string()),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum GuestReference {
    Address,
    Id,
}

pub(crate) trait GuestReferenceKey {
    fn guest_reference(&self) -> Option<GuestReference>;
}

impl GuestReferenceKey for JSCalendarProperty<Id> {
    fn guest_reference(&self) -> Option<GuestReference> {
        match self {
            JSCalendarProperty::DelegatedTo | JSCalendarProperty::DelegatedFrom => {
                Some(GuestReference::Address)
            }
            JSCalendarProperty::InvitedBy => Some(GuestReference::Id),
            _ => None,
        }
    }
}

impl GuestReferenceKey for EventKey<'_> {
    fn guest_reference(&self) -> Option<GuestReference> {
        match self {
            Key::Property(JSCalendarProperty::Pointer(pointer)) => {
                pointer.first().and_then(EventPointerItem::guest_reference)
            }
            Key::Property(property) => property.guest_reference(),
            _ => None,
        }
    }
}

impl GuestReferenceKey for EventPointerItem {
    fn guest_reference(&self) -> Option<GuestReference> {
        match self {
            JsonPointerItem::Key(key) => key.guest_reference(),
            _ => None,
        }
    }
}

trait ICalendarProperties {
    fn remove_participant_lines(&mut self);

    fn points_to_participants(&self) -> bool;

    fn remove_participant_properties(&mut self, hidden: &[Cow<'_, str>]);
}

impl ICalendarProperties for EventValue<'_> {
    fn remove_participant_lines(&mut self) {
        let properties_key = Key::Property(JSCalendarProperty::Properties);
        let Some(ical) = self.as_object_mut() else {
            return;
        };
        if let Some(Value::Array(properties)) = ical.get_mut(&properties_key) {
            properties.retain(|property| !property.points_to_participants());
            if properties.is_empty() {
                ical.as_mut_vec().retain(|(key, _)| *key != properties_key);
            }
        }
    }

    fn points_to_participants(&self) -> bool {
        match self.as_array() {
            Some([Value::Str(name), Value::Object(params), ..]) if name == JSPROP => {
                params.iter().any(|(key, value)| {
                    *key == JSPTR
                        && value.as_str().is_some_and(|pointer| {
                            JspropTarget::of_pointer(&pointer).has_participants()
                        })
                })
            }
            _ => false,
        }
    }

    fn remove_participant_properties(&mut self, hidden: &[Cow<'_, str>]) {
        if hidden.is_empty() {
            return;
        }
        if let Some(converted_properties) = self
            .as_object_mut()
            .and_then(|ical| ical.get_mut(&Key::Property(JSCalendarProperty::ConvertedProperties)))
            .and_then(Value::as_object_mut)
        {
            converted_properties.as_mut_vec().retain(|(key, _)| {
                key.to_string()
                    .strip_prefix("participants/")
                    .and_then(|pointer| pointer.split('/').next())
                    .is_none_or(|id| {
                        let id = id.unescape_segment();
                        !hidden.contains(&id)
                    })
            });
        }
    }
}

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../../stalwart-tests/unit/groupware/src/calendar/participants/tests.rs"]
mod tests;
