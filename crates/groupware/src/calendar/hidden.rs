/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::{
    identity::CalendarAddresses,
    participants::{ParticipantObject, ParticipantPointer, VisibleParticipants},
    rights::{
        EventValueCompare, EventValueProperties, ICalendarCompare, OverrideParticipants,
        ParticipantsMember,
    },
};
use ahash::{AHashMap, AHashSet};
use calcard::jscalendar::{JSCalendarProperty, JSCalendarValue, uuid5};
use jmap_tools::{JsonPointer, JsonPointerItem, Key, Map, Value};
use std::{borrow::Cow, mem};
use store::rand;
use types::{blob::BlobId, id::Id};

type EventKey<'x> = Key<'x, JSCalendarProperty<Id>>;
type EventMap<'x> = Map<'x, JSCalendarProperty<Id>, JSCalendarValue<Id, BlobId>>;
type EventValue<'x> = Value<'x, JSCalendarProperty<Id>, JSCalendarValue<Id, BlobId>>;

#[derive(Debug, Default)]
pub struct HiddenAdditions<'x> {
    pub base: bool,
    pub overrides: bool,
    pub ignored: IgnoredGuests<'x>,
}

#[derive(Debug, Default)]
pub struct IgnoredGuests<'x>(Vec<IgnoredGuest<'x>>);

#[derive(Debug)]
struct IgnoredGuest<'x> {
    recurrence_id: Option<EventKey<'x>>,
    id: String,
    participant: EventValue<'x>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InvalidParticipantPatch;

pub trait HiddenParticipantsMerge<'x> {
    fn merge_visible_changes(
        &mut self,
        before: &EventValue<'x>,
        after: EventValue<'x>,
        identities: &CalendarAddresses,
    ) -> Result<HiddenAdditions<'x>, InvalidParticipantPatch>;
}

struct KnownGuest {
    address: String,
    id: String,
}

struct ReplacedGuest<'x> {
    recurrence_id: EventKey<'x>,
    sent_id: String,
    new_id: Option<String>,
}

struct ParticipantRegistry<'a, 'x> {
    identities: &'a CalendarAddresses,
    ids: AHashSet<String>,
    addresses: AHashMap<String, AddressOrigin>,
    guests: AHashMap<String, KnownGuest>,
    own_ids: Vec<KnownGuest>,
    renamed: Vec<(String, Option<String>)>,
    joined: Vec<KnownGuest>,
    ignored: Vec<IgnoredGuest<'x>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ParticipantScope {
    Base,
    Occurrence,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AddressOrigin {
    StoredSeries,
    Other,
}

struct OccurrenceBase<'a, 'x> {
    full: Option<&'a EventMap<'x>>,
    sent: Option<&'a EventMap<'x>>,
    visible: Option<&'a EventMap<'x>>,
}

impl OccurrenceBase<'_, '_> {
    fn is_visible(&self, id: &str) -> bool {
        self.visible.is_some_and(|visible| visible.has_id(id))
    }
}

impl<'x> HiddenParticipantsMerge<'x> for EventValue<'x> {
    fn merge_visible_changes(
        &mut self,
        before: &EventValue<'x>,
        after: EventValue<'x>,
        identities: &CalendarAddresses,
    ) -> Result<HiddenAdditions<'x>, InvalidParticipantPatch> {
        let mut additions = HiddenAdditions::default();
        let (Some(full), Some(before), Value::Object(mut after)) =
            (self.as_object_mut(), before.as_object(), after)
        else {
            return Ok(additions);
        };
        let participants_key = Key::Property(JSCalendarProperty::Participants);
        let overrides_key = Key::Property(JSCalendarProperty::RecurrenceOverrides);
        let ical_key = Key::Property(JSCalendarProperty::ICalendar);
        let after_participants = after.remove(&participants_key);
        let after_overrides = after.remove(&overrides_key);
        let is_same_ical = before.get(&ical_key).same_ical_value(&after.get(&ical_key));
        let mut registry = ParticipantRegistry::new(full, before, identities);

        for key in before.keys().filter(|key| {
            **key != participants_key
                && **key != overrides_key
                && !(is_same_ical && **key == ical_key)
                && !after.contains_key(key)
        }) {
            full.take_member(key);
        }
        for (key, value) in after.into_vec() {
            match before.get(&key) {
                Some(before_value) if before_value.same_value(&value) => {}
                _ if is_same_ical && key == ical_key => {}
                Some(before_value) if key == ical_key => match full.get_mut(&key) {
                    Some(full_value) => full_value.merge_object(before_value, value),
                    None => {
                        full.insert(key, value);
                    }
                },
                _ => {
                    full.insert(key, value);
                }
            }
        }

        let before_participants = before.get(&participants_key);
        let before_overrides = before.get(&overrides_key);
        let has_override_changes = !after_overrides.as_ref().same_value(&before_overrides);
        let visible_participants = has_override_changes
            .then(|| {
                after_participants
                    .as_ref()
                    .and_then(Value::as_object)
                    .cloned()
            })
            .flatten();
        if !after_participants.as_ref().same_value(&before_participants) {
            if let Some(mut full_overrides) = full
                .get_mut(&overrides_key)
                .map(|overrides| mem::replace(overrides, Value::Null))
            {
                if let Some(full_overrides) = full_overrides.as_object_mut() {
                    full_overrides.match_visible_sets(
                        before_overrides.and_then(Value::as_object),
                        full.get(&participants_key).and_then(Value::as_object),
                    );
                }
                full.insert(overrides_key.clone(), full_overrides);
            }
            if before_participants.is_none() {
                full.move_to_end(&participants_key);
            }
            let full_participants = full
                .insert_or_get_mut(participants_key.clone(), Value::Object(Map::new()))
                .as_object_mut();
            if let Some(full_participants) = full_participants {
                additions.base = registry.merge_participants(
                    full_participants,
                    before_participants.and_then(Value::as_object),
                    after_participants
                        .and_then(Value::into_object)
                        .unwrap_or_default(),
                    ParticipantScope::Base,
                );
            }
            if full
                .get(&participants_key)
                .and_then(Value::as_object)
                .is_some_and(Map::is_empty)
                && !full.has_participant_patches()
            {
                full.take_member(&participants_key);
            }
        }

        let replaced_guests =
            registry.replaced_guests(after_overrides.as_ref().and_then(Value::as_object));
        if has_override_changes {
            if after_overrides
                .as_ref()
                .and_then(Value::as_object)
                .is_some_and(|overrides| {
                    overrides.has_invalid_participants(
                        before_overrides.and_then(Value::as_object),
                        visible_participants.as_ref(),
                    )
                })
            {
                return Err(InvalidParticipantPatch);
            }
            let renamed_participants = visible_participants
                .as_ref()
                .filter(|_| !registry.renamed.is_empty())
                .map(|participants| registry.rename_participant_ids(participants.clone(), &[]));
            let mut full_overrides = full
                .take_member(&overrides_key)
                .and_then(Value::into_object)
                .unwrap_or_default();
            additions.overrides = registry.merge_overrides(
                &mut full_overrides,
                before_overrides.and_then(Value::as_object),
                after_overrides
                    .and_then(Value::into_object)
                    .unwrap_or_default(),
                OccurrenceBase {
                    full: full.get(&participants_key).and_then(Value::as_object),
                    sent: visible_participants.as_ref(),
                    visible: renamed_participants
                        .as_ref()
                        .or(visible_participants.as_ref()),
                },
            )?;
            if !full_overrides.is_empty() {
                if visible_participants.as_ref().is_none_or(Map::is_empty) {
                    full.move_to_end(&participants_key);
                }
                full.insert_or_get_mut(participants_key, Value::Object(Map::new()));
                full.insert(overrides_key.clone(), Value::Object(full_overrides));
            }
        }
        if (!replaced_guests.is_empty() || !registry.joined.is_empty())
            && let Some(full_overrides) =
                full.get_mut(&overrides_key).and_then(Value::as_object_mut)
        {
            additions.overrides |=
                full_overrides.exclude_replaced_guests(&replaced_guests, &registry.own_ids);
            if !registry.joined.is_empty() {
                registry.exclude_joined_guests(
                    full_overrides,
                    before_overrides.and_then(Value::as_object),
                );
            }
        }

        if !registry.ignored.is_empty() {
            additions.ignored = registry.into_ignored_guests(replaced_guests);
        }
        Ok(additions)
    }
}

impl<'a, 'x> ParticipantRegistry<'a, 'x> {
    fn new(full: &EventMap<'_>, visible: &EventMap<'_>, identities: &'a CalendarAddresses) -> Self {
        let mut registry = ParticipantRegistry {
            identities,
            ids: AHashSet::new(),
            addresses: AHashMap::new(),
            guests: AHashMap::new(),
            own_ids: Vec::new(),
            renamed: Vec::new(),
            joined: Vec::new(),
            ignored: Vec::new(),
        };
        visible.for_each_guest(|id, participant| registry.register_guest(id, participant));
        for (id, participant) in full
            .get(&Key::Property(JSCalendarProperty::Participants))
            .and_then(Value::as_object)
            .into_iter()
            .flat_map(Map::iter)
        {
            registry.register(&id.to_string(), participant, AddressOrigin::StoredSeries);
        }
        for (id, _) in full
            .overrides()
            .flat_map(Map::keys)
            .filter_map(ParticipantPointer::participant_pointer)
            .filter(|(_, rest)| !rest.is_empty())
        {
            registry.register_id(&id);
        }
        full.for_each_guest(|id, participant| {
            registry.register(id, participant, AddressOrigin::Other)
        });
        for (id, participant) in visible
            .get(&Key::Property(JSCalendarProperty::Participants))
            .and_then(Value::as_object)
            .into_iter()
            .flat_map(Map::iter)
        {
            registry.register_own_id(&id.to_string(), participant);
        }
        visible.for_each_guest(|id, participant| registry.register_own_id(id, participant));
        registry
    }

    fn register(&mut self, id: &str, participant: &EventValue<'_>, origin: AddressOrigin) {
        self.register_id(id);
        self.register_address(participant, origin);
        if self.guests.contains_key(id)
            && !participant.is_null()
            && !self.is_same_guest(id, participant)
        {
            self.guests.remove(id);
        }
    }

    fn register_id(&mut self, id: &str) {
        if !self.ids.contains(id) {
            self.ids.insert(id.to_string());
        }
    }

    fn register_address(&mut self, participant: &EventValue<'_>, origin: AddressOrigin) {
        if let Some(address) = participant.calendar_address() {
            self.addresses
                .entry(CalendarAddresses::normalize(&address).into_owned())
                .or_insert(origin);
        }
    }

    fn register_guest(&mut self, id: &str, participant: &EventValue<'_>) {
        if let Some(address) = participant.calendar_address() {
            self.guests.insert(
                id.to_string(),
                KnownGuest {
                    address: CalendarAddresses::normalize(&address).into_owned(),
                    id: id.to_string(),
                },
            );
        }
    }

    fn register_own_id(&mut self, id: &str, participant: &EventValue<'_>) {
        if participant.is_identity(self.identities)
            && let Some(address) = participant.calendar_address()
        {
            self.push_own_id(CalendarAddresses::normalize(&address).into_owned(), id);
        }
    }

    fn push_own_id(&mut self, address: String, id: &str) {
        if !self
            .own_ids
            .iter()
            .any(|own| own.id == id && own.address == address)
        {
            self.own_ids.push(KnownGuest {
                address,
                id: id.to_string(),
            });
        }
    }

    fn is_same_guest(&self, id: &str, participant: &EventValue<'_>) -> bool {
        self.guests
            .get(id)
            .is_some_and(|guest| participant.has_address(&guest.address))
    }

    fn fresh_id(&mut self) -> String {
        loop {
            let id = format!("{:x}", rand::random::<u64>());
            if !self.ids.contains(&id) {
                self.ids.insert(id.clone());
                return id;
            }
        }
    }

    fn admit(
        &mut self,
        id: EventKey<'x>,
        participant: EventValue<'x>,
        scope: ParticipantScope,
        place: &impl ParticipantPlace,
    ) -> Option<(EventKey<'x>, EventValue<'x>)> {
        let sent_id = id.to_string();
        let new_id = self.assign_id(&sent_id, &participant, scope, place);
        if new_id.as_deref() == Some(sent_id.as_ref()) {
            return Some((id, participant));
        }
        let sent_id = sent_id.into_owned();
        let Some(new_id) = new_id else {
            if participant
                .calendar_address()
                .is_some_and(|address| !place.had_address(&CalendarAddresses::normalize(&address)))
            {
                self.ignored.push(IgnoredGuest {
                    recurrence_id: None,
                    id: sent_id.clone(),
                    participant,
                });
            }
            if scope == ParticipantScope::Base {
                self.renamed.push((sent_id, None));
            }
            return None;
        };
        if scope == ParticipantScope::Base {
            self.renamed.push((sent_id, Some(new_id.clone())));
        }
        Some((Key::Owned(new_id), participant))
    }

    fn into_ignored_guests(mut self, replaced: Vec<ReplacedGuest<'x>>) -> IgnoredGuests<'x> {
        let mut guests = mem::take(&mut self.ignored);
        let mut series_ids = Vec::new();
        for guest in &mut guests {
            let sent_id = mem::take(&mut guest.id);
            let own_address = guest
                .participant
                .calendar_address()
                .filter(|address| uuid5(address.as_ref()) == sent_id)
                .map(Cow::into_owned);
            let (id, address) = match series_ids
                .iter()
                .find(|(series_id, _, _)| guest.recurrence_id.is_some() && *series_id == sent_id)
            {
                Some((_, id, address)) => (String::clone(id), Option::<String>::clone(address)),
                None => own_address
                    .as_ref()
                    .filter(|_| self.ids.contains(&sent_id))
                    .and_then(|address| self.unused_address(address))
                    .map_or_else(
                        || (self.unused_id(sent_id.clone()), None),
                        |(id, address)| (id, Some(address)),
                    ),
            };
            if own_address.is_some()
                && let Some(address) = &address
                && let Some(participant) = guest.participant.as_object_mut()
            {
                participant.insert(
                    Key::Property(JSCalendarProperty::CalendarAddress),
                    Value::Str(address.clone().into()),
                );
            }
            guest.id = id;
            if guest.recurrence_id.is_none() {
                series_ids.push((sent_id, guest.id.clone(), address));
            }
        }
        for guest in replaced {
            if let Some((_, new_id, _)) = series_ids
                .iter()
                .find(|(series_id, _, _)| *series_id == guest.sent_id)
            {
                guests.push(IgnoredGuest {
                    recurrence_id: Some(guest.recurrence_id),
                    id: new_id.clone(),
                    participant: Value::Null,
                });
            }
        }
        IgnoredGuests(guests)
    }

    fn assign_id(
        &mut self,
        sent_id: &str,
        participant: &EventValue<'_>,
        scope: ParticipantScope,
        place: &impl ParticipantPlace,
    ) -> Option<String> {
        let Some(address) = participant.calendar_address() else {
            return Some(self.unused_id(sent_id.to_string()));
        };
        let person = CalendarAddresses::normalize(&address);
        let is_own = participant.is_identity(self.identities);
        if let Some(origin) = self.addresses.get(person.as_ref()) {
            let is_removed_guest = !is_own
                && scope == ParticipantScope::Occurrence
                && *origin == AddressOrigin::StoredSeries
                && !place.had_address(&person);
            if is_removed_guest || place.has_address(&person) {
                return None;
            }
            let guest_id = |id: &str| {
                self.guests
                    .get(id)
                    .filter(|guest| guest.address == person)
                    .map(|guest| &guest.id)
            };
            let known_id = guest_id(sent_id)
                .into_iter()
                .chain(
                    self.own_ids
                        .iter()
                        .filter(|own| own.address == person)
                        .map(|own| &own.id)
                        .filter(|id| {
                            scope == ParticipantScope::Occurrence || guest_id(id).is_some()
                        }),
                )
                .find(|id| !place.has_id(id));
            if known_id.is_some() || !is_own || scope == ParticipantScope::Base {
                let known_id = known_id.cloned();
                if scope == ParticipantScope::Base
                    && let Some(id) = &known_id
                {
                    self.joined.push(KnownGuest {
                        address: person.into_owned(),
                        id: id.clone(),
                    });
                }
                return known_id;
            }
        }

        let id = self.unused_id(if is_own {
            uuid5(&*address)
        } else {
            sent_id.to_string()
        });
        let person = person.into_owned();
        for guest_id in [sent_id, &id] {
            if !self.guests.contains_key(guest_id) {
                self.guests.insert(
                    guest_id.to_string(),
                    KnownGuest {
                        address: person.clone(),
                        id: id.clone(),
                    },
                );
            }
        }
        if is_own {
            self.push_own_id(person.clone(), &id);
        }
        self.addresses.insert(person, AddressOrigin::Other);
        Some(id)
    }

    fn unused_address(&mut self, address: &str) -> Option<(String, String)> {
        let (id, address) = address
            .char_indices()
            .skip_while(|(_, char)| *char != ':')
            .filter(|(_, char)| char.is_ascii_alphabetic())
            .map(|(position, _)| {
                address
                    .char_indices()
                    .map(|(index, char)| match char {
                        char if index != position => char,
                        char if char.is_ascii_lowercase() => char.to_ascii_uppercase(),
                        char => char.to_ascii_lowercase(),
                    })
                    .collect::<String>()
            })
            .map(|address| (uuid5(address.as_str()), address))
            .find(|(id, _)| !self.ids.contains(id))?;
        self.ids.insert(id.clone());
        Some((id, address))
    }

    fn unused_id(&mut self, id: String) -> String {
        if self.ids.contains(&id) {
            self.fresh_id()
        } else {
            self.ids.insert(id.clone());
            id
        }
    }

    fn renamed_id(&self, id: &str) -> Option<Option<&str>> {
        self.renamed
            .iter()
            .find(|(old_id, _)| old_id == id)
            .map(|(_, new_id)| new_id.as_deref())
    }

    fn own_ids(&self, patch: &EventMap<'_>, before: Option<&EventMap<'_>>) -> Vec<&str> {
        before.map_or_else(Vec::new, |before| {
            self.renamed
                .iter()
                .map(|(id, _)| id.as_str())
                .filter(|id| before.has_own_participant(id) && patch.has_own_participant(id))
                .collect()
        })
    }

    fn keep_ignored_entries(
        &self,
        after: &mut EventMap<'x>,
        before: Option<&EventMap<'x>>,
        sent: Option<&EventMap<'x>>,
    ) {
        let Some(before) = before else {
            return;
        };
        let ids = self
            .renamed
            .iter()
            .filter(|(id, new_id)| new_id.is_none() && !after.has_own_participant(id))
            .filter_map(|(id, _)| Some((id.as_str(), before.own_address(id)?)))
            .collect::<Vec<_>>();
        if ids.is_empty() {
            return;
        }
        for (id, entry) in after
            .occurrence_participants(sent)
            .unwrap_or_default()
            .into_vec()
        {
            let id = id.to_string().into_owned();
            if ids
                .iter()
                .any(|(own_id, address)| *own_id == id && entry.has_address(address))
            {
                after.remove_participant_patches(&id);
                after.insert(participant_key(id), entry);
            }
        }
    }

    fn rename_patch_keys(
        &self,
        patch: EventMap<'x>,
        before: Option<&EventMap<'x>>,
    ) -> EventMap<'x> {
        if self.renamed.is_empty() {
            return patch;
        }
        let own_ids = self.own_ids(&patch, before);
        let mut renamed = Map::with_capacity(patch.len());
        for (key, value) in patch.into_vec() {
            let target = key
                .participant_pointer()
                .and_then(|(id, rest)| {
                    let new_id = self
                        .renamed_id(&id)
                        .filter(|_| !own_ids.contains(&id.as_ref()))?;
                    Some((new_id.map(str::to_string), rest))
                })
                .map(|(new_id, rest)| {
                    new_id.map(|new_id| {
                        let mut items = Vec::with_capacity(rest.len() + 2);
                        items.push(JsonPointerItem::Key(Key::Property(
                            JSCalendarProperty::Participants,
                        )));
                        items.push(JsonPointerItem::Key(Key::Owned(new_id)));
                        items.extend(rest.iter().cloned());
                        Key::Property(JSCalendarProperty::Pointer(JsonPointer::new(items)))
                    })
                });
            match target {
                Some(Some(key)) => renamed.insert_unchecked(key, value),
                Some(None) => {}
                None => renamed.insert_unchecked(key, value),
            }
        }
        renamed
    }

    fn rename_participant_ids(&self, participants: EventMap<'x>, own_ids: &[&str]) -> EventMap<'x> {
        if self.renamed.is_empty() {
            return participants;
        }
        let mut renamed = Map::with_capacity(participants.len());
        for (id, participant) in participants.into_vec() {
            let name = id.to_string();
            let new_id = self
                .renamed_id(&name)
                .filter(|_| !own_ids.contains(&name.as_ref()));
            match new_id {
                Some(Some(new_id)) => {
                    renamed.insert_unchecked(Key::Owned(new_id.to_string()), participant)
                }
                Some(None) => {}
                None => renamed.insert_unchecked(id, participant),
            }
        }
        renamed
    }

    fn merge_participants(
        &mut self,
        full: &mut EventMap<'x>,
        before: Option<&EventMap<'x>>,
        after: EventMap<'x>,
        scope: ParticipantScope,
    ) -> bool {
        let mut has_additions = false;
        if let Some(before) = before {
            for id in before.keys().filter(|id| !after.contains_key(id)) {
                full.take_member(id);
            }
        }
        for (id, participant) in after.into_vec() {
            match before.and_then(|before| before.get(&id)) {
                Some(before_participant) if before_participant.same_value(&participant) => {}
                Some(before_participant) => match full.get_mut(&id) {
                    Some(full_participant) => {
                        full_participant.merge_object(before_participant, participant)
                    }
                    None => {
                        full.insert(id, participant);
                    }
                },
                None => {
                    has_additions = true;
                    let place = ParticipantSet {
                        full: &*full,
                        visible: before,
                    };
                    if let Some((id, participant)) = self.admit(id, participant, scope, &place) {
                        full.insert(id, participant);
                    }
                }
            }
        }
        has_additions
    }

    fn merge_overrides(
        &mut self,
        full: &mut EventMap<'x>,
        before: Option<&EventMap<'x>>,
        after: EventMap<'x>,
        base: OccurrenceBase<'_, 'x>,
    ) -> Result<bool, InvalidParticipantPatch> {
        let ical_key = Key::Property(JSCalendarProperty::ICalendar);
        let mut has_additions = false;
        if let Some(before) = before {
            for (recurrence_id, before_patch) in before
                .iter()
                .filter(|(recurrence_id, _)| !after.contains_key(recurrence_id))
            {
                let Some(full_patch) = full.get_mut(recurrence_id).and_then(Value::as_object_mut)
                else {
                    continue;
                };
                let ignored = self.ignored.len();
                self.merge_patch(full_patch, before_patch.as_object(), Map::new(), &base)?;
                if full_patch.retain_own_participants(base.full) {
                    has_additions = has_additions
                        || full_patch.shows_own_participants(base.full, self.identities);
                    self.set_ignored_date(ignored, recurrence_id);
                } else {
                    self.ignored.truncate(ignored);
                }
                if full_patch.keys().all(|key| *key == ical_key) {
                    full.take_member(recurrence_id);
                }
            }
        }

        for (recurrence_id, after_patch) in after.into_vec() {
            let before_patch = before.and_then(|before| before.get(&recurrence_id));
            if before_patch.is_some_and(|before_patch| before_patch.same_value(&after_patch)) {
                continue;
            }
            let Value::Object(after_patch) = after_patch else {
                full.insert(recurrence_id, after_patch);
                continue;
            };
            let before_patch = before_patch.and_then(Value::as_object);
            let ignored = self.ignored.len();
            match full.get_mut(&recurrence_id).and_then(Value::as_object_mut) {
                Some(full_patch) => {
                    has_additions |=
                        self.merge_patch(full_patch, before_patch, after_patch, &base)?;
                    self.set_ignored_date(ignored, &recurrence_id);
                }
                None => {
                    let mut full_patch = Map::new();
                    has_additions |=
                        self.merge_patch(&mut full_patch, before_patch, after_patch, &base)?;
                    self.set_ignored_date(ignored, &recurrence_id);
                    full.insert(recurrence_id, Value::Object(full_patch));
                }
            }
        }
        Ok(has_additions)
    }

    fn keep_entries_of_ignored_guests(
        &mut self,
        after: &EventMap<'x>,
        before: Option<&EventMap<'x>>,
        has_whole_set: bool,
        sent: Option<&EventMap<'x>>,
    ) {
        let own_ids = self.own_ids(after, before);
        let ids = self
            .ignored
            .iter()
            .filter(|guest| guest.recurrence_id.is_none())
            .map(|guest| guest.id.as_str())
            .filter(|id| {
                !own_ids.contains(id)
                    && (has_whole_set
                        || after
                            .keys()
                            .filter_map(ParticipantPointer::participant_pointer)
                            .any(|(patched_id, _)| patched_id == *id))
            })
            .collect::<Vec<_>>();
        if ids.is_empty() {
            return;
        }
        let guests = after
            .occurrence_participants(sent)
            .unwrap_or_default()
            .into_vec()
            .into_iter()
            .filter_map(|(id, participant)| {
                let id = id.to_string().into_owned();
                ids.contains(&id.as_str()).then_some(IgnoredGuest {
                    recurrence_id: None,
                    id,
                    participant,
                })
            })
            .collect::<Vec<_>>();
        self.ignored.extend(guests);
    }

    fn set_ignored_date(&mut self, index: usize, recurrence_id: &EventKey<'x>) {
        for guest in self.ignored.iter_mut().skip(index) {
            guest.recurrence_id = Some(recurrence_id.clone());
        }
    }

    fn replaced_guests(&self, sent: Option<&EventMap<'x>>) -> Vec<ReplacedGuest<'x>> {
        let mut replaced = Vec::new();
        for (sent_id, new_id) in &self.renamed {
            replaced.extend(
                sent.into_iter()
                    .flat_map(Map::iter)
                    .filter(|(_, patch)| {
                        patch
                            .as_object()
                            .is_some_and(|patch| patch.own_participant(sent_id).is_some())
                    })
                    .map(|(recurrence_id, _)| ReplacedGuest {
                        recurrence_id: recurrence_id.clone(),
                        sent_id: sent_id.clone(),
                        new_id: new_id.clone(),
                    }),
            );
        }
        replaced
    }

    fn exclude_joined_guests(&self, full: &mut EventMap<'x>, before: Option<&EventMap<'x>>) {
        let participants_key = Key::Property(JSCalendarProperty::Participants);
        for (recurrence_id, full_patch) in full.iter_mut() {
            let Some(full_patch) = full_patch
                .as_object_mut()
                .filter(|patch| !patch.contains_key(&participants_key))
            else {
                continue;
            };
            let before_patch = before
                .and_then(|before| before.get(recurrence_id))
                .and_then(Value::as_object);
            for guest in &self.joined {
                if full_patch.has_hidden_guest(before_patch, guest) {
                    full_patch.insert(participant_key(guest.id.clone()), Value::Null);
                }
            }
        }
    }

    fn merge_whole_set(
        &mut self,
        full: &mut EventMap<'x>,
        before: Option<&EventMap<'x>>,
        after: &mut EventMap<'x>,
        base: &OccurrenceBase<'_, 'x>,
    ) -> Option<bool> {
        let participants_key = Key::Property(JSCalendarProperty::Participants);
        let after_participants = self.rename_participant_ids(
            after.occurrence_participants(base.sent)?,
            &self.own_ids(after, before),
        );
        let mut full_participants = full.occurrence_participants(base.full)?;
        let before_participants = match before {
            Some(before) => before.occurrence_participants(base.visible)?,
            None => base.visible.cloned().unwrap_or_default(),
        };
        let has_additions = self.merge_participants(
            &mut full_participants,
            Some(&before_participants),
            after_participants,
            ParticipantScope::Occurrence,
        );
        for patch in [&mut *full, after] {
            patch
                .as_mut_vec()
                .retain(|(key, _)| !key.is_participants_member());
        }
        full.insert(participants_key, Value::Object(full_participants));
        Some(has_additions)
    }

    fn merge_patch(
        &mut self,
        full: &mut EventMap<'x>,
        before: Option<&EventMap<'x>>,
        mut after: EventMap<'x>,
        base: &OccurrenceBase<'_, 'x>,
    ) -> Result<bool, InvalidParticipantPatch> {
        after.resolve_overlapping_entries(base.sent);
        self.keep_ignored_entries(&mut after, before, base.sent);
        let has_whole_set = [Some(&*full), before, Some(&after)]
            .into_iter()
            .flatten()
            .any(|patch| patch.contains_key(&Key::Property(JSCalendarProperty::Participants)));
        let ical_key = Key::Property(JSCalendarProperty::ICalendar);
        let is_same_ical = before
            .and_then(|before| before.get(&ical_key))
            .same_ical_value(&after.get(&ical_key));
        let mut has_additions = false;
        self.keep_entries_of_ignored_guests(&after, before, has_whole_set, base.sent);
        if has_whole_set {
            has_additions = self
                .merge_whole_set(full, before, &mut after, base)
                .ok_or(InvalidParticipantPatch)?;
        } else {
            after = self.rename_patch_keys(after, before);
            after.resolve_added_participants(full, before, base.visible);
        }
        if let Some(before) = before {
            for key in before.keys().filter(|key| {
                !after.contains_key(key)
                    && !(has_whole_set && key.is_participants_member())
                    && !(is_same_ical && **key == ical_key)
            }) {
                if !full.has_hidden_entry(Some(before), key) {
                    full.take_member(key);
                }
            }
        }
        let (additions, changes): (Vec<_>, Vec<_>) =
            after.into_vec().into_iter().partition(|(key, value)| {
                value.as_object().is_some()
                    && !before.is_some_and(|before| before.contains_key(key))
                    && key
                        .participant_pointer()
                        .is_some_and(|(id, rest)| rest.is_empty() && !base.is_visible(&id))
            });
        for (key, value) in changes.into_iter().chain(additions) {
            let before_value = before.and_then(|before| before.get(&key));
            if before_value.is_some_and(|before_value| before_value.same_value(&value))
                || (is_same_ical && key == ical_key)
            {
                continue;
            }
            let is_hidden_entry = full.has_hidden_entry(before, &key);
            if value.is_null()
                && before_value.is_none()
                && let Some((id, [])) = key.participant_pointer()
                && (is_hidden_entry || !base.is_visible(&id))
            {
                continue;
            }
            let added_id = (is_hidden_entry || before_value.is_none())
                .then(|| key.participant_pointer())
                .flatten()
                .filter(|(_, pointer)| pointer.is_empty() && value.as_object().is_some())
                .map(|(id, _)| id.into_owned())
                .filter(|id| is_hidden_entry || !base.is_visible(id));
            match added_id {
                Some(id) => {
                    has_additions = true;
                    if let Some((id, value)) = self.admit(
                        Key::Owned(id),
                        value,
                        ParticipantScope::Occurrence,
                        &OccurrencePlace {
                            full: &*full,
                            visible: before,
                            base,
                        },
                    ) {
                        let id = match id {
                            Key::Owned(id) => id,
                            id => id.to_string().into_owned(),
                        };
                        full.remove_participant_patches(&id);
                        full.insert(participant_key(id), value);
                    }
                }
                None if is_hidden_entry => {}
                None => match (before_value, full.get_mut(&key)) {
                    (Some(before_value), Some(full_value)) => {
                        full_value.merge_object(before_value, value)
                    }
                    _ => {
                        if let Some((id, [])) = key.participant_pointer() {
                            let id = id.into_owned();
                            full.remove_participant_patches(&id);
                        }
                        full.insert(key, value);
                    }
                },
            }
        }
        Ok(has_additions)
    }
}

impl<'x> IgnoredGuests<'x> {
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn insert_into(self, event: &mut EventValue<'x>) {
        let participants_key = Key::Property(JSCalendarProperty::Participants);
        let Some(event) = event.as_object_mut() else {
            return;
        };
        for guest in self.0 {
            let is_series = guest.recurrence_id.is_none();
            let place = match guest.recurrence_id {
                Some(recurrence_id) => event
                    .insert_or_get_mut(
                        Key::Property(JSCalendarProperty::RecurrenceOverrides),
                        Value::Object(Map::new()),
                    )
                    .as_object_mut()
                    .and_then(|overrides| {
                        overrides
                            .insert_or_get_mut(recurrence_id, Value::Object(Map::new()))
                            .as_object_mut()
                    }),
                None => Some(&mut *event),
            };
            let Some(place) = place else {
                continue;
            };
            if guest.participant.is_null()
                && (place.contains_key(&participants_key)
                    || place.own_participant(&guest.id).is_some())
            {
                continue;
            }
            if is_series || place.contains_key(&participants_key) {
                if let Some(participants) = place
                    .insert_or_get_mut(participants_key.clone(), Value::Object(Map::new()))
                    .as_object_mut()
                {
                    participants.insert_unchecked(Key::Owned(guest.id), guest.participant);
                }
            } else {
                place.insert_unchecked(participant_key(guest.id), guest.participant);
            }
        }
    }
}

trait OverrideGuests<'x> {
    fn overrides<'a>(&'a self) -> impl Iterator<Item = &'a EventMap<'x>>
    where
        'x: 'a;

    fn has_participant_patches(&self) -> bool;

    fn for_each_guest(&self, visit: impl FnMut(&str, &EventValue<'x>));
}

impl<'x> OverrideGuests<'x> for EventMap<'x> {
    fn overrides<'a>(&'a self) -> impl Iterator<Item = &'a EventMap<'x>>
    where
        'x: 'a,
    {
        self.get(&Key::Property(JSCalendarProperty::RecurrenceOverrides))
            .and_then(Value::as_object)
            .into_iter()
            .flat_map(Map::values)
            .filter_map(Value::as_object)
    }

    fn has_participant_patches(&self) -> bool {
        self.overrides()
            .flat_map(Map::keys)
            .any(|key| key.participant_pointer().is_some())
    }

    fn for_each_guest(&self, mut visit: impl FnMut(&str, &EventValue<'x>)) {
        for (key, value) in self.overrides().flat_map(Map::iter) {
            if *key == Key::Property(JSCalendarProperty::Participants) {
                for (id, participant) in value.as_object().into_iter().flat_map(Map::iter) {
                    visit(&id.to_string(), participant);
                }
            } else if let Some((id, [])) = key.participant_pointer() {
                visit(&id, value);
            }
        }
    }
}

trait MemberOrder<'x> {
    fn take_member(&mut self, key: &EventKey<'_>) -> Option<EventValue<'x>>;

    fn move_to_end(&mut self, key: &EventKey<'_>);
}

impl<'x> MemberOrder<'x> for EventMap<'x> {
    fn take_member(&mut self, key: &EventKey<'_>) -> Option<EventValue<'x>> {
        self.position(key)
            .map(|position| self.as_mut_vec().remove(position).1)
    }

    fn move_to_end(&mut self, key: &EventKey<'_>) {
        if let Some(position) = self.position(key) {
            let member = self.as_mut_vec().remove(position);
            self.as_mut_vec().push(member);
        }
    }
}

trait DateParticipants<'x> {
    fn match_visible_sets(&mut self, visible: Option<&EventMap<'x>>, series: Option<&EventMap<'x>>);

    fn set_date_participants(&mut self, participants: EventMap<'x>, series: Option<&EventMap<'x>>);
}

impl<'x> DateParticipants<'x> for EventMap<'x> {
    fn match_visible_sets(
        &mut self,
        visible: Option<&EventMap<'x>>,
        series: Option<&EventMap<'x>>,
    ) {
        let participants_key = Key::Property(JSCalendarProperty::Participants);
        let mut visible = visible.into_iter().flat_map(Map::iter).peekable();
        for (recurrence_id, patch) in self.iter_mut() {
            let has_visible_set = visible
                .next_if(|(visible_id, _)| *visible_id == &*recurrence_id)
                .and_then(|(_, patch)| patch.as_object())
                .is_some_and(|patch| patch.contains_key(&participants_key));
            if let Some(patch) = patch
                .as_object_mut()
                .filter(|patch| patch.contains_key(&participants_key) != has_visible_set)
                && let Some(participants) = patch.occurrence_participants(series)
            {
                patch
                    .as_mut_vec()
                    .retain(|(key, _)| !key.is_participants_member());
                if has_visible_set {
                    patch.insert_unchecked(participants_key.clone(), Value::Object(participants));
                } else {
                    patch.set_date_participants(participants, series);
                }
            }
        }
    }

    fn set_date_participants(&mut self, participants: EventMap<'x>, series: Option<&EventMap<'x>>) {
        for id in series
            .into_iter()
            .flat_map(Map::keys)
            .filter(|id| !participants.contains_key(id))
        {
            self.insert_unchecked(participant_key(id.to_string().into_owned()), Value::Null);
        }
        for (id, participant) in participants.into_vec() {
            if !series
                .and_then(|series| series.get(&id))
                .is_some_and(|known| known.same_value(&participant))
            {
                self.insert_unchecked(participant_key(id.to_string().into_owned()), participant);
            }
        }
    }
}

trait GuestExclusion<'x> {
    fn exclude_replaced_guests(
        &mut self,
        guests: &[ReplacedGuest<'x>],
        own_ids: &[KnownGuest],
    ) -> bool;
}

impl<'x> GuestExclusion<'x> for EventMap<'x> {
    fn exclude_replaced_guests(
        &mut self,
        guests: &[ReplacedGuest<'x>],
        own_ids: &[KnownGuest],
    ) -> bool {
        let participants_key = Key::Property(JSCalendarProperty::Participants);
        let mut has_own_changes = false;
        for guest in guests {
            if let Some(new_id) = &guest.new_id
                && let Some(patch) = self
                    .get_mut(&guest.recurrence_id)
                    .and_then(Value::as_object_mut)
                && !patch.contains_key(&participants_key)
                && patch.own_participant(new_id).is_none()
            {
                patch.insert(participant_key(new_id.clone()), Value::Null);
                has_own_changes |= own_ids.iter().any(|own| own.id == *new_id);
            }
        }
        has_own_changes
    }
}

trait ParticipantPatches {
    fn has_own_participant(&self, id: &str) -> bool;

    fn own_address(&self, id: &str) -> Option<String>;

    fn has_guest_address(&self, series: Option<&Self>, address: &str) -> bool;

    fn has_entry(&self, id: &str) -> bool;

    fn has_hidden_entry(&self, visible: Option<&Self>, key: &EventKey<'_>) -> bool;

    fn has_hidden_guest(&self, visible: Option<&Self>, guest: &KnownGuest) -> bool;

    fn has_invalid_participants(&self, before: Option<&Self>, series: Option<&Self>) -> bool;

    fn resolve_added_participants(
        &mut self,
        full: &Self,
        before: Option<&Self>,
        series: Option<&Self>,
    );

    fn resolve_overlapping_entries(&mut self, series: Option<&Self>);

    fn remove_participant_patches(&mut self, id: &str);

    fn retain_own_participants(&mut self, series: Option<&Self>) -> bool;

    fn shows_own_participants(&self, series: Option<&Self>, identities: &CalendarAddresses)
    -> bool;
}

impl ParticipantPatches for EventMap<'_> {
    fn has_own_participant(&self, id: &str) -> bool {
        self.iter().any(|(key, value)| match key {
            Key::Property(JSCalendarProperty::Participants) => value
                .as_object()
                .is_some_and(|participants| participants.keys().any(|key| key.to_string() == id)),
            key => key
                .participant_pointer()
                .is_some_and(|(own_id, rest)| rest.is_empty() && own_id == id),
        })
    }

    fn own_address(&self, id: &str) -> Option<String> {
        self.own_participant(id)
            .or_else(|| {
                self.get(&Key::Property(JSCalendarProperty::Participants))?
                    .as_object()?
                    .get(&Key::Borrowed(id))
            })?
            .calendar_address()
            .map(|address| CalendarAddresses::normalize(&address).into_owned())
    }

    fn has_guest_address(&self, series: Option<&Self>, address: &str) -> bool {
        self.iter().any(|(key, participant)| {
            matches!(key.participant_pointer(), Some((_, []))) && participant.has_address(address)
        }) || series.is_some_and(|series| {
            series.iter().any(|(id, participant)| {
                participant.has_address(address) && self.own_participant(&id.to_string()).is_none()
            })
        })
    }

    fn has_entry(&self, id: &str) -> bool {
        self.own_participant(id)
            .is_some_and(|participant| participant.as_object().is_some())
    }

    fn has_hidden_entry(&self, visible: Option<&Self>, key: &EventKey<'_>) -> bool {
        let Some((id, _)) = key.participant_pointer() else {
            return false;
        };
        self.has_entry(&id) && !visible.is_some_and(|visible| visible.has_entry(&id))
    }

    fn has_hidden_guest(&self, visible: Option<&Self>, guest: &KnownGuest) -> bool {
        self.own_participant(&guest.id).is_none()
            && self.iter().any(|(key, participant)| {
                matches!(key.participant_pointer(), Some((_, [])))
                    && participant.has_address(&guest.address)
                    && self.has_hidden_entry(visible, key)
            })
    }

    fn has_invalid_participants(&self, before: Option<&Self>, series: Option<&Self>) -> bool {
        self.iter()
            .filter(|(recurrence_id, patch)| {
                before
                    .and_then(|before| before.get(recurrence_id))
                    .is_none_or(|before_patch| !before_patch.same_value(patch))
            })
            .filter_map(|(_, patch)| patch.as_object())
            .any(|patch| {
                let mut has_members = false;
                for (key, value) in patch.iter() {
                    match key.participant_pointer() {
                        Some((_, [])) if !value.is_null() && value.as_object().is_none() => {
                            return true;
                        }
                        Some((_, [_, ..])) => has_members = true,
                        _ => {}
                    }
                }
                has_members && patch.occurrence_participants(series).is_none()
            })
    }

    fn resolve_added_participants(
        &mut self,
        full: &Self,
        before: Option<&Self>,
        series: Option<&Self>,
    ) {
        let is_visible = |id: &str| {
            before.is_some_and(|before| before.has_entry(id))
                || series.is_some_and(|series| series.has_id(id))
        };
        let ids = self
            .keys()
            .filter_map(|key| Some((key, key.participant_pointer()?)))
            .filter(|(key, (id, pointer))| {
                !pointer.is_empty() && (full.has_hidden_entry(before, key) || !is_visible(id))
            })
            .map(|(_, (id, _))| id.into_owned())
            .collect::<Vec<_>>();
        if ids.is_empty() {
            return;
        }
        let participants = self.occurrence_participants(series).unwrap_or_default();
        self.as_mut_vec().retain(|(key, _)| {
            key.participant_pointer()
                .is_none_or(|(id, _)| !ids.iter().any(|hidden_id| *hidden_id == id))
        });
        for (id, participant) in participants.into_vec() {
            let id = id.to_string().into_owned();
            if ids.contains(&id) {
                self.insert(participant_key(id), participant);
            }
        }
    }

    fn resolve_overlapping_entries(&mut self, series: Option<&Self>) {
        if self.contains_key(&Key::Property(JSCalendarProperty::Participants)) {
            return;
        }
        let entry_ids = self.participant_entry_ids();
        let mut ids = self
            .keys()
            .filter_map(ParticipantPointer::participant_pointer)
            .filter(|(id, pointer)| !pointer.is_empty() && entry_ids.contains(id))
            .map(|(id, _)| id.into_owned())
            .collect::<AHashSet<_>>();
        if ids.is_empty() {
            return;
        }
        let participants = self.occurrence_participants(series).unwrap_or_default();
        self.as_mut_vec().retain(|(key, _)| {
            key.participant_pointer()
                .is_none_or(|(id, _)| !ids.contains(id.as_ref()))
        });
        for (id, participant) in participants.into_vec() {
            if let Some(id) = ids.take(id.to_string().as_ref()) {
                self.insert_unchecked(participant_key(id), participant);
            }
        }
        for id in ids {
            self.insert_unchecked(participant_key(id), Value::Null);
        }
    }

    fn remove_participant_patches(&mut self, id: &str) {
        self.as_mut_vec().retain(|(key, _)| {
            key.participant_pointer()
                .is_none_or(|(patch_id, pointer)| pointer.is_empty() || patch_id != id)
        });
    }

    fn retain_own_participants(&mut self, series: Option<&Self>) -> bool {
        let participants_key = Key::Property(JSCalendarProperty::Participants);
        let Some(participants) = self.get(&participants_key).and_then(Value::as_object) else {
            return false;
        };
        let has_own_participants = match series {
            Some(series) => !participants.same_value(series),
            None => !participants.is_empty(),
        };
        if !has_own_participants {
            self.take_member(&participants_key);
        }
        has_own_participants
    }

    fn shows_own_participants(
        &self,
        series: Option<&Self>,
        identities: &CalendarAddresses,
    ) -> bool {
        let participants_key = Key::Property(JSCalendarProperty::Participants);
        let [own, of_series] = [
            self.get(&participants_key).and_then(Value::as_object),
            series,
        ]
        .map(|participants| {
            let participants = participants.cloned().unwrap_or_default();
            let mut event = Value::Object(Map::from(vec![(
                participants_key.clone(),
                Value::Object(participants),
            )]));
            event.retain_visible_participants(identities);
            event
        });
        !own.same_value(&of_series)
    }
}

trait ParticipantPlace {
    fn has_id(&self, id: &str) -> bool;

    fn has_address(&self, address: &str) -> bool;

    fn had_address(&self, address: &str) -> bool;
}

struct ParticipantSet<'a, 'x> {
    full: &'a EventMap<'x>,
    visible: Option<&'a EventMap<'x>>,
}

struct OccurrencePlace<'a, 'x> {
    full: &'a EventMap<'x>,
    visible: Option<&'a EventMap<'x>>,
    base: &'a OccurrenceBase<'a, 'x>,
}

impl ParticipantPlace for ParticipantSet<'_, '_> {
    fn has_id(&self, id: &str) -> bool {
        self.full.has_id(id)
    }

    fn has_address(&self, address: &str) -> bool {
        self.full.has_address(address)
    }

    fn had_address(&self, address: &str) -> bool {
        self.visible
            .is_some_and(|visible| visible.has_address(address))
    }
}

impl OccurrencePlace<'_, '_> {
    fn is_visibly_removed(&self, id: &str) -> bool {
        self.full.own_participant(id).is_some_and(Value::is_null)
            && (self.base.is_visible(id)
                || self
                    .visible
                    .and_then(|visible| visible.own_participant(id))
                    .is_some_and(Value::is_null))
    }
}

impl ParticipantPlace for OccurrencePlace<'_, '_> {
    fn has_id(&self, id: &str) -> bool {
        self.full.has_entry(id)
            || (self.base.full.is_some_and(|series| series.has_id(id))
                && !self.is_visibly_removed(id))
    }

    fn has_address(&self, address: &str) -> bool {
        self.full.has_guest_address(self.base.full, address)
    }

    fn had_address(&self, address: &str) -> bool {
        match self.visible {
            Some(visible) => visible.has_guest_address(self.base.visible, address),
            None => self
                .base
                .visible
                .is_some_and(|series| series.has_address(address)),
        }
    }
}

trait HasId {
    fn has_id(&self, id: &str) -> bool;
}

impl HasId for EventMap<'_> {
    fn has_id(&self, id: &str) -> bool {
        self.keys().any(|key| key.to_string() == id)
    }
}

trait HasAddress {
    fn has_address(&self, address: &str) -> bool;
}

impl HasAddress for EventValue<'_> {
    fn has_address(&self, address: &str) -> bool {
        self.calendar_address()
            .is_some_and(|own_address| CalendarAddresses::normalize(&own_address) == address)
    }
}

impl HasAddress for EventMap<'_> {
    fn has_address(&self, address: &str) -> bool {
        self.values()
            .any(|participant| participant.has_address(address))
    }
}

trait ThreeWayMerge<'x> {
    fn merge_object(&mut self, before: &EventValue<'x>, after: EventValue<'x>);
}

impl<'x> ThreeWayMerge<'x> for EventValue<'x> {
    fn merge_object(&mut self, before: &EventValue<'x>, after: EventValue<'x>) {
        let after = match (self.as_object_mut(), before.as_object(), after) {
            (Some(full), Some(before), Value::Object(after)) => {
                for key in before.keys().filter(|key| !after.contains_key(key)) {
                    full.take_member(key);
                }
                for (key, value) in after.into_vec() {
                    match before.get(&key) {
                        Some(before_value) if before_value.same_value(&value) => {}
                        Some(before_value) => match full.get_mut(&key) {
                            Some(full_value) => full_value.merge_object(before_value, value),
                            None => {
                                full.insert(key, value);
                            }
                        },
                        None => {
                            full.insert(key, value);
                        }
                    }
                }
                return;
            }
            (_, _, after) => after,
        };
        *self = after;
    }
}

fn participant_key(id: String) -> EventKey<'static> {
    Key::Property(JSCalendarProperty::Pointer(JsonPointer::new(vec![
        JsonPointerItem::Key(Key::Property(JSCalendarProperty::Participants)),
        JsonPointerItem::Key(Key::Owned(id)),
    ])))
}

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../../stalwart-tests/unit/groupware/src/calendar/hidden/tests.rs"]
mod tests;
