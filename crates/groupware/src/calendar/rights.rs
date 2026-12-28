/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::{
    CalendarEventContent, EVENT_DRAFT, EVENT_HIDE_ATTENDEES, EVENT_INVITE_OTHERS,
    EVENT_INVITE_SELF,
    identity::{CalendarAddresses, EventOwnership},
    jsprop::PointerSegment,
    participants::{ParticipantObject, ParticipantPointer},
};
use ahash::{AHashMap, AHashSet};
use calcard::{
    common::{export::ImportError, timezone::Tz},
    icalendar::{ICalendar, ICalendarPeriod, ICalendarProperty, ICalendarValue},
    jscalendar::{
        JSCalendar, JSCalendarProperty, JSCalendarType, JSCalendarValue, import::ImportOptions,
        uuid5,
    },
};
use common::{GroupwareResources, Server, auth::AccessToken};
use jmap_tools::{JsonPointerHandler, JsonPointerItem, Key, Map, Value};
use std::{borrow::Cow, cell::OnceCell, mem, ptr, str::FromStr};
use store::{
    ValueKey,
    write::{Archive, ArchiveBytes, serialize::rkyv_deserialize},
};
use trc::AddContext;
use types::{acl::Acl, blob::BlobId, collection::Collection, field::CalendarEventField, id::Id};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EventRightsError {
    ModifyEvent,
    ModifyPersonalProperties,
    Reply,
    InviteSelf,
    InviteOthers,
}

impl EventRightsError {
    pub fn description(self) -> &'static str {
        match self {
            EventRightsError::ModifyEvent => "You are not allowed to modify this event.",
            EventRightsError::ModifyPersonalProperties => {
                "You are not allowed to modify personal properties of this event."
            }
            EventRightsError::Reply => "You are not allowed to reply to this event.",
            EventRightsError::InviteSelf => "You are not allowed to add yourself to this event.",
            EventRightsError::InviteOthers => "You are not allowed to invite others to this event.",
        }
    }
}

type EventKey<'x> = Key<'x, JSCalendarProperty<Id>>;
type EventMap<'x> = Map<'x, JSCalendarProperty<Id>, JSCalendarValue<Id, BlobId>>;
type EventValue<'x> = Value<'x, JSCalendarProperty<Id>, JSCalendarValue<Id, BlobId>>;
type MemberChange<'a, 'x> = (
    &'a EventKey<'x>,
    Option<&'a EventValue<'x>>,
    Option<&'a EventValue<'x>>,
);

const MAX_COMPARED_SIZE: usize = 32 * 1024 * 1024;
const MEMBER_SCAN_LIMIT: usize = 16;
pub(crate) const SHARED_EVENT_FLAGS: u16 =
    EVENT_DRAFT | EVENT_INVITE_SELF | EVENT_INVITE_OTHERS | EVENT_HIDE_ATTENDEES;
const VENDOR_PROPERTY_PREFIX: &str = "x-";
const PROBE_ID: &str = "invited";
const EMPTY_ADDRESS: &str = "mailto:";
const PARTICIPANT_COMPONENT: &str = "participant";
const CONVERTED_ADDRESS: &str = "calendarAddress";
const COMPONENT_ADDRESS: &str = "calendar-address";
const TEXT_VALUE_TYPE: &str = "text";
const ATTENDEE_PROPERTY: &str = "attendee";
const CONVERTED_GUEST_PREFIX: &str = "participants/";
const CONVERTED_GUEST_SUFFIX: &str = "/calendarAddress";

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct EventAcl {
    write_all: bool,
    write_own: bool,
    write_own_items: bool,
    update_private: bool,
    rsvp: bool,
}

impl EventAcl {
    pub fn for_calendars(
        cache: &GroupwareResources,
        access_token: &AccessToken,
        calendar_ids: impl IntoIterator<Item = u32>,
    ) -> Self {
        let mut acl: Option<EventAcl> = None;
        for calendar_id in calendar_ids {
            let calendar = EventAcl::for_calendar(cache, access_token, calendar_id);
            acl = Some(match acl {
                Some(acl) => EventAcl {
                    write_all: acl.write_all && calendar.write_all,
                    write_own: acl.write_own && calendar.write_own,
                    write_own_items: acl.write_own_items && calendar.write_own_items,
                    update_private: acl.update_private && calendar.update_private,
                    rsvp: acl.rsvp && calendar.rsvp,
                },
                None => calendar,
            });
        }
        acl.unwrap_or_default()
    }

    pub fn for_calendar(
        cache: &GroupwareResources,
        access_token: &AccessToken,
        calendar_id: u32,
    ) -> Self {
        let grants = cache.container_acl(access_token, calendar_id);
        let write_all = grants.contains(Acl::ModifyItems);
        let write_own_items = grants.contains(Acl::ModifyItemsOwn);
        EventAcl {
            write_all,
            write_own: write_all || write_own_items,
            write_own_items,
            update_private: write_all || grants.contains(Acl::ModifyPrivateProperties),
            rsvp: write_all || grants.contains(Acl::ModifyRSVP),
        }
    }

    pub fn has_any_write(&self) -> bool {
        self.write_all || self.write_own || self.update_private || self.rsvp
    }

    pub fn may_manage_own_items(&self) -> bool {
        self.write_own_items
    }

    pub fn may_write(&self, ownership: EventOwnership) -> bool {
        self.write_all || (self.write_own && ownership.may_write_own())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum GuestList {
    Shown,
    Imported,
    Hidden,
    Restricted,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct EventChanges {
    flags: u8,
}

impl EventChanges {
    const PER_USER: u8 = 1;
    const RSVP: u8 = 1 << 1;
    const INVITE_SELF: u8 = 1 << 2;
    const INVITE_OTHERS: u8 = 1 << 3;
    const INVITE_OTHERS_UNLISTED: u8 = 1 << 4;
    const OTHER: u8 = 1 << 5;
    const VENDOR: u8 = 1 << 6;

    pub fn between_calendars(
        before: ICalendar,
        after: ICalendar,
        event_flags: u16,
        identities: &CalendarAddresses,
    ) -> Result<Self, ImportError> {
        let options = ImportOptions::new().for_comparison(MAX_COMPARED_SIZE);
        let guest_list = if event_flags & EVENT_HIDE_ATTENDEES != 0 {
            GuestList::Hidden
        } else {
            GuestList::Imported
        };
        Ok(EventChanges::default().classify(
            &before.into_jscalendar_with(options)?,
            &after.into_jscalendar_with(options)?,
            identities,
            guest_list,
        ))
    }

    pub fn from_restricted_view(
        view: ICalendar,
        after: ICalendar,
        identities: &CalendarAddresses,
    ) -> Result<Self, ImportError> {
        let options = ImportOptions::new().for_comparison(MAX_COMPARED_SIZE);
        let view = view.into_jscalendar_with(options)?;
        let after = after.into_jscalendar_with(options)?;
        Ok(EventChanges::default().classify(&view, &after, identities, GuestList::Restricted))
    }

    pub fn between<'x>(
        before: &JSCalendar<'x, Id, BlobId>,
        after: &JSCalendar<'x, Id, BlobId>,
        before_flags: u16,
        after_flags: u16,
        identities: &CalendarAddresses,
    ) -> Self {
        let mut changes = EventChanges::default();
        if (before_flags ^ after_flags) & SHARED_EVENT_FLAGS != 0 {
            changes.insert(EventChanges::OTHER);
        }
        let guest_list = if (before_flags | after_flags) & EVENT_HIDE_ATTENDEES != 0 {
            GuestList::Hidden
        } else {
            GuestList::Shown
        };
        changes.classify(before, after, identities, guest_list)
    }

    fn classify<'x>(
        mut self,
        before: &JSCalendar<'x, Id, BlobId>,
        after: &JSCalendar<'x, Id, BlobId>,
        identities: &CalendarAddresses,
        guest_list: GuestList,
    ) -> Self {
        match (before.0.as_object(), after.0.as_object()) {
            (Some(before), Some(after)) => {
                self.classify_group(before, after, identities, guest_list)
            }
            _ if !before.0.same_value(&after.0) => self.insert(EventChanges::OTHER),
            _ => {}
        }
        self
    }

    pub fn from_per_user_patch(patch: &EventValue<'_>) -> Option<Self> {
        let patch = patch.as_object()?;
        patch
            .keys()
            .all(EventChanges::is_per_user_key)
            .then(|| EventChanges {
                flags: if patch.is_empty() {
                    0
                } else {
                    EventChanges::PER_USER
                },
            })
    }

    fn is_per_user_key(key: &EventKey<'_>) -> bool {
        match key {
            Key::Property(JSCalendarProperty::Pointer(pointer)) => match pointer.as_slice() {
                [JsonPointerItem::Key(Key::Property(property)), ..] if property.is_per_user() => {
                    true
                }
                [
                    JsonPointerItem::Key(Key::Property(JSCalendarProperty::RecurrenceOverrides)),
                    _,
                    JsonPointerItem::Key(Key::Property(JSCalendarProperty::Pointer(pointer))),
                ] => matches!(
                    pointer.first(),
                    Some(JsonPointerItem::Key(Key::Property(property))) if property.is_per_user()
                ),
                [
                    JsonPointerItem::Key(Key::Property(JSCalendarProperty::RecurrenceOverrides)),
                    _,
                    JsonPointerItem::Key(Key::Property(property)),
                    ..,
                ] => property.is_per_user(),
                _ => false,
            },
            Key::Property(property) => property.is_per_user(),
            _ => false,
        }
    }

    pub fn is_per_user_only(&self) -> bool {
        self.flags & !EventChanges::PER_USER == 0
    }

    pub fn only_adds_participants(&self) -> bool {
        const ADDITIONS: u8 = EventChanges::INVITE_SELF
            | EventChanges::INVITE_OTHERS
            | EventChanges::INVITE_OTHERS_UNLISTED;

        self.contains(ADDITIONS) && !self.contains(EventChanges::RSVP | EventChanges::OTHER)
    }

    pub fn invites_others(&self) -> bool {
        self.contains(EventChanges::INVITE_OTHERS | EventChanges::INVITE_OTHERS_UNLISTED)
    }

    pub fn classify_recurrence_sets(&mut self, before: &ICalendar, after: &ICalendar) {
        if !self.contains(EventChanges::OTHER)
            && RecurrenceSet::new(before) != RecurrenceSet::new(after)
        {
            self.insert(EventChanges::OTHER);
        }
    }

    pub fn classify_ownership(&mut self, before: EventOwnership, after: &ICalendar) {
        if !self.contains(EventChanges::OTHER)
            && before.has_owner()
                != CalendarAddresses::default()
                    .event_ownership(after)
                    .has_owner()
        {
            self.insert(EventChanges::OTHER);
        }
    }

    pub fn insert_per_user(&mut self) {
        self.insert(EventChanges::PER_USER);
    }

    pub fn is_empty(&self) -> bool {
        self.flags == 0
    }

    pub fn assert_allowed(
        &self,
        acl: &EventAcl,
        ownership: EventOwnership,
        event_flags: u16,
    ) -> Result<(), EventRightsError> {
        if acl.may_write(ownership) {
            return Ok(());
        }

        let denied = if self.is_empty() {
            (!acl.has_any_write()).then_some(EventRightsError::ModifyEvent)
        } else if self.flags & !EventChanges::VENDOR == 0 {
            (!(acl.update_private || acl.rsvp)).then_some(EventRightsError::ModifyEvent)
        } else if self.contains(EventChanges::OTHER) {
            Some(EventRightsError::ModifyEvent)
        } else if self.contains(EventChanges::PER_USER) && !acl.update_private {
            Some(EventRightsError::ModifyPersonalProperties)
        } else if self.contains(EventChanges::RSVP) && !acl.rsvp {
            Some(EventRightsError::Reply)
        } else if self.contains(EventChanges::INVITE_SELF)
            && !(acl.rsvp && event_flags & EVENT_INVITE_SELF != 0)
        {
            Some(EventRightsError::InviteSelf)
        } else if self.contains(EventChanges::INVITE_OTHERS_UNLISTED)
            || (self.contains(EventChanges::INVITE_OTHERS)
                && !(acl.rsvp && event_flags & EVENT_INVITE_OTHERS != 0))
        {
            Some(EventRightsError::InviteOthers)
        } else {
            None
        };

        denied.map_or(Ok(()), Err)
    }

    fn insert(&mut self, flag: u8) {
        self.flags |= flag;
    }

    fn contains(&self, flag: u8) -> bool {
        self.flags & flag != 0
    }

    fn classify_group<'x>(
        &mut self,
        before: &EventMap<'x>,
        after: &EventMap<'x>,
        identities: &CalendarAddresses,
        guest_list: GuestList,
    ) {
        for (key, before_value, after_value) in Some(before).changes_to(Some(after)) {
            match key {
                Key::Property(
                    JSCalendarProperty::Entries
                    | JSCalendarProperty::ProdId
                    | JSCalendarProperty::Created
                    | JSCalendarProperty::Updated,
                ) => {}
                Key::Property(JSCalendarProperty::ICalendar)
                    if before_value.same_ical_value(&after_value) =>
                {
                    self.insert(EventChanges::VENDOR)
                }
                _ => self.insert(EventChanges::OTHER),
            }
        }

        let (before_entries, after_entries) = (before.entries(), after.entries());
        if before_entries.is_empty() || after_entries.is_empty() {
            if before_entries.len() != after_entries.len() {
                self.insert(EventChanges::OTHER);
            }
            return;
        }

        let mut matched = vec![false; after_entries.len()];
        for before_entry in before_entries {
            match after_entries
                .iter()
                .zip(matched.iter_mut())
                .find(|(after_entry, is_matched)| {
                    !**is_matched && before_entry.is_same_instance(after_entry)
                }) {
                Some((after_entry, is_matched)) => {
                    *is_matched = true;
                    match (before_entry.as_object(), after_entry.as_object()) {
                        (Some(before_event), Some(after_event)) => {
                            self.classify_event(before_event, after_event, identities, guest_list)
                        }
                        _ if !before_entry.same_value(after_entry) => {
                            self.insert(EventChanges::OTHER)
                        }
                        _ => {}
                    }
                }
                None => self.insert(EventChanges::OTHER),
            }
        }
        if matched.contains(&false) {
            self.insert(EventChanges::OTHER);
        }
    }

    fn classify_event<'x>(
        &mut self,
        before: &EventMap<'x>,
        after: &EventMap<'x>,
        identities: &CalendarAddresses,
        guest_list: GuestList,
    ) {
        let before_participants = before.participants();
        let mut classifier = ChangeClassifier {
            before_participants: before_participants.map(MemberLookup::new),
            after_participants: after.participants().map(MemberLookup::new),
            before,
            after,
            guest_list,
            is_first_address: true,
            addresses: None,
            known_own_ids: match guest_list {
                GuestList::Shown | GuestList::Imported | GuestList::Hidden => None,
                GuestList::Restricted => Some(KnownOwnIds { before, ids: None }),
            },
            guests_of_dates: OnceCell::new(),
            identities,
            is_participant: before_participants.is_some_and(|participants| {
                participants
                    .values()
                    .any(|participant| participant.is_identity(identities))
            }),
            changes: EventChanges::default(),
        };
        for (key, before_value, after_value) in Some(before).changes_to(Some(after)) {
            classifier.classify_property(key, before_value, after_value);
        }
        self.flags |= classifier.changes.flags;
    }
}

pub trait StoredEventOwnership: Sync + Send {
    fn stored_event_ownership(
        &self,
        account_id: u32,
        document_id: u32,
        identities: &CalendarAddresses,
    ) -> impl Future<Output = trc::Result<EventOwnership>> + Send;
}

impl StoredEventOwnership for Server {
    async fn stored_event_ownership(
        &self,
        account_id: u32,
        document_id: u32,
        identities: &CalendarAddresses,
    ) -> trc::Result<EventOwnership> {
        let Some(archive) = self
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
            return Ok(EventOwnership::NotOwner);
        };

        archive
            .unarchive::<CalendarEventContent>()
            .and_then(|content| rkyv_deserialize::<_, ICalendar>(&content.data.event))
            .map(|event| identities.event_ownership(&event))
            .caused_by(trc::location!())
    }
}

#[derive(Clone, Copy)]
struct OccurrencePatches<'a, 'x> {
    before: &'a EventMap<'x>,
    after: &'a EventMap<'x>,
}

struct OccurrenceGuests<'a> {
    before: AHashSet<Cow<'a, str>>,
    after: AHashSet<Cow<'a, str>>,
}

struct ChangeClassifier<'a, 'x> {
    before_participants: Option<MemberLookup<'a, 'x>>,
    after_participants: Option<MemberLookup<'a, 'x>>,
    before: &'a EventMap<'x>,
    after: &'a EventMap<'x>,
    guest_list: GuestList,
    is_first_address: bool,
    addresses: Option<ParticipantAddresses<'a, 'x>>,
    known_own_ids: Option<KnownOwnIds<'a, 'x>>,
    guests_of_dates: OnceCell<AHashSet<Cow<'a, str>>>,
    identities: &'a CalendarAddresses,
    is_participant: bool,
    changes: EventChanges,
}

impl<'a, 'x> ChangeClassifier<'a, 'x> {
    fn classify_property(
        &mut self,
        key: &EventKey<'_>,
        before: Option<&EventValue<'x>>,
        after: Option<&EventValue<'x>>,
    ) {
        match key {
            Key::Property(property) if property.is_volatile() => {}
            Key::Property(JSCalendarProperty::ICalendar) => {
                self.classify_ical(None, before, after);
            }
            Key::Property(property) if property.is_per_user() => {
                self.changes.insert(EventChanges::PER_USER);
            }
            Key::Property(JSCalendarProperty::Participants) => {
                self.classify_participants(
                    None,
                    before.and_then(Value::as_object),
                    after.and_then(Value::as_object),
                );
            }
            Key::Property(JSCalendarProperty::RecurrenceOverrides) => {
                self.classify_overrides(
                    before.and_then(Value::as_object),
                    after.and_then(Value::as_object),
                );
            }
            _ => self.changes.insert(EventChanges::OTHER),
        }
    }

    fn classify_ical(
        &mut self,
        patches: Option<OccurrencePatches<'_, 'x>>,
        before: Option<&EventValue<'x>>,
        after: Option<&EventValue<'x>>,
    ) {
        let is_same = before.same_ical_value(&after)
            && !(self.guest_list == GuestList::Shown
                && patches.is_some()
                && before.is_none()
                && !self
                    .before
                    .get(&Key::Property(JSCalendarProperty::ICalendar))
                    .same_ical_value(&after));
        self.changes.insert(
            if is_same
                || (matches!(self.guest_list, GuestList::Shown | GuestList::Imported)
                    && self.adds_only_guest_parameters(patches, before, after))
            {
                EventChanges::VENDOR
            } else {
                EventChanges::OTHER
            },
        );
    }

    fn adds_only_guest_parameters(
        &self,
        patches: Option<OccurrencePatches<'_, 'x>>,
        before: Option<&EventValue<'x>>,
        after: Option<&EventValue<'x>>,
    ) -> bool {
        let ical_key = Key::Property(JSCalendarProperty::ICalendar);
        let (before, after) = match patches {
            Some(_) => (
                before.or_else(|| self.before.get(&ical_key)),
                after.or_else(|| self.after.get(&ical_key)),
            ),
            None => (before, after),
        };
        let empty = EventMap::new();
        let [Some(before), Some(after)] = [before, after].map(|value| {
            value
                .filter(|value| !value.is_null())
                .map_or(Some(&empty), Value::as_object)
        }) else {
            return false;
        };
        let has_one_list = after
            .keys()
            .filter(|key| matches!(key, Key::Property(JSCalendarProperty::ConvertedProperties)))
            .count()
            == 1;
        let guests = patches.map(|patches| OccurrenceGuests {
            before: patches.before.occurrence_guest_ids().collect(),
            after: patches.after.participant_entry_ids(),
        });
        before.same_ical_members(after, |before, after| {
            has_one_list && self.adds_only_new_guests(guests.as_ref(), before, after)
        })
    }

    fn adds_only_new_guests(
        &self,
        guests: Option<&OccurrenceGuests<'_>>,
        before: Option<&EventValue<'x>>,
        after: Option<&EventValue<'x>>,
    ) -> bool {
        let empty = EventMap::new();
        let (Some(before), Some(after)) = (
            before.map_or(Some(&empty), Value::as_object),
            after.and_then(Value::as_object),
        ) else {
            return false;
        };
        Some(before)
            .changes_to(Some(after))
            .all(|(key, before, after)| {
                before.is_none()
                    && after.is_some_and(PlainAttendee::is_plain_attendee)
                    && key
                        .converted_guest()
                        .is_some_and(|id| self.is_new_guest(guests, &id))
            })
    }

    fn is_new_guest(&self, guests: Option<&OccurrenceGuests<'_>>, id: &str) -> bool {
        let key = Key::Borrowed(id);
        match guests {
            Some(guests) => {
                !guests.before.contains(id)
                    && (self.joins_series(&key)
                        || (self.base_participant(&key).is_none() && guests.after.contains(id)))
            }
            None => self.joins_series(&key) && !self.guests_of_dates().contains(id),
        }
    }

    fn guests_of_dates(&self) -> &AHashSet<Cow<'a, str>> {
        self.guests_of_dates.get_or_init(|| {
            self.before
                .get(&Key::Property(JSCalendarProperty::RecurrenceOverrides))
                .and_then(Value::as_object)
                .into_iter()
                .flat_map(EventMap::values)
                .filter_map(Value::as_object)
                .flat_map(OverrideParticipants::occurrence_guest_ids)
                .collect()
        })
    }

    fn classify_participants(
        &mut self,
        occurrence: Option<&EventKey<'_>>,
        before: Option<&EventMap<'x>>,
        after: Option<&EventMap<'x>>,
    ) {
        for (id, before_participant, after_participant) in before.changes_to(after) {
            match (before_participant, after_participant) {
                (Some(before_participant), Some(after_participant)) => {
                    self.classify_participant_change(before_participant, after_participant)
                }
                (None, Some(after_participant)) => {
                    self.classify_new_participant(occurrence, id, after_participant)
                }
                _ => self.changes.insert(EventChanges::OTHER),
            }
        }
    }

    fn classify_participant_change(&mut self, before: &EventValue<'x>, after: &EventValue<'x>) {
        let changes_rsvp_only = match (before.as_object(), after.as_object()) {
            (Some(before_map), Some(after_map)) => Some(before_map)
                .changes_to(Some(after_map))
                .all(|(key, _, _)| matches!(key, Key::Property(property) if property.is_rsvp())),
            _ => false,
        };

        if changes_rsvp_only && before.is_identity(self.identities) {
            self.changes.insert(EventChanges::RSVP);
        } else {
            self.changes.insert(EventChanges::OTHER);
        }
    }

    fn classify_new_participant(
        &mut self,
        occurrence: Option<&EventKey<'_>>,
        key: &EventKey<'_>,
        participant: &EventValue<'x>,
    ) {
        let id = key.to_string();
        let change = if !participant.is_plain_invitation()
            || id.chars().any(char::is_control)
            || (occurrence.is_some() && self.is_removed_guest(key, participant))
            || self.has_address_of_another(occurrence, &id, participant)
        {
            EventChanges::OTHER
        } else if participant.is_identity(self.identities) {
            if self
                .known_own_ids
                .as_mut()
                .is_none_or(|known| known.contains(&id, participant, self.identities))
            {
                EventChanges::INVITE_SELF
            } else {
                EventChanges::OTHER
            }
        } else if self.is_participant {
            EventChanges::INVITE_OTHERS
        } else {
            EventChanges::INVITE_OTHERS_UNLISTED
        };
        self.changes.insert(change);
    }

    fn is_removed_guest(&self, id: &EventKey<'_>, participant: &EventValue<'x>) -> bool {
        self.before_participants
            .as_ref()
            .and_then(|participants| participants.get(id))
            .is_some_and(|series_participant| {
                !(series_participant.is_identity(self.identities)
                    && participant.is_identity(self.identities))
            })
    }

    fn has_address_of_another(
        &mut self,
        occurrence: Option<&EventKey<'_>>,
        id: &str,
        participant: &EventValue<'x>,
    ) -> bool {
        let Some(address) = participant.calendar_address() else {
            return false;
        };
        let address = CalendarAddresses::normalize(&address);
        if address.is_empty_address() {
            false
        } else if mem::take(&mut self.is_first_address) {
            self.after
                .address_uses()
                .any(|address_use| address_use.is_by_another(&address, occurrence, id))
        } else {
            self.addresses
                .get_or_insert_with(|| ParticipantAddresses::new(self.after))
                .is_used_by_another(&address, occurrence, id)
        }
    }

    fn classify_overrides(&mut self, before: Option<&EventMap<'x>>, after: Option<&EventMap<'x>>) {
        let empty = EventMap::new();

        for (occurrence, before_value, after_value) in before.changes_to(after) {
            let (Some(before_patch), Some(after_patch)) = (
                before_value.map_or(Some(&empty), Value::as_object),
                after_value.map_or(Some(&empty), Value::as_object),
            ) else {
                self.changes.insert(EventChanges::OTHER);
                continue;
            };
            if (before_value.is_none() && after_patch.is_empty())
                || (after_value.is_none() && before_patch.is_empty())
            {
                self.changes.insert(EventChanges::OTHER);
                continue;
            }

            let has_overlap = after_patch.has_overlapping_participants();
            if has_overlap {
                self.classify_overlap(occurrence, before_patch, after_patch);
            }
            let is_set_compared = has_overlap
                && after_patch.contains_key(&Key::Property(JSCalendarProperty::Participants));
            for (entry_key, before_entry, after_entry) in
                Some(before_patch).changes_to(Some(after_patch))
            {
                if !is_set_compared || !entry_key.is_participants_member() {
                    self.classify_override_entry(
                        occurrence,
                        OccurrencePatches {
                            before: before_patch,
                            after: after_patch,
                        },
                        entry_key,
                        before_entry,
                        after_entry,
                    );
                }
            }
        }
    }

    fn classify_overlap(
        &mut self,
        occurrence: &EventKey<'_>,
        before: &EventMap<'x>,
        after: &EventMap<'x>,
    ) {
        let members = |participants: &Option<MemberLookup<'a, 'x>>| {
            participants
                .as_ref()
                .map(|participants| participants.members)
        };
        let (before_base, after_base) = (
            members(&self.before_participants),
            members(&self.after_participants),
        );
        match (
            before.occurrence_participants(before_base),
            after.occurrence_participants(after_base),
        ) {
            (Some(mut before), Some(after)) => {
                let known = MemberLookup::new(&before);
                let joined = after
                    .keys()
                    .filter(|id| known.get(id).is_none() && self.joins_series(id))
                    .filter_map(|id| Some((id.clone(), self.base_participant(id)?.clone())))
                    .collect::<Vec<_>>();
                before.as_mut_vec().extend(joined);
                self.classify_participants(Some(occurrence), Some(&before), Some(&after))
            }
            _ => self.changes.insert(EventChanges::OTHER),
        }
    }

    fn classify_override_entry(
        &mut self,
        occurrence: &EventKey<'_>,
        patches: OccurrencePatches<'_, 'x>,
        key: &EventKey<'_>,
        before: Option<&EventValue<'x>>,
        after: Option<&EventValue<'x>>,
    ) {
        match key {
            Key::Property(JSCalendarProperty::Pointer(pointer)) => self.classify_override_pointer(
                occurrence,
                patches.after,
                pointer.as_slice(),
                before,
                after,
            ),
            Key::Property(JSCalendarProperty::Participants) => {
                let base = self
                    .after_participants
                    .as_ref()
                    .map(|participants| participants.members);
                self.classify_participants(
                    Some(occurrence),
                    before.map_or(base, Value::as_object),
                    after.map_or(base, Value::as_object),
                );
            }
            Key::Property(JSCalendarProperty::ICalendar) => {
                self.classify_ical(Some(patches), before, after);
            }
            Key::Property(property) if property.is_volatile() => {}
            Key::Property(property) if property.is_per_user() => {
                self.changes.insert(EventChanges::PER_USER);
            }
            _ => self.changes.insert(EventChanges::OTHER),
        }
    }

    fn classify_override_pointer(
        &mut self,
        occurrence: &EventKey<'_>,
        patch: &EventMap<'x>,
        pointer: &[JsonPointerItem<JSCalendarProperty<Id>>],
        before: Option<&EventValue<'x>>,
        after: Option<&EventValue<'x>>,
    ) {
        match pointer {
            [JsonPointerItem::Key(Key::Property(property)), ..] if property.is_volatile() => {}
            [JsonPointerItem::Key(Key::Property(property)), ..] if property.is_per_user() => {
                self.changes.insert(EventChanges::PER_USER);
            }
            [
                JsonPointerItem::Key(Key::Property(JSCalendarProperty::Participants)),
                id,
            ] => {
                let Some(id) = id.as_member_key() else {
                    self.changes.insert(EventChanges::OTHER);
                    return;
                };
                let base = self
                    .base_participant(&id)
                    .filter(|_| !before.is_some_and(Value::is_null));
                match (before.filter(|value| value.as_object().is_some()), after) {
                    (before, Some(after)) if after.as_object().is_some() => match before.or(base) {
                        Some(before) => self.classify_participant_change(before, after),
                        None => self.classify_new_participant(Some(occurrence), &id, after),
                    },
                    (Some(before), None) => match base {
                        Some(base) => self.classify_participant_change(before, base),
                        None => self.changes.insert(EventChanges::OTHER),
                    },
                    (None, Some(Value::Null)) if before.is_none() && self.joins_series(&id) => {}
                    _ => self.changes.insert(EventChanges::OTHER),
                }
            }
            [
                JsonPointerItem::Key(Key::Property(JSCalendarProperty::Participants)),
                id,
                JsonPointerItem::Key(Key::Property(property)),
            ] if property.is_rsvp()
                && id.as_member_key().is_some_and(|id| {
                    self.base_participant(&id)
                        .is_some_and(|participant| participant.is_identity(self.identities))
                        && patch
                            .own_participant(&id.to_string())
                            .is_none_or(|participant| participant.is_identity(self.identities))
                }) =>
            {
                self.changes.insert(EventChanges::RSVP);
            }
            _ => self.changes.insert(EventChanges::OTHER),
        }
    }

    fn joins_series(&self, id: &EventKey<'_>) -> bool {
        let is_listed = |participants: &Option<MemberLookup<'a, 'x>>| {
            participants
                .as_ref()
                .is_some_and(|participants| participants.get(id).is_some())
        };
        is_listed(&self.after_participants) && !is_listed(&self.before_participants)
    }

    fn base_participant(&self, id: &EventKey<'_>) -> Option<&'a EventValue<'x>> {
        [&self.after_participants, &self.before_participants]
            .into_iter()
            .flatten()
            .find_map(|participants| participants.get(id))
    }
}

struct KnownOwnIds<'a, 'x> {
    before: &'a EventMap<'x>,
    ids: Option<AHashSet<Cow<'a, str>>>,
}

impl<'a, 'x> KnownOwnIds<'a, 'x> {
    fn contains(
        &mut self,
        id: &str,
        participant: &EventValue<'x>,
        identities: &CalendarAddresses,
    ) -> bool {
        participant
            .calendar_address()
            .is_some_and(|address| uuid5(address.as_ref()) == id)
            || self
                .ids
                .get_or_insert_with(|| {
                    self.before
                        .address_uses()
                        .filter(|address_use| identities.contains(&address_use.address))
                        .map(|address_use| address_use.id)
                        .collect()
                })
                .contains(id)
    }
}

#[derive(Default)]
enum AddressUser<'a> {
    #[default]
    Nobody,
    One(Cow<'a, str>),
    Several,
}

impl<'a> AddressUser<'a> {
    fn insert(&mut self, id: Cow<'a, str>) {
        match self {
            AddressUser::Nobody => *self = AddressUser::One(id),
            AddressUser::One(user) if *user != id => *self = AddressUser::Several,
            AddressUser::One(_) | AddressUser::Several => {}
        }
    }

    fn is_another(&self, id: &str) -> bool {
        match self {
            AddressUser::Nobody => false,
            AddressUser::One(user) => user != id,
            AddressUser::Several => true,
        }
    }
}

#[derive(Default)]
struct AddressUsers<'a, 'x> {
    series: AddressUser<'a>,
    any_occurrence: AddressUser<'a>,
    occurrences: AHashMap<&'a EventKey<'x>, AddressUser<'a>>,
}

struct ParticipantAddresses<'a, 'x>(AHashMap<String, AddressUsers<'a, 'x>>);

impl<'a, 'x> ParticipantAddresses<'a, 'x> {
    fn new(event: &'a EventMap<'x>) -> Self {
        let mut addresses = ParticipantAddresses(AHashMap::new());
        for address_use in event.address_uses() {
            addresses.insert(address_use);
        }
        addresses
    }

    fn insert(&mut self, address_use: AddressUse<'a, 'x>) {
        let AddressUse {
            occurrence,
            id,
            address,
        } = address_use;
        let address = CalendarAddresses::normalize(&address);
        let users = match self.0.get_mut(address.as_ref()) {
            Some(users) => users,
            None => self.0.entry(address.into_owned()).or_default(),
        };
        match occurrence {
            Some(occurrence) => {
                users.any_occurrence.insert(id.clone());
                users.occurrences.entry(occurrence).or_default().insert(id);
            }
            None => users.series.insert(id),
        }
    }

    fn is_used_by_another(
        &self,
        address: &str,
        occurrence: Option<&EventKey<'_>>,
        id: &str,
    ) -> bool {
        self.0.get(address).is_some_and(|users| {
            users.series.is_another(id)
                || match occurrence {
                    Some(occurrence) => users
                        .occurrences
                        .get(occurrence)
                        .is_some_and(|user| user.is_another(id)),
                    None => users.any_occurrence.is_another(id),
                }
        })
    }
}

struct AddressUse<'a, 'x> {
    occurrence: Option<&'a EventKey<'x>>,
    id: Cow<'a, str>,
    address: Cow<'a, str>,
}

impl AddressUse<'_, '_> {
    fn is_by_another(&self, address: &str, occurrence: Option<&EventKey<'_>>, id: &str) -> bool {
        self.id != id
            && (self.occurrence.is_none() || occurrence.is_none() || self.occurrence == occurrence)
            && CalendarAddresses::normalize(&self.address) == address
    }
}

trait AddressUses<'x> {
    fn address_uses<'a>(&'a self) -> impl Iterator<Item = AddressUse<'a, 'x>>
    where
        'x: 'a;
}

impl<'x> AddressUses<'x> for EventMap<'x> {
    fn address_uses<'a>(&'a self) -> impl Iterator<Item = AddressUse<'a, 'x>>
    where
        'x: 'a,
    {
        let listed = |occurrence: Option<&'a EventKey<'x>>, participants: Option<&'a Self>| {
            participants
                .into_iter()
                .flat_map(Map::iter)
                .filter_map(move |(id, participant)| {
                    Some(AddressUse {
                        occurrence,
                        id: id.to_string(),
                        address: participant.calendar_address()?,
                    })
                })
        };
        let patched =
            |occurrence: &'a EventKey<'x>, key: &'a EventKey<'x>, value: &'a EventValue<'x>| {
                let (id, pointer) = key.participant_pointer()?;
                let address = match pointer {
                    [] => value.calendar_address(),
                    [JsonPointerItem::Key(Key::Property(JSCalendarProperty::CalendarAddress))] => {
                        value.as_str()
                    }
                    _ => None,
                }?;
                Some(AddressUse {
                    occurrence: Some(occurrence),
                    id,
                    address,
                })
            };
        let overrides = self
            .get(&Key::Property(JSCalendarProperty::RecurrenceOverrides))
            .and_then(Value::as_object);

        listed(None, self.participants()).chain(
            overrides
                .into_iter()
                .flat_map(Map::iter)
                .filter_map(|(occurrence, patch)| Some((occurrence, patch.as_object()?)))
                .flat_map(move |(occurrence, patch)| {
                    patch.iter().flat_map(move |(key, value)| {
                        let participants =
                            if *key == Key::Property(JSCalendarProperty::Participants) {
                                value.as_object()
                            } else {
                                None
                            };
                        listed(Some(occurrence), participants)
                            .chain(patched(occurrence, key, value))
                    })
                }),
        )
    }
}

#[derive(Debug, Default, PartialEq, Eq)]
struct RecurrenceSet {
    dates: Vec<i64>,
    exclusions: Vec<i64>,
}

impl RecurrenceSet {
    fn new(ical: &ICalendar) -> Self {
        let mut set = RecurrenceSet::default();
        let mut resolver = None;
        for entry in ical
            .components
            .iter()
            .filter(|component| {
                component.component_type.is_scheduling_object()
                    && !component.is_recurrence_override()
            })
            .flat_map(|component| component.entries.iter())
        {
            let dates = match entry.name {
                ICalendarProperty::Rdate => &mut set.dates,
                ICalendarProperty::Exdate => &mut set.exclusions,
                _ => continue,
            };
            let tz = resolver
                .get_or_insert_with(|| ical.build_tz_resolver())
                .resolve_or_default(entry.tz_id());
            dates.extend(
                entry
                    .values
                    .iter()
                    .filter_map(|value| match value {
                        ICalendarValue::PartialDateTime(date_time) => Some(date_time),
                        ICalendarValue::Period(period) => match period.as_ref() {
                            ICalendarPeriod::Range { start, .. }
                            | ICalendarPeriod::Duration { start, .. } => Some(start),
                        },
                        _ => None,
                    })
                    .filter_map(|date_time| date_time.to_date_time_with_tz(tz))
                    .map(|date_time| date_time.timestamp()),
            );
        }
        for dates in [&mut set.dates, &mut set.exclusions] {
            dates.sort_unstable();
            dates.dedup();
        }
        set
    }
}

struct MemberLookup<'a, 'x> {
    members: &'a EventMap<'x>,
    index: Option<AHashMap<&'a EventKey<'x>, usize>>,
}

impl<'a, 'x> MemberLookup<'a, 'x> {
    fn new(members: &'a EventMap<'x>) -> Self {
        Self {
            members,
            index: (members.len() > MEMBER_SCAN_LIMIT).then(|| {
                let mut index = AHashMap::with_capacity(members.len());
                for (position, (key, _)) in members.iter().enumerate() {
                    index.entry(key).or_insert(position);
                }
                index
            }),
        }
    }

    fn position(&self, key: &EventKey<'_>) -> Option<usize> {
        match &self.index {
            Some(index) => index.get(key).copied(),
            None => self.members.position(key),
        }
    }

    fn get(&self, key: &EventKey<'_>) -> Option<&'a EventValue<'x>> {
        self.value_at(self.position(key)?)
    }

    fn value_at(&self, position: usize) -> Option<&'a EventValue<'x>> {
        self.members.as_vec().get(position).map(|(_, value)| value)
    }

    fn is_first(&self, key: &EventKey<'_>, value: &EventValue<'x>) -> bool {
        self.get(key).is_some_and(|first| ptr::eq(first, value))
    }
}

trait EventMembers<'a, 'x> {
    fn changes_to(
        self,
        after: Option<&'a EventMap<'x>>,
    ) -> impl Iterator<Item = MemberChange<'a, 'x>>;
}

impl<'a, 'x> EventMembers<'a, 'x> for Option<&'a EventMap<'x>> {
    fn changes_to(
        self,
        after: Option<&'a EventMap<'x>>,
    ) -> impl Iterator<Item = MemberChange<'a, 'x>> {
        let after_lookup = after.map(MemberLookup::new);
        let mut before_lookup = None;
        let mut is_matched = vec![false; after.map_or(0, EventMap::len)];
        self.into_iter()
            .flat_map(|before| before.iter())
            .map(|(key, value)| (key, Some(value), None))
            .chain(
                after
                    .into_iter()
                    .flat_map(|after| after.iter().enumerate())
                    .map(|(position, (key, value))| (key, None, Some((position, value)))),
            )
            .filter_map(move |(key, before_value, after_member)| {
                let Some((position, after_value)) = after_member else {
                    let after_value = after_lookup.as_ref().and_then(|after| {
                        let position = after.position(key)?;
                        if let Some(is_matched) = is_matched.get_mut(position) {
                            *is_matched = true;
                        }
                        after.value_at(position)
                    });
                    return Some((key, before_value, after_value));
                };
                if is_matched.get(position).copied().unwrap_or_default() {
                    return None;
                }
                let before_value = self.and_then(|before| {
                    before_lookup
                        .get_or_insert_with(|| MemberLookup::new(before))
                        .get(key)
                });
                Some((key, before_value, Some(after_value)))
            })
            .filter(|(_, before, after)| !before.same_value(after))
    }
}

trait EventObject<'x> {
    fn entries(&self) -> &[EventValue<'x>];

    fn participants(&self) -> Option<&EventMap<'x>>;
}

impl<'x> EventObject<'x> for EventMap<'x> {
    fn entries(&self) -> &[EventValue<'x>] {
        self.get(&Key::Property(JSCalendarProperty::Entries))
            .and_then(Value::as_array)
            .unwrap_or_default()
    }

    fn participants(&self) -> Option<&EventMap<'x>> {
        self.get(&Key::Property(JSCalendarProperty::Participants))
            .and_then(Value::as_object)
    }
}

pub(crate) trait EventValueCompare {
    fn same_value(&self, other: &Self) -> bool;
}

impl EventValueCompare for EventValue<'_> {
    fn same_value(&self, other: &Self) -> bool {
        match (self, other) {
            (Value::Object(before), Value::Object(after)) => before.same_value(after),
            (Value::Array(before), Value::Array(after)) => {
                before.len() == after.len()
                    && before
                        .iter()
                        .zip(after)
                        .all(|(before, after)| before.same_value(after))
            }
            _ => self == other,
        }
    }
}

impl EventValueCompare for EventMap<'_> {
    fn same_value(&self, other: &Self) -> bool {
        self.len() == other.len() && {
            let after = MemberLookup::new(other);
            let mut has_same_order = true;
            self.iter().enumerate().all(|(index, (key, before))| {
                after.position(key).is_some_and(|position| {
                    has_same_order &= position == index;
                    after
                        .value_at(position)
                        .is_some_and(|after| before.same_value(after))
                })
            }) && (has_same_order || {
                let before = MemberLookup::new(self);
                other.iter().all(|(key, value)| {
                    before.get(key).is_some_and(|before| {
                        after.is_first(key, value) || before.same_value(value)
                    })
                })
            })
        }
    }
}

impl EventValueCompare for Option<&EventValue<'_>> {
    fn same_value(&self, other: &Self) -> bool {
        match (self, other) {
            (Some(before), Some(after)) => before.same_value(after),
            (before, after) => before.is_none() && after.is_none(),
        }
    }
}

pub(super) trait ICalendarCompare {
    fn same_ical_value(&self, other: &Self) -> bool;
}

impl ICalendarCompare for Option<&EventValue<'_>> {
    fn same_ical_value(&self, other: &Self) -> bool {
        match (self, other) {
            (None | Some(Value::Null), None | Some(Value::Null)) => true,
            (Some(Value::Object(before)), None | Some(Value::Null)) => {
                before.same_ical_value(&EventMap::new())
            }
            (None | Some(Value::Null), Some(Value::Object(after))) => {
                EventMap::new().same_ical_value(after)
            }
            (Some(Value::Object(before)), Some(Value::Object(after))) => {
                before.same_ical_value(after)
            }
            _ => self.same_value(other),
        }
    }
}

impl ICalendarCompare for EventMap<'_> {
    fn same_ical_value(&self, other: &Self) -> bool {
        self.same_ical_members(other, |_, _| false)
    }
}

trait ConvertedCompare<'x> {
    fn same_ical_members(
        &self,
        other: &Self,
        same_converted: impl Fn(Option<&EventValue<'x>>, Option<&EventValue<'x>>) -> bool,
    ) -> bool;
}

impl<'x> ConvertedCompare<'x> for EventMap<'x> {
    fn same_ical_members(
        &self,
        other: &Self,
        same_converted: impl Fn(Option<&EventValue<'x>>, Option<&EventValue<'x>>) -> bool,
    ) -> bool {
        Some(self)
            .changes_to(Some(other))
            .all(|(key, before, after)| match key {
                Key::Property(JSCalendarProperty::Name) => before.is_none() || after.is_none(),
                Key::Property(JSCalendarProperty::Properties) => before
                    .and_then(Value::as_array)
                    .unwrap_or_default()
                    .same_properties(after.and_then(Value::as_array).unwrap_or_default()),
                Key::Property(JSCalendarProperty::Components) => before
                    .and_then(Value::as_array)
                    .unwrap_or_default()
                    .same_components(after.and_then(Value::as_array).unwrap_or_default()),
                Key::Property(JSCalendarProperty::ConvertedProperties) => {
                    same_converted(before, after)
                }
                _ => false,
            })
    }
}

trait ICalendarList {
    fn same_properties(&self, other: &Self) -> bool;

    fn same_components(&self, other: &Self) -> bool;
}

impl ICalendarList for [EventValue<'_>] {
    fn same_properties(&self, other: &Self) -> bool {
        let mut before = self
            .iter()
            .filter(|property| !property.is_volatile_ical_property());
        let mut after = other
            .iter()
            .filter(|property| !property.is_volatile_ical_property());
        loop {
            match (before.next(), after.next()) {
                (Some(before), Some(after)) if before.same_value(after) => {}
                (None, None) => return true,
                _ => return false,
            }
        }
    }

    fn same_components(&self, other: &Self) -> bool {
        let mut before = self
            .iter()
            .filter(|component| !component.is_iana_timezone());
        let mut after = other
            .iter()
            .filter(|component| !component.is_iana_timezone());
        loop {
            match (before.next(), after.next()) {
                (Some(before), Some(after)) if before.same_ical_component(after) => {}
                (None, None) => return true,
                _ => return false,
            }
        }
    }
}

trait ICalendarComponentValue {
    fn same_ical_component(&self, other: &Self) -> bool;

    fn is_iana_timezone(&self) -> bool;

    fn is_timezone_rule(&self) -> bool;
}

impl ICalendarComponentValue for EventValue<'_> {
    fn same_ical_component(&self, other: &Self) -> bool {
        match (self.as_array(), other.as_array()) {
            (
                Some([before_name, before_properties, before_components]),
                Some([after_name, after_properties, after_components]),
            ) => {
                before_name.same_value(after_name)
                    && before_properties
                        .as_array()
                        .unwrap_or_default()
                        .same_properties(after_properties.as_array().unwrap_or_default())
                    && before_components
                        .as_array()
                        .unwrap_or_default()
                        .same_components(after_components.as_array().unwrap_or_default())
            }
            _ => self.same_value(other),
        }
    }

    fn is_iana_timezone(&self) -> bool {
        matches!(
            self.as_array(),
            Some([Value::Str(name), Value::Array(properties), Value::Array(rules)])
                if name.eq_ignore_ascii_case("vtimezone")
                    && rules.iter().all(ICalendarComponentValue::is_timezone_rule)
                    && properties.iter().any(|property| matches!(
                        property.as_array(),
                        Some([Value::Str(property), _, _, Value::Str(tz_id), ..])
                            if property.eq_ignore_ascii_case("tzid")
                                && Tz::from_str(tz_id).is_ok()
                    ))
        )
    }

    fn is_timezone_rule(&self) -> bool {
        matches!(
            self.as_array(),
            Some([Value::Str(name), Value::Array(_), Value::Array(components)])
                if components.is_empty()
                    && hashify::set_ignore_case!(name.as_bytes(), "standard", "daylight")
        )
    }
}

trait EmptyAddress {
    fn is_empty_address(&self) -> bool;
}

impl EmptyAddress for str {
    fn is_empty_address(&self) -> bool {
        self.strip_prefix(EMPTY_ADDRESS).is_some_and(|address| {
            address
                .chars()
                .all(|char| char.is_whitespace() || char.is_control())
        })
    }
}

trait NewParticipant {
    fn is_plain_invitation(&self) -> bool;

    fn has_empty_address(&self) -> bool;

    fn converts_to_owner(&self) -> bool;
}

impl NewParticipant for EventValue<'_> {
    fn is_plain_invitation(&self) -> bool {
        let Some(members) = self.as_object() else {
            return false;
        };
        let lookup = MemberLookup::new(members);
        members.iter().all(|(key, value)| {
            lookup.is_first(key, value)
                && match key {
                    Key::Property(JSCalendarProperty::IsOwner) => {
                        matches!(value, Value::Null | Value::Bool(false))
                    }
                    Key::Property(JSCalendarProperty::ICalendar) => value.is_plain_component(),
                    _ => true,
                }
        }) && !self.converts_to_owner()
    }

    fn has_empty_address(&self) -> bool {
        self.calendar_address()
            .is_some_and(|address| CalendarAddresses::normalize(&address).is_empty_address())
    }

    fn converts_to_owner(&self) -> bool {
        let Some(members) = self.as_object() else {
            return false;
        };
        if members
            .iter()
            .all(|(key, value)| key.is_unrelated_to_ownership(value))
        {
            return false;
        }
        if self.has_empty_address() {
            return true;
        }

        let participant = members
            .iter()
            .filter(|(key, value)| {
                matches!(key, Key::Property(JSCalendarProperty::CalendarAddress))
                    || !key.is_unrelated_to_ownership(value)
            })
            .map(|(key, value)| (key.clone(), value.clone()))
            .collect::<EventMap<'_>>();
        let event = EventMap::from_iter([
            (
                Key::Property(JSCalendarProperty::Type),
                Value::Element(JSCalendarValue::Type(JSCalendarType::Event)),
            ),
            (
                Key::Property(JSCalendarProperty::Participants),
                Value::Object(EventMap::from_iter([(
                    Key::Borrowed(PROBE_ID),
                    Value::Object(participant),
                )])),
            ),
        ]);
        JSCalendar(Value::Object(event))
            .into_icalendar()
            .map_or(true, |ical| {
                CalendarAddresses::default().event_ownership(&ical) == EventOwnership::NotOwner
            })
    }
}

trait ConvertedGuest {
    fn converted_guest(&self) -> Option<Cow<'_, str>>;
}

impl ConvertedGuest for EventKey<'_> {
    fn converted_guest(&self) -> Option<Cow<'_, str>> {
        let pointer = self.to_string();
        let id = pointer
            .strip_prefix(CONVERTED_GUEST_PREFIX)?
            .strip_suffix(CONVERTED_GUEST_SUFFIX)?;
        (!id.is_empty() && !id.contains('/'))
            .then(|| Cow::Owned(id.unescape_segment().into_owned()))
    }
}

trait PlainAttendee {
    fn is_plain_attendee(&self) -> bool;

    fn is_plain_parameter(&self) -> bool;
}

impl PlainAttendee for EventValue<'_> {
    fn is_plain_attendee(&self) -> bool {
        self.as_object().is_some_and(|members| {
            members.iter().all(|(key, value)| match key {
                Key::Property(JSCalendarProperty::Name) => value.is_text(ATTENDEE_PROPERTY),
                Key::Property(JSCalendarProperty::Parameters) => {
                    value.as_object().is_some_and(|parameters| {
                        parameters.iter().all(|(name, value)| {
                            let name = name.to_string();
                            value.is_plain_parameter()
                                && hashify::set_ignore_case!(
                                    name.as_bytes(),
                                    "dir",
                                    "language",
                                    "schedule-agent",
                                    "schedule-force-send",
                                    "schedule-status",
                                    "x-num-guests"
                                )
                        })
                    })
                }
                _ => false,
            })
        })
    }

    fn is_plain_parameter(&self) -> bool {
        self.as_str()
            .is_some_and(|value| !value.chars().any(|char| char == '"' || char.is_control()))
    }
}

trait ParticipantComponent {
    fn is_plain_component(&self) -> bool;

    fn is_plain_component_property(&self) -> bool;

    fn is_component_address(&self) -> bool;

    fn is_text(&self, text: &str) -> bool;
}

impl ParticipantComponent for EventValue<'_> {
    fn is_plain_component(&self) -> bool {
        match self {
            Value::Null => true,
            Value::Object(members) => members.iter().all(|(key, value)| match key {
                Key::Property(JSCalendarProperty::Name) => value.is_text(PARTICIPANT_COMPONENT),
                Key::Property(JSCalendarProperty::Properties) => {
                    value.as_array().is_some_and(|properties| {
                        properties.iter().all(|property| {
                            property.is_volatile_ical_property()
                                || property.is_plain_component_property()
                        })
                    })
                }
                Key::Property(JSCalendarProperty::ConvertedProperties) => {
                    value.as_object().is_some_and(|converted| {
                        converted.iter().all(|(key, value)| {
                            *key == CONVERTED_ADDRESS && value.is_component_address()
                        })
                    })
                }
                _ => false,
            }),
            _ => false,
        }
    }

    fn is_plain_component_property(&self) -> bool {
        let Some(
            [
                Value::Str(name),
                Value::Object(params),
                value_type,
                Value::Str(_),
            ],
        ) = self.as_array()
        else {
            return false;
        };
        params.is_empty()
            && value_type.is_text(TEXT_VALUE_TYPE)
            && hashify::set_ignore_case!(name.as_bytes(), "uid", "participant-type")
    }

    fn is_component_address(&self) -> bool {
        self.as_object().is_some_and(|members| {
            members.iter().all(|(key, value)| {
                matches!(key, Key::Property(JSCalendarProperty::Name))
                    && value.is_text(COMPONENT_ADDRESS)
            })
        })
    }

    fn is_text(&self, text: &str) -> bool {
        self.as_str()
            .is_some_and(|value| value.eq_ignore_ascii_case(text))
    }
}

trait ParticipantMember<'x> {
    fn is_unrelated_to_ownership(&self, value: &EventValue<'x>) -> bool;
}

impl<'x> ParticipantMember<'x> for EventKey<'x> {
    fn is_unrelated_to_ownership(&self, value: &EventValue<'x>) -> bool {
        match self {
            Key::Property(JSCalendarProperty::Role) => {
                matches!(value, Value::Element(JSCalendarValue::ParticipantRole(_)))
            }
            Key::Property(property) => matches!(
                property,
                JSCalendarProperty::Type
                    | JSCalendarProperty::CalendarAddress
                    | JSCalendarProperty::DelegatedFrom
                    | JSCalendarProperty::DelegatedTo
                    | JSCalendarProperty::Description
                    | JSCalendarProperty::DescriptionContentType
                    | JSCalendarProperty::Email
                    | JSCalendarProperty::ExpectReply
                    | JSCalendarProperty::ICalendar
                    | JSCalendarProperty::IsOwner
                    | JSCalendarProperty::Kind
                    | JSCalendarProperty::Links
                    | JSCalendarProperty::MemberOf
                    | JSCalendarProperty::Name
                    | JSCalendarProperty::ParticipationStatus
                    | JSCalendarProperty::PercentComplete
                    | JSCalendarProperty::Progress
                    | JSCalendarProperty::SentBy
            ),
            _ => false,
        }
    }
}

pub(super) trait EventValueProperties {
    fn is_identity(&self, identities: &CalendarAddresses) -> bool;

    fn is_volatile_ical_property(&self) -> bool;
}

pub trait EventInstance {
    fn is_same_instance(&self, other: &Self) -> bool;
}

impl EventValueProperties for EventValue<'_> {
    fn is_identity(&self, identities: &CalendarAddresses) -> bool {
        self.as_object_and_get(&Key::Property(JSCalendarProperty::CalendarAddress))
            .and_then(Value::as_str)
            .is_some_and(|address| identities.contains(&address))
    }

    fn is_volatile_ical_property(&self) -> bool {
        self.as_array()
            .and_then(|items| items.first())
            .and_then(Value::as_str)
            .is_some_and(|name| {
                name.get(..2)
                    .is_some_and(|prefix| prefix.eq_ignore_ascii_case(VENDOR_PROPERTY_PREFIX))
                    || hashify::set_ignore_case!(
                        name.as_bytes(),
                        "dtstamp",
                        "last-modified",
                        "created"
                    )
            })
    }
}

impl EventInstance for EventValue<'_> {
    fn is_same_instance(&self, other: &Self) -> bool {
        [JSCalendarProperty::Uid, JSCalendarProperty::RecurrenceId]
            .into_iter()
            .map(Key::Property)
            .all(|key| {
                self.as_object_and_get(&key)
                    .same_value(&other.as_object_and_get(&key))
            })
    }
}

pub(super) trait OverrideParticipants<'x> {
    fn has_overlapping_participants(&self) -> bool;

    fn participant_entry_ids(&self) -> AHashSet<Cow<'_, str>>;

    fn occurrence_guest_ids(&self) -> impl Iterator<Item = Cow<'_, str>>;

    fn occurrence_participants(&self, series: Option<&EventMap<'x>>) -> Option<EventMap<'x>>;

    fn own_participant(&self, id: &str) -> Option<&EventValue<'x>>;
}

impl<'x> OverrideParticipants<'x> for EventMap<'x> {
    fn has_overlapping_participants(&self) -> bool {
        let mut pointers = self
            .keys()
            .filter_map(ParticipantPointer::participant_pointer);
        if self.contains_key(&Key::Property(JSCalendarProperty::Participants)) {
            return pointers.next().is_some();
        }
        let entry_ids = self.participant_entry_ids();
        !entry_ids.is_empty()
            && pointers.any(|(id, rest)| !rest.is_empty() && entry_ids.contains(&id))
    }

    fn participant_entry_ids(&self) -> AHashSet<Cow<'_, str>> {
        self.keys()
            .filter_map(ParticipantPointer::participant_pointer)
            .filter(|(_, rest)| rest.is_empty())
            .map(|(id, _)| id)
            .collect()
    }

    fn occurrence_guest_ids(&self) -> impl Iterator<Item = Cow<'_, str>> {
        self.participant_entry_ids().into_iter().chain(
            self.get(&Key::Property(JSCalendarProperty::Participants))
                .and_then(Value::as_object)
                .into_iter()
                .flat_map(|participants| participants.keys().map(Key::to_string)),
        )
    }

    fn occurrence_participants(&self, series: Option<&EventMap<'x>>) -> Option<EventMap<'x>> {
        let participants = Key::Property(JSCalendarProperty::Participants);
        let mut event = Value::Object(Map::from(vec![(
            participants.clone(),
            Value::Object(series.cloned().unwrap_or_default()),
        )]));
        for (key, value) in self.iter() {
            match key {
                Key::Property(JSCalendarProperty::Pointer(pointer))
                    if key.participant_pointer().is_some() =>
                {
                    if !event.patch_jptr(pointer.iter(), value.clone()) {
                        return None;
                    }
                }
                key if *key == participants => {
                    let value = if value.is_null() {
                        Value::Object(Map::new())
                    } else {
                        value.clone()
                    };
                    event.as_object_mut()?.insert(key.clone(), value);
                }
                _ => {}
            }
        }
        let mut participants = event.into_object()?.remove(&participants)?.into_object()?;
        participants
            .as_mut_vec()
            .retain(|(_, participant)| !participant.is_null());
        Some(participants)
    }

    fn own_participant(&self, id: &str) -> Option<&EventValue<'x>> {
        self.iter()
            .find(|(key, _)| {
                key.participant_pointer()
                    .is_some_and(|(own_id, rest)| rest.is_empty() && own_id == id)
            })
            .map(|(_, value)| value)
    }
}

pub(super) trait ParticipantsMember {
    fn is_participants_member(&self) -> bool;
}

impl ParticipantsMember for EventKey<'_> {
    fn is_participants_member(&self) -> bool {
        matches!(self, Key::Property(JSCalendarProperty::Participants))
            || self.participant_pointer().is_some()
    }
}

pub trait MemberKey {
    fn as_member_key(&self) -> Option<Cow<'_, EventKey<'static>>>;
}

impl MemberKey for JsonPointerItem<JSCalendarProperty<Id>> {
    fn as_member_key(&self) -> Option<Cow<'_, EventKey<'static>>> {
        match self {
            JsonPointerItem::Key(key) => Some(Cow::Borrowed(key)),
            JsonPointerItem::Number(number) => Some(Cow::Owned(Key::Owned(number.to_string()))),
            JsonPointerItem::Root | JsonPointerItem::Wildcard | JsonPointerItem::Invalid(_) => None,
        }
    }
}

trait PropertyClass {
    fn is_per_user(&self) -> bool;

    fn is_rsvp(&self) -> bool;

    fn is_volatile(&self) -> bool;
}

impl PropertyClass for JSCalendarProperty<Id> {
    fn is_per_user(&self) -> bool {
        matches!(
            self,
            JSCalendarProperty::Keywords
                | JSCalendarProperty::Color
                | JSCalendarProperty::FreeBusyStatus
                | JSCalendarProperty::UseDefaultAlerts
                | JSCalendarProperty::Alerts
        )
    }

    fn is_rsvp(&self) -> bool {
        matches!(
            self,
            JSCalendarProperty::ParticipationStatus
                | JSCalendarProperty::ExpectReply
                | JSCalendarProperty::ScheduleSequence
                | JSCalendarProperty::ScheduleUpdated
        )
    }

    fn is_volatile(&self) -> bool {
        matches!(
            self,
            JSCalendarProperty::Updated | JSCalendarProperty::Created
        )
    }
}

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../../stalwart-tests/unit/groupware/src/calendar/rights/tests.rs"]
mod tests;
