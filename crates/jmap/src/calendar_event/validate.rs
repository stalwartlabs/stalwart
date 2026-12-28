/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::calendar_event::error::EventRejection;
use calcard::{
    common::{PartialDateTime, mailto::is_mailbox, timezone::Tz},
    icalendar::{ICalendar, ICalendarPeriod, ICalendarProperty, ICalendarValue},
    jscalendar::{JSCALENDAR_VERSION, JSCalendarProperty, JSCalendarValue},
};
use common::DavName;
use groupware::calendar::{
    EVENT_DRAFT, EVENT_HIDE_ATTENDEES, EVENT_INVITE_OTHERS, EVENT_INVITE_SELF,
    expand::SECONDS_PER_DAY, participants::UnaddressedParticipants, rights::MemberKey,
};
use jmap_proto::{error::set::SetError, object::IdValue};
use jmap_tools::{JsonPointer, JsonPointerItem, Key, Map, Value};
use std::borrow::Cow;
use types::{blob::BlobId, id::Id};

type EventValue<'x> = Value<'x, JSCalendarProperty<Id>, JSCalendarValue<Id, BlobId>>;
type EventMap<'x> = Map<'x, JSCalendarProperty<Id>, JSCalendarValue<Id, BlobId>>;
type EventKey<'x> = Key<'x, JSCalendarProperty<Id>>;
type EventError = SetError<JSCalendarProperty<Id>>;

pub(super) trait EventProperty {
    fn is_event_metadata(&self) -> bool;

    fn is_series_property(&self) -> bool;

    fn is_time_zone_id(&self) -> bool;
}

impl EventProperty for JSCalendarProperty<Id> {
    fn is_event_metadata(&self) -> bool {
        matches!(
            self,
            JSCalendarProperty::Id
                | JSCalendarProperty::BaseEventId
                | JSCalendarProperty::CalendarIds
                | JSCalendarProperty::IsDraft
                | JSCalendarProperty::IsOrigin
                | JSCalendarProperty::UtcStart
                | JSCalendarProperty::UtcEnd
                | JSCalendarProperty::UseDefaultAlerts
                | JSCalendarProperty::MayInviteSelf
                | JSCalendarProperty::MayInviteOthers
                | JSCalendarProperty::HideAttendees
                | JSCalendarProperty::Metadata
                | JSCalendarProperty::PrivateMetadata
        )
    }

    fn is_series_property(&self) -> bool {
        matches!(
            self,
            JSCalendarProperty::Type
                | JSCalendarProperty::Method
                | JSCalendarProperty::OrganizerCalendarAddress
                | JSCalendarProperty::Privacy
                | JSCalendarProperty::ProdId
                | JSCalendarProperty::RecurrenceId
                | JSCalendarProperty::RecurrenceIdTimeZone
                | JSCalendarProperty::SentBy
                | JSCalendarProperty::Uid
                | JSCalendarProperty::Version
                | JSCalendarProperty::RecurrenceOverrides
                | JSCalendarProperty::RecurrenceRule
        )
    }

    fn is_time_zone_id(&self) -> bool {
        matches!(
            self,
            JSCalendarProperty::TimeZone
                | JSCalendarProperty::EndTimeZone
                | JSCalendarProperty::RecurrenceIdTimeZone
        )
    }
}

pub(super) trait EventTimeZones {
    fn validate_time_zones(&self) -> Result<(), EventRejection>;
}

impl EventTimeZones for EventMap<'_> {
    fn validate_time_zones(&self) -> Result<(), EventRejection> {
        for (key, value) in self.iter() {
            match key {
                Key::Property(property) if property.is_time_zone_id() => {
                    if !value.is_iana_time_zone() {
                        return Err(EventRejection::InvalidTimeZone(property.clone()));
                    }
                }
                Key::Property(JSCalendarProperty::RecurrenceOverrides) => {
                    let has_invalid = value
                        .as_object()
                        .into_iter()
                        .flat_map(|overrides| overrides.values())
                        .filter_map(Value::as_object)
                        .flat_map(|patch| patch.iter())
                        .any(|(key, value)| {
                            let is_time_zone = match key {
                                Key::Property(JSCalendarProperty::Pointer(pointer)) => matches!(
                                    pointer.last(),
                                    Some(JsonPointerItem::Key(Key::Property(property)))
                                        if property.is_time_zone_id()
                                ),
                                Key::Property(property) => property.is_time_zone_id(),
                                _ => false,
                            };
                            is_time_zone && !value.is_iana_time_zone()
                        });
                    if has_invalid {
                        return Err(EventRejection::InvalidTimeZone(
                            JSCalendarProperty::RecurrenceOverrides,
                        ));
                    }
                }
                _ => {}
            }
        }
        Ok(())
    }
}

trait TimeZoneValue {
    fn is_iana_time_zone(&self) -> bool;
}

impl TimeZoneValue for EventValue<'_> {
    fn is_iana_time_zone(&self) -> bool {
        match self {
            Value::Null => true,
            Value::Str(name) => Tz::iana(name).is_some(),
            _ => false,
        }
    }
}

pub(super) trait CalendarIdSet {
    fn is_calendar_id_set(&self) -> bool;
}

impl CalendarIdSet for EventValue<'_> {
    fn is_calendar_id_set(&self) -> bool {
        self.as_object().is_some_and(|calendar_ids| {
            calendar_ids.iter().all(|entry| {
                matches!(
                    entry,
                    (
                        Key::Property(JSCalendarProperty::IdValue(_)),
                        Value::Bool(true)
                    )
                )
            })
        })
    }
}

pub(super) trait EventEmailAddresses {
    fn validate_email_addresses(&self) -> Result<(), EventRejection>;
}

impl EventEmailAddresses for EventMap<'_> {
    fn validate_email_addresses(&self) -> Result<(), EventRejection> {
        for (key, value) in self.iter() {
            let (property, is_valid) = match key {
                Key::Property(JSCalendarProperty::SentBy) => {
                    (JSCalendarProperty::SentBy, value.is_email_address())
                }
                Key::Property(JSCalendarProperty::Participants) => (
                    JSCalendarProperty::Participants,
                    value.has_participants_with_valid_email(),
                ),
                Key::Property(JSCalendarProperty::RecurrenceOverrides) => (
                    JSCalendarProperty::RecurrenceOverrides,
                    value
                        .as_object()
                        .into_iter()
                        .flat_map(|overrides| overrides.values())
                        .filter_map(Value::as_object)
                        .flat_map(|patch| patch.iter())
                        .all(|(key, value)| match key {
                            Key::Property(JSCalendarProperty::Participants) => {
                                value.has_participants_with_valid_email()
                            }
                            Key::Property(JSCalendarProperty::Pointer(pointer)) => {
                                match pointer.as_slice() {
                                    [
                                        JsonPointerItem::Key(Key::Property(
                                            JSCalendarProperty::Participants,
                                        )),
                                        _,
                                    ] => value.is_participant_with_valid_email(),
                                    [
                                        JsonPointerItem::Key(Key::Property(
                                            JSCalendarProperty::Participants,
                                        )),
                                        _,
                                        JsonPointerItem::Key(Key::Property(
                                            JSCalendarProperty::Email | JSCalendarProperty::SentBy,
                                        )),
                                    ] => value.is_email_address(),
                                    _ => true,
                                }
                            }
                            _ => true,
                        }),
                ),
                _ => continue,
            };
            if !is_valid {
                return Err(EventRejection::InvalidEmail(property));
            }
        }
        Ok(())
    }
}

trait EmailAddressValue {
    fn is_email_address(&self) -> bool;

    fn is_participant_with_valid_email(&self) -> bool;

    fn has_participants_with_valid_email(&self) -> bool;
}

impl EmailAddressValue for EventValue<'_> {
    fn is_email_address(&self) -> bool {
        match self {
            Value::Null => true,
            Value::Str(address) => is_mailbox(address),
            _ => false,
        }
    }

    fn is_participant_with_valid_email(&self) -> bool {
        self.as_object().is_none_or(|participant| {
            participant.iter().all(|(key, value)| match key {
                Key::Property(JSCalendarProperty::Email | JSCalendarProperty::SentBy) => {
                    value.is_email_address()
                }
                _ => true,
            })
        })
    }

    fn has_participants_with_valid_email(&self) -> bool {
        self.as_object().is_none_or(|participants| {
            participants
                .values()
                .all(EmailAddressValue::is_participant_with_valid_email)
        })
    }
}

pub(super) trait ParticipantsLimit {
    fn assert_participants_limit(
        &self,
        max: usize,
        previous: Option<&ICalendar>,
        ignored_guests: usize,
    ) -> Result<(), EventRejection>;
}

impl ParticipantsLimit for ICalendar {
    fn assert_participants_limit(
        &self,
        max: usize,
        previous: Option<&ICalendar>,
        ignored_guests: usize,
    ) -> Result<(), EventRejection> {
        let participants = self
            .max_participants_per_component()
            .saturating_add(ignored_guests);
        if participants > max
            && previous
                .is_none_or(|previous| participants > previous.max_participants_per_component())
        {
            Err(EventRejection::TooManyParticipants { max })
        } else {
            Ok(())
        }
    }
}

const MIN_DATE: (u16, u8, u8) = (1, 1, 1);
const MAX_DATE: (u16, u8, u8) = (9999, 12, 31);

pub(super) trait SupportedDates {
    fn assert_supported_dates(&self, previous: Option<&ICalendar>) -> Result<(), EventRejection>;

    fn unsupported_dates(&self) -> impl Iterator<Item = JSCalendarProperty<Id>>;
}

impl SupportedDates for ICalendar {
    fn assert_supported_dates(&self, previous: Option<&ICalendar>) -> Result<(), EventRejection> {
        let mut stored: Option<Vec<JSCalendarProperty<Id>>> = None;
        for property in self.unsupported_dates() {
            let is_stored = stored
                .get_or_insert_with(|| {
                    let mut stored = Vec::new();
                    for property in previous.into_iter().flat_map(Self::unsupported_dates) {
                        if !stored.contains(&property) {
                            stored.push(property);
                        }
                    }
                    stored
                })
                .contains(&property);
            if !is_stored {
                return Err(EventRejection::UnsupportedDate(property));
            }
        }
        Ok(())
    }

    fn unsupported_dates(&self) -> impl Iterator<Item = JSCalendarProperty<Id>> {
        let mut resolver = None;
        self.components
            .iter()
            .flat_map(|component| &component.entries)
            .filter(move |entry| {
                entry.values.iter().flat_map(ValueDates::dates).any(|date| {
                    date.is_unsupported(|| {
                        resolver
                            .get_or_insert_with(|| self.build_tz_resolver())
                            .resolve_or_default(entry.tz_id())
                    })
                })
            })
            .map(|entry| match entry.name {
                ICalendarProperty::Rrule => JSCalendarProperty::RecurrenceRule,
                ICalendarProperty::Rdate
                | ICalendarProperty::Exdate
                | ICalendarProperty::RecurrenceId => JSCalendarProperty::RecurrenceOverrides,
                ICalendarProperty::Due => JSCalendarProperty::Due,
                ICalendarProperty::Created => JSCalendarProperty::Created,
                ICalendarProperty::Dtstamp => JSCalendarProperty::Updated,
                ICalendarProperty::Trigger | ICalendarProperty::Acknowledged => {
                    JSCalendarProperty::Alerts
                }
                _ => JSCalendarProperty::Start,
            })
    }
}

trait ValueDates {
    fn dates(&self) -> impl Iterator<Item = &PartialDateTime>;
}

impl ValueDates for ICalendarValue {
    fn dates(&self) -> impl Iterator<Item = &PartialDateTime> {
        match self {
            ICalendarValue::PartialDateTime(date) => [Some(date), None],
            ICalendarValue::RecurrenceRule(rule) => [rule.until.as_ref(), None],
            ICalendarValue::Period(period) => match period.as_ref() {
                ICalendarPeriod::Range { start, end } => [Some(start), Some(end)],
                ICalendarPeriod::Duration { start, .. } => [Some(start), None],
            },
            _ => [None, None],
        }
        .into_iter()
        .flatten()
    }
}

trait SupportedDate {
    fn is_unsupported(&self, tz: impl FnOnce() -> Tz) -> bool;
}

impl SupportedDate for PartialDateTime {
    fn is_unsupported(&self, tz: impl FnOnce() -> Tz) -> bool {
        let (Some(year), Some(month), Some(day)) = (self.year, self.month, self.day) else {
            return false;
        };
        let date = (year, month, day);
        if date != MIN_DATE && date != MAX_DATE {
            return !(MIN_DATE..=MAX_DATE).contains(&date);
        }
        let offset = self
            .to_date_time_with_tz(tz())
            .map_or(0, |date_time| date_time.offset().seconds());
        let utc_seconds = i64::from(self.hour.unwrap_or(0)) * 3600
            + i64::from(self.minute.unwrap_or(0)) * 60
            + i64::from(self.second.unwrap_or(0))
            - i64::from(offset);
        if date == MIN_DATE {
            utc_seconds < 0
        } else {
            utc_seconds >= SECONDS_PER_DAY
        }
    }
}

pub(super) trait OverridePatch {
    fn validate_override_patch(&self) -> Result<(), EventError>;
}

impl OverridePatch for EventValue<'_> {
    fn validate_override_patch(&self) -> Result<(), EventError> {
        match self {
            Value::Object(patch) => {
                patch
                    .iter()
                    .try_for_each(|(key, value)| key.validate_override_member(value))?;
                if patch.has_overlapping_pointers() {
                    return Err(SetError::invalid_properties()
                        .with_property(JSCalendarProperty::RecurrenceOverrides)
                        .with_description(
                            "A patch object cannot set a value and a part of the same value.",
                        ));
                }
                Ok(())
            }
            _ => Err(SetError::invalid_properties()
                .with_property(JSCalendarProperty::RecurrenceOverrides)
                .with_description("Expected a patch object.")),
        }
    }
}

trait OverlappingPointers {
    fn has_overlapping_pointers(&self) -> bool;
}

impl OverlappingPointers for EventMap<'_> {
    fn has_overlapping_pointers(&self) -> bool {
        let mut has_pointers = false;
        let mut pointers = Vec::with_capacity(self.len());
        for key in self.keys() {
            match key {
                Key::Property(JSCalendarProperty::Pointer(pointer)) => {
                    if let [JsonPointerItem::Key(first), rest @ ..] = pointer.as_slice() {
                        has_pointers |= !rest.is_empty();
                        pointers.push((first, rest));
                    }
                }
                key => pointers.push((key, &[])),
            }
        }
        has_pointers && {
            pointers.sort_unstable();
            pointers
                .array_windows()
                .any(|[(first, rest), (next_first, next_rest)]| {
                    first == next_first
                        && rest.len() < next_rest.len()
                        && next_rest.starts_with(rest)
                })
        }
    }
}

trait LocalDateTimeValue {
    fn is_local_date_time(&self) -> bool;
}

impl LocalDateTimeValue for EventValue<'_> {
    fn is_local_date_time(&self) -> bool {
        matches!(self, Value::Element(JSCalendarValue::DateTime(_)))
    }
}

trait OverrideKey {
    fn validate_override_key(&self) -> Result<(), EventError>;

    fn validate_override_member(&self, value: &EventValue<'_>) -> Result<(), EventError>;
}

impl OverrideKey for EventKey<'_> {
    fn validate_override_member(&self, value: &EventValue<'_>) -> Result<(), EventError> {
        self.validate_override_key()?;
        if matches!(self, Key::Property(JSCalendarProperty::Start)) && !value.is_local_date_time() {
            return Err(SetError::invalid_properties()
                .with_property(JSCalendarProperty::RecurrenceOverrides)
                .with_description(
                    "start has to be a local date-time inside recurrenceOverrides.",
                ));
        }
        Ok(())
    }

    fn validate_override_key(&self) -> Result<(), EventError> {
        let rejected = match self {
            Key::Property(JSCalendarProperty::Pointer(pointer)) => {
                pointer.rejected_override_token()
            }
            Key::Property(property)
                if property.is_event_metadata() || property.is_series_property() =>
            {
                Some(property)
            }
            _ => None,
        };

        match rejected {
            Some(property) => Err(SetError::invalid_properties()
                .with_property(JSCalendarProperty::RecurrenceOverrides)
                .with_description(match property {
                    JSCalendarProperty::UtcStart | JSCalendarProperty::UtcEnd => Cow::Borrowed(
                        "utcStart and utcEnd cannot be set inside recurrenceOverrides.",
                    ),
                    property => Cow::Owned(format!(
                        "{} cannot be set inside recurrenceOverrides.",
                        property.to_string()
                    )),
                })),
            None => Ok(()),
        }
    }
}

pub(super) trait OverridePointer {
    fn validate_override_pointer(&self, value: &EventValue<'_>) -> Result<(), EventError>;

    fn rejected_override_token(&self) -> Option<&JSCalendarProperty<Id>>;
}

impl OverridePointer for JsonPointer<JSCalendarProperty<Id>> {
    fn validate_override_pointer(&self, value: &EventValue<'_>) -> Result<(), EventError> {
        match self.as_slice() {
            [_, _] if value.is_null() => Ok(()),
            [_, _] => value.validate_override_patch(),
            [_, _, JsonPointerItem::Key(key)] if !value.is_null() => {
                key.validate_override_member(value)
            }
            [_, _, JsonPointerItem::Key(key), ..] => key.validate_override_key(),
            _ => Ok(()),
        }
    }

    fn rejected_override_token(&self) -> Option<&JSCalendarProperty<Id>> {
        match self.as_slice() {
            [
                JsonPointerItem::Key(Key::Property(JSCalendarProperty::Participants)),
                _,
                JsonPointerItem::Key(Key::Property(property @ JSCalendarProperty::CalendarAddress)),
            ] => Some(property),
            [JsonPointerItem::Key(Key::Property(property))] if property.is_series_property() => {
                Some(property)
            }
            [JsonPointerItem::Key(Key::Property(property)), ..]
                if property.is_event_metadata()
                    || matches!(
                        property,
                        JSCalendarProperty::RecurrenceOverrides
                            | JSCalendarProperty::RecurrenceRule
                    ) =>
            {
                Some(property)
            }
            _ => None,
        }
    }
}

pub(super) trait BooleanValue {
    fn is_same_boolean(&self, current: bool) -> bool;
}

impl BooleanValue for EventValue<'_> {
    fn is_same_boolean(&self, current: bool) -> bool {
        match self {
            Value::Bool(value) => *value == current,
            Value::Null => !current,
            _ => false,
        }
    }
}

pub(super) trait PropertyName {
    fn is_valid_property_name(&self) -> bool;
}

impl PropertyName for str {
    fn is_valid_property_name(&self) -> bool {
        match self.split_once(':') {
            Some((prefix, name)) => {
                !prefix.is_empty()
                    && prefix.split('.').all(|label| {
                        !label.is_empty()
                            && !label.starts_with('-')
                            && !label.ends_with('-')
                            && label
                                .chars()
                                .all(|ch| ch.is_ascii_alphanumeric() || ch == '-' || !ch.is_ascii())
                    })
                    && !name.is_empty()
                    && name.chars().all(|ch| {
                        matches!(ch, ' ' | '\t' | '!' | '#'..='.' | '0'..='}') || !ch.is_ascii()
                    })
            }
            None => {
                !self.is_empty()
                    && self
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'@')
            }
        }
    }
}

pub(super) struct InstanceMetadata<'a> {
    pub is_origin: bool,
    pub flags: u16,
    pub calendar_ids: &'a [DavName],
    pub use_default_alerts: bool,
}

pub(super) struct InstanceView<'a, 'x> {
    pub event: &'a EventMap<'x>,
    pub metadata: &'a InstanceMetadata<'a>,
    pub id: Id,
    pub recurrence_ids: [i64; 2],
}

impl InstanceView<'_, '_> {
    pub fn is_override_key(
        &self,
        key: &EventKey<'_>,
        value: &EventValue<'_>,
    ) -> Result<bool, EventError> {
        let property = match key {
            Key::Property(property) => property,
            Key::Borrowed(name) if name.is_valid_property_name() => return Ok(true),
            Key::Owned(name) if name.is_valid_property_name() => return Ok(true),
            key => {
                return Err(SetError::invalid_properties()
                    .with_property(key.to_owned())
                    .with_description("Invalid property."));
            }
        };
        let is_inherited = match property {
            JSCalendarProperty::Id => {
                return if value.is_id(self.id) {
                    Ok(false)
                } else {
                    Err(SetError::invalid_properties()
                        .with_property(JSCalendarProperty::Id)
                        .with_description("This property is immutable."))
                };
            }
            JSCalendarProperty::BaseEventId => value.is_id(Id::from(self.id.document_id())),
            JSCalendarProperty::IsOrigin => value.as_bool() == Some(self.metadata.is_origin),
            JSCalendarProperty::CalendarIds => self.is_same_calendar_ids(value),
            JSCalendarProperty::IsDraft => self.is_same_flag(value, EVENT_DRAFT),
            JSCalendarProperty::MayInviteSelf => self.is_same_flag(value, EVENT_INVITE_SELF),
            JSCalendarProperty::MayInviteOthers => self.is_same_flag(value, EVENT_INVITE_OTHERS),
            JSCalendarProperty::HideAttendees => self.is_same_flag(value, EVENT_HIDE_ATTENDEES),
            JSCalendarProperty::UseDefaultAlerts => {
                value.is_same_boolean(self.metadata.use_default_alerts)
            }
            JSCalendarProperty::RecurrenceId => matches!(
                value,
                Value::Element(JSCalendarValue::DateTime(date_time))
                    if self.recurrence_ids.contains(&date_time.timestamp)
            ),
            JSCalendarProperty::RecurrenceIdTimeZone => {
                let property = &JSCalendarProperty::RecurrenceIdTimeZone;
                if self.event.contains_key(&Key::Property(property.clone())) {
                    self.is_base_value(property, value)
                } else {
                    self.is_base_value(&JSCalendarProperty::TimeZone, value)
                }
            }
            JSCalendarProperty::RecurrenceOverrides | JSCalendarProperty::RecurrenceRule => {
                value.is_null()
            }
            JSCalendarProperty::Version => {
                matches!(value, Value::Str(version) if version == JSCALENDAR_VERSION)
            }
            JSCalendarProperty::Pointer(pointer) => match pointer.as_slice() {
                [
                    JsonPointerItem::Key(Key::Property(JSCalendarProperty::Participants)),
                    participant_id,
                    JsonPointerItem::Key(Key::Property(JSCalendarProperty::CalendarAddress)),
                ] => self
                    .event
                    .get(&Key::Property(JSCalendarProperty::Participants))
                    .and_then(|participants| {
                        participants.as_object_and_get(participant_id.as_member_key()?.as_ref())
                    })
                    .and_then(|participant| {
                        participant
                            .as_object_and_get(&Key::Property(JSCalendarProperty::CalendarAddress))
                    })
                    .is_some_and(|address| address == value),
                [JsonPointerItem::Key(Key::Property(first)), ..]
                    if first.is_event_metadata() || first.is_series_property() =>
                {
                    false
                }
                _ => return Ok(true),
            },
            JSCalendarProperty::UtcStart | JSCalendarProperty::UtcEnd => false,
            JSCalendarProperty::Start if !value.is_local_date_time() => {
                return Err(EventRejection::InvalidValue(JSCalendarProperty::Start).into());
            }
            property if property.is_series_property() => self.is_base_value(property, value),
            _ => return Ok(true),
        };

        if is_inherited {
            Ok(false)
        } else {
            Err(SetError::invalid_properties()
                .with_property(property.clone())
                .with_description("This property cannot be modified on a single occurrence."))
        }
    }

    fn is_base_value(&self, property: &JSCalendarProperty<Id>, value: &EventValue<'_>) -> bool {
        match self.event.get(&Key::Property(property.clone())) {
            Some(base) => base == value,
            None => value.is_null(),
        }
    }

    fn is_same_flag(&self, value: &EventValue<'_>, flag: u16) -> bool {
        value.is_same_boolean(self.metadata.flags & flag != 0)
    }

    fn is_same_calendar_ids(&self, value: &EventValue<'_>) -> bool {
        value.as_object().is_some_and(|calendar_ids| {
            calendar_ids.len() == self.metadata.calendar_ids.len()
                && calendar_ids.iter().all(|(key, value)| {
                    matches!(value, Value::Bool(true))
                        && matches!(key, Key::Property(JSCalendarProperty::IdValue(id))
                            if self
                                .metadata
                                .calendar_ids
                                .iter()
                                .any(|name| name.parent_id == id.document_id()))
                })
        })
    }
}

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../../stalwart-tests/unit/jmap/src/calendar_event/validate/tests.rs"]
mod tests;
