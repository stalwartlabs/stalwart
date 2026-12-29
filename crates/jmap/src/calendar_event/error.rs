/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{
    api::{parent_ids::InvalidParentIds, set::SetFailure},
    calendar_event::uid::DuplicateCreate,
};
use calcard::jscalendar::JSCalendarProperty;
use groupware::calendar::{
    MAX_USER_ALERTS, MAX_USER_INSTANCES, MAX_USER_KEYWORD_LEN, MAX_USER_KEYWORDS,
    privacy::PrivacyDenied, rights::EventRightsError, user::UserDataError,
};
use jmap_proto::error::set::{SetError, SetErrorType};
use std::borrow::Cow;
use types::id::Id;

#[derive(Debug, Clone)]
pub(crate) enum EventRejection {
    TooManyEvents,
    TooManyCalendars { max: usize },
    TooManyParticipants { max: usize },
    UnsupportedDate(JSCalendarProperty<Id>),
    TooLarge { size: usize, max: usize },
    CalendarForbidden(u32),
    RemoveNotAllowed(u32),
    UnknownCalendar(u32),
    UnsupportedComponent(u32),
    UidRemoved,
    UidChanged,
    Unconvertible,
    MissingEntry,
    InvalidValue(JSCalendarProperty<Id>),
    MissingStart,
    RevealsParticipants,
    Rights(EventRightsError),
    SchedulingDenied(&'static str),
    Scheduling(Cow<'static, str>),
    TooManyRecipients,
    UnreachableRecipient(Option<String>),
    DuplicateUid(String, u32),
    SharedUidCalendar { uid: String, calendar_id: u32 },
    PrivacyConflict,
    PrivacyNotAllowed,
    Privacy(PrivacyDenied),
    UserData(UserDataError),
    InvalidTimeZone(JSCalendarProperty<Id>),
    InvalidEmail(JSCalendarProperty<Id>),
    Immutable(JSCalendarProperty<Id>),
    DuplicateOccurrence(JSCalendarProperty<Id>),
    MisplacedExcluded,
    MixedBaseAndInstances,
    InstanceMetadata(JSCalendarProperty<Id>),
    InvalidCalendarIds,
}

pub(super) enum WriteFailure {
    Duplicate(DuplicateCreate),
    Failed(SetFailure<JSCalendarProperty<Id>>),
}

impl<E: Into<SetFailure<JSCalendarProperty<Id>>>> From<E> for WriteFailure {
    fn from(err: E) -> Self {
        WriteFailure::Failed(err.into())
    }
}

impl From<InvalidParentIds> for EventRejection {
    fn from(_: InvalidParentIds) -> Self {
        EventRejection::InvalidCalendarIds
    }
}

impl From<PrivacyDenied> for EventRejection {
    fn from(denied: PrivacyDenied) -> Self {
        EventRejection::Privacy(denied)
    }
}

impl From<UserDataError> for EventRejection {
    fn from(err: UserDataError) -> Self {
        EventRejection::UserData(err)
    }
}

impl From<EventRejection> for SetError<JSCalendarProperty<Id>> {
    fn from(rejection: EventRejection) -> Self {
        let (property, description): (_, Cow<'static, str>) = match rejection {
            EventRejection::TooManyEvents => {
                return SetError::over_quota().with_description(concat!(
                    "There are too many calendar events, ",
                    "please delete some before adding a new one."
                ));
            }
            EventRejection::TooLarge { size, max } => {
                return SetError::too_large().with_description(format!(
                    "Event size {size} exceeds the maximum allowed size of {max} bytes."
                ));
            }
            EventRejection::CalendarForbidden(calendar_id) => {
                return SetError::forbidden().with_description(format!(
                    "You are not allowed to add calendar events to calendar {}.",
                    Id::from(calendar_id)
                ));
            }
            EventRejection::RemoveNotAllowed(calendar_id) => {
                return SetError::forbidden().with_description(format!(
                    "You are not allowed to remove events from calendar {}.",
                    Id::from(calendar_id)
                ));
            }
            EventRejection::RevealsParticipants => {
                return SetError::forbidden().with_description(
                    "Moving this event would reveal participants hidden from you.",
                );
            }
            EventRejection::Rights(err) => {
                return SetError::forbidden().with_description(err.description());
            }
            EventRejection::SchedulingDenied(reason) => {
                return SetError::forbidden().with_description(reason);
            }
            EventRejection::UnreachableRecipient(Some(calendar_address)) => {
                return SetError::no_supported_schedule_methods(&calendar_address);
            }
            EventRejection::UnreachableRecipient(None) => {
                return SetError::new(SetErrorType::NoSupportedScheduleMethods).with_description(
                    "No supported scheduling method for at least one recipient.",
                );
            }
            EventRejection::Unconvertible => {
                return SetError::invalid_properties()
                    .with_description("The calendar event could not be converted.");
            }
            EventRejection::MissingEntry => {
                return SetError::invalid_properties()
                    .with_description("Failed to convert calendar event to JSCalendar.");
            }
            EventRejection::Privacy(PrivacyDenied::Forbidden) => {
                return SetError::forbidden().with_description(
                    "Private events can only be modified by the calendar owner.",
                );
            }
            EventRejection::Privacy(PrivacyDenied::NotFound) => return SetError::not_found(),
            EventRejection::DuplicateUid(uid, document_id) => {
                return SetError::already_exists()
                    .with_description(format!("An event with UID {uid} already exists."))
                    .with_existing_id(document_id.into());
            }
            EventRejection::TooManyCalendars { max } => (
                JSCalendarProperty::CalendarIds,
                format!("A calendar event cannot belong to more than {max} calendars.").into(),
            ),
            EventRejection::UnknownCalendar(calendar_id) => (
                JSCalendarProperty::CalendarIds,
                format!("calendarId {} does not exist.", Id::from(calendar_id)).into(),
            ),
            EventRejection::UnsupportedComponent(calendar_id) => (
                JSCalendarProperty::CalendarIds,
                format!(
                    "Calendar {} does not accept this type of calendar object.",
                    Id::from(calendar_id)
                )
                .into(),
            ),
            EventRejection::UidRemoved => (
                JSCalendarProperty::Uid,
                "The UID of a calendar event cannot be removed.".into(),
            ),
            EventRejection::UidChanged => (
                JSCalendarProperty::Uid,
                "You cannot change the UID of a calendar event.".into(),
            ),
            EventRejection::Scheduling(description) => {
                (JSCalendarProperty::Participants, description)
            }
            EventRejection::TooManyRecipients => (
                JSCalendarProperty::Participants,
                concat!(
                    "The number of scheduling message recipients ",
                    "exceeds the maximum allowed."
                )
                .into(),
            ),
            EventRejection::InvalidCalendarIds => (
                JSCalendarProperty::CalendarIds,
                "The calendarIds must be ids of calendars, each with the value true.".into(),
            ),
            EventRejection::TooManyParticipants { max } => (
                JSCalendarProperty::Participants,
                format!("An event cannot have more than {max} participants.").into(),
            ),
            EventRejection::SharedUidCalendar { uid, calendar_id } => (
                JSCalendarProperty::CalendarIds,
                format!(
                    concat!(
                        "Another occurrence of UID {} is already stored in calendar {}. ",
                        "Events that share a UID have to be in different calendars."
                    ),
                    uid,
                    Id::from(calendar_id)
                )
                .into(),
            ),
            EventRejection::PrivacyConflict => (
                JSCalendarProperty::Privacy,
                "All events with the same UID must have the same privacy.".into(),
            ),
            EventRejection::PrivacyNotAllowed => (
                JSCalendarProperty::Privacy,
                "Only the calendar owner can set a privacy other than public.".into(),
            ),
            EventRejection::UserData(UserDataError::TooManyKeywords) => (
                JSCalendarProperty::Keywords,
                format!("An event cannot have more than {MAX_USER_KEYWORDS} keywords.").into(),
            ),
            EventRejection::UserData(UserDataError::KeywordTooLong) => (
                JSCalendarProperty::Keywords,
                format!("Keywords cannot be longer than {MAX_USER_KEYWORD_LEN} bytes.").into(),
            ),
            EventRejection::UserData(UserDataError::TooManyAlerts) => (
                JSCalendarProperty::Alerts,
                format!("An event cannot have more than {MAX_USER_ALERTS} alerts.").into(),
            ),
            EventRejection::UserData(UserDataError::TooManyInstances) => (
                JSCalendarProperty::RecurrenceOverrides,
                format!(
                    concat!(
                        "Personal properties cannot be set on more than ",
                        "{} occurrences."
                    ),
                    MAX_USER_INSTANCES
                )
                .into(),
            ),
            EventRejection::UserData(UserDataError::InvalidColor) => (
                JSCalendarProperty::Color,
                "The color is not a valid CSS color.".into(),
            ),
            EventRejection::InvalidTimeZone(property) => (
                property,
                "Time zones must be names from the IANA Time Zone Database.".into(),
            ),
            EventRejection::InvalidEmail(property) => (
                property,
                "The email and sentBy properties must be valid email addresses.".into(),
            ),
            EventRejection::UnsupportedDate(property) => (
                property,
                "The date is outside of the range the server accepts.".into(),
            ),
            EventRejection::InvalidValue(property) => (property, "Invalid value.".into()),
            EventRejection::MissingStart => (
                JSCalendarProperty::Start,
                "An event must have a start.".into(),
            ),
            EventRejection::Immutable(property) => (property, "This property is immutable.".into()),
            EventRejection::DuplicateOccurrence(property) => (
                property,
                concat!(
                    "This recurrence id already belongs to a separate event ",
                    "with the same uid."
                )
                .into(),
            ),
            EventRejection::MisplacedExcluded => (
                JSCalendarProperty::Excluded,
                "excluded can only be set in a recurrenceOverrides patch.".into(),
            ),
            EventRejection::MixedBaseAndInstances => (
                JSCalendarProperty::Id,
                concat!(
                    "A base event and its instances cannot be modified ",
                    "in the same request."
                )
                .into(),
            ),
            EventRejection::InstanceMetadata(property) => (
                property,
                "Metadata belongs to the base event and cannot be set on an instance.".into(),
            ),
        };

        SetError::invalid_properties()
            .with_property(property)
            .with_description(description)
    }
}

impl From<EventRejection> for SetFailure<JSCalendarProperty<Id>> {
    fn from(rejection: EventRejection) -> Self {
        SetFailure::Rejected(rejection.into())
    }
}
