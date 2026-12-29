/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::*;
use crate::common::iana::iana_names;
use crate::{Entry, Parser};
use jiff::civil::Weekday;

iana_names!(ICalendarProperty, ArchivedICalendarProperty {
    "CALSCALE" => Calscale,
    "METHOD" => Method,
    "PRODID" => Prodid,
    "VERSION" => Version,
    "ATTACH" => Attach,
    "CATEGORIES" => Categories,
    "CLASS" => Class,
    "COMMENT" => Comment,
    "DESCRIPTION" => Description,
    "GEO" => Geo,
    "LOCATION" => Location,
    "PERCENT-COMPLETE" => PercentComplete,
    "PRIORITY" => Priority,
    "RESOURCES" => Resources,
    "STATUS" => Status,
    "SUMMARY" => Summary,
    "COMPLETED" => Completed,
    "DTEND" => Dtend,
    "DUE" => Due,
    "DTSTART" => Dtstart,
    "DURATION" => Duration,
    "FREEBUSY" => Freebusy,
    "TRANSP" => Transp,
    "TZID" => Tzid,
    "TZNAME" => Tzname,
    "TZOFFSETFROM" => Tzoffsetfrom,
    "TZOFFSETTO" => Tzoffsetto,
    "TZURL" => Tzurl,
    "ATTENDEE" => Attendee,
    "CONTACT" => Contact,
    "ORGANIZER" => Organizer,
    "RECURRENCE-ID" => RecurrenceId,
    "RELATED-TO" => RelatedTo,
    "URL" => Url,
    "UID" => Uid,
    "EXDATE" => Exdate,
    "EXRULE" => Exrule,
    "RDATE" => Rdate,
    "RRULE" => Rrule,
    "ACTION" => Action,
    "REPEAT" => Repeat,
    "TRIGGER" => Trigger,
    "CREATED" => Created,
    "DTSTAMP" => Dtstamp,
    "LAST-MODIFIED" => LastModified,
    "SEQUENCE" => Sequence,
    "REQUEST-STATUS" => RequestStatus,
    "XML" => Xml,
    "TZUNTIL" => Tzuntil,
    "TZID-ALIAS-OF" => TzidAliasOf,
    "BUSYTYPE" => Busytype,
    "NAME" => Name,
    "REFRESH-INTERVAL" => RefreshInterval,
    "SOURCE" => Source,
    "COLOR" => Color,
    "IMAGE" => Image,
    "CONFERENCE" => Conference,
    "CALENDAR-ADDRESS" => CalendarAddress,
    "LOCATION-TYPE" => LocationType,
    "PARTICIPANT-TYPE" => ParticipantType,
    "RESOURCE-TYPE" => ResourceType,
    "STRUCTURED-DATA" => StructuredData,
    "STYLED-DESCRIPTION" => StyledDescription,
    "ACKNOWLEDGED" => Acknowledged,
    "PROXIMITY" => Proximity,
    "CONCEPT" => Concept,
    "LINK" => Link,
    "REFID" => Refid,
    "COORDINATES" => Coordinates,
    "SHOW-WITHOUT-TIME" => ShowWithoutTime,
    "JSID" => Jsid,
    "JSPROP" => Jsprop,
    "BEGIN" => Begin,
    "END" => End,
    "ESTIMATED-DURATION" => EstimatedDuration,
    "REASON" => Reason,
    "SUBSTATE" => Substate,
    "TASK-MODE" => TaskMode,
    ..Other
});

iana_names!(ICalendarParameterName, ArchivedICalendarParameterName {
    "ALTREP" => Altrep,
    "CN" => Cn,
    "CUTYPE" => Cutype,
    "DELEGATED-FROM" => DelegatedFrom,
    "DELEGATED-TO" => DelegatedTo,
    "DIR" => Dir,
    "FMTTYPE" => Fmttype,
    "FBTYPE" => Fbtype,
    "LANGUAGE" => Language,
    "MEMBER" => Member,
    "PARTSTAT" => Partstat,
    "RANGE" => Range,
    "RELATED" => Related,
    "RELTYPE" => Reltype,
    "ROLE" => Role,
    "RSVP" => Rsvp,
    "SCHEDULE-AGENT" => ScheduleAgent,
    "SCHEDULE-FORCE-SEND" => ScheduleForceSend,
    "SCHEDULE-STATUS" => ScheduleStatus,
    "SENT-BY" => SentBy,
    "TZID" => Tzid,
    "VALUE" => Value,
    "DISPLAY" => Display,
    "EMAIL" => Email,
    "FEATURE" => Feature,
    "LABEL" => Label,
    "SIZE" => Size,
    "FILENAME" => Filename,
    "MANAGED-ID" => ManagedId,
    "ORDER" => Order,
    "SCHEMA" => Schema,
    "DERIVED" => Derived,
    "OWNER" => Owner,
    "GAP" => Gap,
    "LINKREL" => Linkrel,
    "JSPTR" => Jsptr,
    "JSID" => Jsid,
    ..Other
});

impl ICalendarParameterName {
    pub fn try_parse(input: &[u8]) -> Option<Self> {
        <Self as IanaParse>::parse(input)
    }

    pub fn parse(input: &str) -> Self {
        Self::try_parse(input.as_bytes())
            .unwrap_or_else(|| ICalendarParameterName::Other(input.to_string()))
    }
}

iana_names!(ICalendarFrequency, ArchivedICalendarFrequency {
    "SECONDLY" => Secondly,
    "MINUTELY" => Minutely,
    "HOURLY" => Hourly,
    "DAILY" => Daily,
    "WEEKLY" => Weekly,
    "MONTHLY" => Monthly,
    "YEARLY" => Yearly,
});

iana_names!(ICalendarSkip, ArchivedICalendarSkip {
    "OMIT" => Omit,
    "BACKWARD" => Backward,
    "FORWARD" => Forward,
});

iana_names!(ICalendarWeekday, ArchivedICalendarWeekday {
    "SU" => Sunday,
    "MO" => Monday,
    "TU" => Tuesday,
    "WE" => Wednesday,
    "TH" => Thursday,
    "FR" => Friday,
    "SA" => Saturday,
});

impl From<ICalendarWeekday> for Weekday {
    fn from(value: ICalendarWeekday) -> Self {
        match value {
            ICalendarWeekday::Sunday => Weekday::Sunday,
            ICalendarWeekday::Monday => Weekday::Monday,
            ICalendarWeekday::Tuesday => Weekday::Tuesday,
            ICalendarWeekday::Wednesday => Weekday::Wednesday,
            ICalendarWeekday::Thursday => Weekday::Thursday,
            ICalendarWeekday::Friday => Weekday::Friday,
            ICalendarWeekday::Saturday => Weekday::Saturday,
        }
    }
}

iana_names!(ICalendarAction, ArchivedICalendarAction {
    "AUDIO" => Audio,
    "DISPLAY" => Display,
    "EMAIL" => Email,
    "PROCEDURE" => Procedure,
});

iana_names!(ICalendarUserTypes, ArchivedICalendarUserTypes {
    "INDIVIDUAL" => Individual,
    "GROUP" => Group,
    "RESOURCE" => Resource,
    "ROOM" => Room,
    "UNKNOWN" => Unknown,
});

iana_names!(ICalendarClassification, ArchivedICalendarClassification {
    "PUBLIC" => Public,
    "PRIVATE" => Private,
    "CONFIDENTIAL" => Confidential,
});

iana_names!(ICalendarComponentType, ArchivedICalendarComponentType {
    "VCALENDAR" => VCalendar,
    "VEVENT" => VEvent,
    "VTODO" => VTodo,
    "VJOURNAL" => VJournal,
    "VFREEBUSY" => VFreebusy,
    "VTIMEZONE" => VTimezone,
    "VALARM" => VAlarm,
    "STANDARD" => Standard,
    "DAYLIGHT" => Daylight,
    "VAVAILABILITY" => VAvailability,
    "AVAILABLE" => Available,
    "PARTICIPANT" => Participant,
    "VLOCATION" => VLocation,
    "VRESOURCE" => VResource,
    "VSTATUS" => VStatus,
    ..Other
});

impl ICalendarComponentType {
    pub(crate) fn entry_capacity(&self) -> usize {
        match self {
            ICalendarComponentType::VCalendar
            | ICalendarComponentType::VTimezone
            | ICalendarComponentType::VAlarm
            | ICalendarComponentType::Standard
            | ICalendarComponentType::Daylight
            | ICalendarComponentType::Available => 8,
            ICalendarComponentType::VEvent
            | ICalendarComponentType::VTodo
            | ICalendarComponentType::VJournal
            | ICalendarComponentType::VFreebusy
            | ICalendarComponentType::VAvailability
            | ICalendarComponentType::Participant
            | ICalendarComponentType::VLocation
            | ICalendarComponentType::VResource
            | ICalendarComponentType::VStatus
            | ICalendarComponentType::Other(_) => 16,
        }
    }
}

iana_names!(ICalendarDisplayType, ArchivedICalendarDisplayType {
    "BADGE" => Badge,
    "GRAPHIC" => Graphic,
    "FULLSIZE" => Fullsize,
    "THUMBNAIL" => Thumbnail,
});

iana_names!(ICalendarFeatureType, ArchivedICalendarFeatureType {
    "AUDIO" => Audio,
    "CHAT" => Chat,
    "FEED" => Feed,
    "MODERATOR" => Moderator,
    "PHONE" => Phone,
    "SCREEN" => Screen,
    "VIDEO" => Video,
});

iana_names!(ICalendarFreeBusyType, ArchivedICalendarFreeBusyType {
    "FREE" => Free,
    "BUSY" => Busy,
    "BUSY-UNAVAILABLE" => BusyUnavailable,
    "BUSY-TENTATIVE" => BusyTentative,
});

iana_names!(ICalendarMethod, ArchivedICalendarMethod {
    "PUBLISH" => Publish,
    "REQUEST" => Request,
    "REPLY" => Reply,
    "ADD" => Add,
    "CANCEL" => Cancel,
    "REFRESH" => Refresh,
    "COUNTER" => Counter,
    "DECLINECOUNTER" => Declinecounter,
});

iana_names!(ICalendarRelated, ArchivedICalendarRelated {
    "START" => Start,
    "END" => End,
});

iana_names!(ICalendarParticipantType, ArchivedICalendarParticipantType {
    "ACTIVE" => Active,
    "INACTIVE" => Inactive,
    "SPONSOR" => Sponsor,
    "CONTACT" => Contact,
    "BOOKING-CONTACT" => BookingContact,
    "EMERGENCY-CONTACT" => EmergencyContact,
    "PUBLICITY-CONTACT" => PublicityContact,
    "PLANNER-CONTACT" => PlannerContact,
    "PERFORMER" => Performer,
    "SPEAKER" => Speaker,
});

iana_names!(ICalendarParticipationRole, ArchivedICalendarParticipationRole {
    "CHAIR" => Chair,
    "REQ-PARTICIPANT" => ReqParticipant,
    "OPT-PARTICIPANT" => OptParticipant,
    "NON-PARTICIPANT" => NonParticipant,
    "OWNER" => Owner,
});

iana_names!(ICalendarStatus, ArchivedICalendarStatus {
    "TENTATIVE" => Tentative,
    "CONFIRMED" => Confirmed,
    "CANCELLED" => Cancelled,
    "NEEDS-ACTION" => NeedsAction,
    "COMPLETED" => Completed,
    "IN-PROCESS" => InProcess,
    "DRAFT" => Draft,
    "FINAL" => Final,
    "FAILED" => Failed,
    "PENDING" => Pending,
});

iana_names!(ICalendarParticipationStatus, ArchivedICalendarParticipationStatus {
    "NEEDS-ACTION" => NeedsAction,
    "ACCEPTED" => Accepted,
    "DECLINED" => Declined,
    "TENTATIVE" => Tentative,
    "DELEGATED" => Delegated,
    "COMPLETED" => Completed,
    "IN-PROCESS" => InProcess,
    "FAILED" => Failed,
});

iana_names!(ICalendarProximityValue, ArchivedICalendarProximityValue {
    "ARRIVE" => Arrive,
    "DEPART" => Depart,
    "CONNECT" => Connect,
    "DISCONNECT" => Disconnect,
});

iana_names!(ICalendarRelationshipType, ArchivedICalendarRelationshipType {
    "CHILD" => Child,
    "PARENT" => Parent,
    "SIBLING" => Sibling,
    "SNOOZE" => Snooze,
    "CONCEPT" => Concept,
    "DEPENDS-ON" => DependsOn,
    "FINISHTOFINISH" => Finishtofinish,
    "FINISHTOSTART" => Finishtostart,
    "FIRST" => First,
    "NEXT" => Next,
    "REFID" => Refid,
    "STARTTOFINISH" => Starttofinish,
    "STARTTOSTART" => Starttostart,
});

iana_names!(ICalendarResourceType, ArchivedICalendarResourceType {
    "PROJECTOR" => Projector,
    "ROOM" => Room,
    "REMOTE-CONFERENCE-AUDIO" => RemoteConferenceAudio,
    "REMOTE-CONFERENCE-VIDEO" => RemoteConferenceVideo,
});

iana_names!(ICalendarScheduleAgentValue, ArchivedICalendarScheduleAgentValue {
    "SERVER" => Server,
    "CLIENT" => Client,
    "NONE" => None,
});

iana_names!(ICalendarScheduleForceSendValue, ArchivedICalendarScheduleForceSendValue {
    "REQUEST" => Request,
    "REPLY" => Reply,
});

iana_names!(ICalendarValueType, ArchivedICalendarValueType {
    "BINARY" => Binary,
    "BOOLEAN" => Boolean,
    "CAL-ADDRESS" => CalAddress,
    "DATE" => Date,
    "DATE-TIME" => DateTime,
    "DURATION" => Duration,
    "FLOAT" => Float,
    "INTEGER" => Integer,
    "PERIOD" => Period,
    "RECUR" => Recur,
    "TEXT" => Text,
    "TIME" => Time,
    "UNKNOWN" => Unknown,
    "URI" => Uri,
    "UTC-OFFSET" => UtcOffset,
    "XML-REFERENCE" => XmlReference,
    "UID" => Uid,
});

iana_names!(ICalendarTransparency, ArchivedICalendarTransparency {
    "OPAQUE" => Opaque,
    "TRANSPARENT" => Transparent,
});

impl ICalendarProperty {
    pub(crate) fn parameter_capacity(&self) -> usize {
        match self {
            ICalendarProperty::Attendee => 8,
            _ => 0,
        }
    }
}

macro_rules! default_types {
    ($property:ident) => {
        impl $property {
            pub(crate) fn default_types(&self) -> (ValueType, ValueSeparator) {
                match self {
                    $property::Calscale => (ValueType::CalendarScale, ValueSeparator::None),
                    $property::Method => (ValueType::Method, ValueSeparator::None),
                    $property::Prodid
                    | $property::Version
                    | $property::Comment
                    | $property::Description
                    | $property::Location
                    | $property::Summary
                    | $property::Tzid
                    | $property::Tzname
                    | $property::Contact
                    | $property::RelatedTo
                    | $property::Uid
                    | $property::Xml
                    | $property::TzidAliasOf
                    | $property::Name
                    | $property::Color
                    | $property::StructuredData
                    | $property::StyledDescription
                    | $property::Refid
                    | $property::Begin
                    | $property::End
                    | $property::Jsid
                    | $property::Jsprop
                    | $property::Substate
                    | $property::TaskMode => (
                        ValueType::Ical(ICalendarValueType::Text),
                        ValueSeparator::None,
                    ),
                    $property::Attach
                    | $property::Tzurl
                    | $property::Attendee
                    | $property::Organizer
                    | $property::Url
                    | $property::Source
                    | $property::Image
                    | $property::Conference
                    | $property::CalendarAddress
                    | $property::Concept
                    | $property::Link
                    | $property::Coordinates
                    | $property::Reason => (
                        ValueType::Ical(ICalendarValueType::Uri),
                        ValueSeparator::None,
                    ),
                    $property::Categories | $property::Resources | $property::LocationType => (
                        ValueType::Ical(ICalendarValueType::Text),
                        ValueSeparator::Comma,
                    ),
                    $property::Class => (ValueType::Classification, ValueSeparator::None),
                    $property::Geo => (
                        ValueType::Ical(ICalendarValueType::Float),
                        ValueSeparator::Semicolon,
                    ),
                    $property::PercentComplete
                    | $property::Priority
                    | $property::Repeat
                    | $property::Sequence => (
                        ValueType::Ical(ICalendarValueType::Integer),
                        ValueSeparator::None,
                    ),
                    $property::Status => (ValueType::Status, ValueSeparator::None),
                    $property::Completed
                    | $property::Dtend
                    | $property::Due
                    | $property::Dtstart
                    | $property::RecurrenceId
                    | $property::Created
                    | $property::Dtstamp
                    | $property::LastModified
                    | $property::Tzuntil
                    | $property::Acknowledged => (
                        ValueType::Ical(ICalendarValueType::DateTime),
                        ValueSeparator::None,
                    ),
                    $property::Duration
                    | $property::Trigger
                    | $property::RefreshInterval
                    | $property::EstimatedDuration => (
                        ValueType::Ical(ICalendarValueType::Duration),
                        ValueSeparator::None,
                    ),
                    $property::Freebusy => (
                        ValueType::Ical(ICalendarValueType::Period),
                        ValueSeparator::Comma,
                    ),
                    $property::Transp => (ValueType::Transparency, ValueSeparator::None),
                    $property::Tzoffsetfrom | $property::Tzoffsetto => (
                        ValueType::Ical(ICalendarValueType::UtcOffset),
                        ValueSeparator::None,
                    ),
                    $property::Exdate | $property::Rdate => (
                        ValueType::Ical(ICalendarValueType::DateTime),
                        ValueSeparator::Comma,
                    ),
                    $property::Exrule | $property::Rrule => (
                        ValueType::Ical(ICalendarValueType::Recur),
                        ValueSeparator::None,
                    ),
                    $property::Action => (ValueType::Action, ValueSeparator::None),
                    $property::RequestStatus | $property::Other(_) => (
                        ValueType::Ical(ICalendarValueType::Text),
                        ValueSeparator::Semicolon,
                    ),
                    $property::Busytype => (ValueType::BusyType, ValueSeparator::None),
                    $property::ParticipantType => {
                        (ValueType::ParticipantType, ValueSeparator::None)
                    }
                    $property::ResourceType => (ValueType::ResourceType, ValueSeparator::None),
                    $property::Proximity => (ValueType::Proximity, ValueSeparator::None),
                    $property::ShowWithoutTime => (
                        ValueType::Ical(ICalendarValueType::Boolean),
                        ValueSeparator::None,
                    ),
                }
            }
        }
    };
}

default_types!(ICalendarProperty);
#[cfg(feature = "rkyv")]
default_types!(ArchivedICalendarProperty);

impl ValueType {
    pub(crate) fn unwrap_ical(self) -> ICalendarValueType {
        match self {
            ValueType::Ical(value) => value,
            _ => ICalendarValueType::Text,
        }
    }
}

impl ICalendar {
    pub fn parse(value: impl AsRef<str>) -> Result<Self, Entry> {
        let mut parser = Parser::new(value.as_ref());
        match parser.entry() {
            Entry::ICalendar(icalendar) => Ok(icalendar),
            other => Err(other),
        }
    }
}

impl Hash for ICalendarValue {
    fn hash<H: Hasher>(&self, state: &mut H) {
        match self {
            ICalendarValue::Binary(value) => {
                state.write_u8(0);
                value.hash(state);
            }
            ICalendarValue::Boolean(value) => {
                state.write_u8(1);
                value.hash(state);
            }
            ICalendarValue::Uri(value) => {
                state.write_u8(2);
                value.hash(state);
            }
            ICalendarValue::PartialDateTime(value) => {
                state.write_u8(3);
                value.hash(state);
            }
            ICalendarValue::Duration(value) => {
                state.write_u8(4);
                value.hash(state);
            }
            ICalendarValue::RecurrenceRule(value) => {
                state.write_u8(5);
                value.hash(state);
            }
            ICalendarValue::Period(value) => {
                state.write_u8(6);
                value.hash(state);
            }
            ICalendarValue::Float(value) => {
                state.write_u8(7);
                value.to_bits().hash(state);
            }
            ICalendarValue::Integer(value) => {
                state.write_u8(8);
                value.hash(state);
            }
            ICalendarValue::Text(value) => {
                state.write_u8(9);
                value.hash(state);
            }
            ICalendarValue::CalendarScale(value) => {
                state.write_u8(10);
                value.hash(state);
            }
            ICalendarValue::Method(value) => {
                state.write_u8(11);
                value.hash(state);
            }
            ICalendarValue::Classification(value) => {
                state.write_u8(12);
                value.hash(state);
            }
            ICalendarValue::Status(value) => {
                state.write_u8(13);
                value.hash(state);
            }
            ICalendarValue::Transparency(value) => {
                state.write_u8(14);
                value.hash(state);
            }
            ICalendarValue::Action(value) => {
                state.write_u8(15);
                value.hash(state);
            }
            ICalendarValue::BusyType(value) => {
                state.write_u8(16);
                value.hash(state);
            }
            ICalendarValue::ParticipantType(value) => {
                state.write_u8(17);
                value.hash(state);
            }
            ICalendarValue::ResourceType(value) => {
                state.write_u8(18);
                value.hash(state);
            }
            ICalendarValue::Proximity(value) => {
                state.write_u8(19);
                value.hash(state);
            }
        }
    }
}

impl Eq for ICalendarValue {}

#[allow(clippy::derive_ord_xor_partial_ord)]
impl Ord for ICalendarValue {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.partial_cmp(other).unwrap_or(std::cmp::Ordering::Equal)
    }
}
