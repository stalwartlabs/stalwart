/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::{EventKey, path::PartPath};
use crate::calendar_event::{EventMap, EventValue};
use calcard::jscalendar::{JSCalendarProperty, JSCalendarType, JSCalendarValue};
use jmap_tools::{Key, Value};
use types::{blob::BlobId, id::Id};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum EventPart {
    Event,
    Overrides,
    Occurrence,
    Participants,
    Participant,
    Alerts,
    Alert,
    Trigger,
    Locations,
    Location,
    VirtualLocations,
    VirtualLocation,
    Links,
    Link,
    Relations,
    Relation,
    Rule,
    Days,
    Day,
    Months,
    Month,
    Integers { min: i64, max: i64 },
    Integer { min: i64, max: i64 },
    Set,
    Member,
    Flag,
    Text,
    TextMediaType,
    Privacy,
    LocalDateTime,
    UtcDateTime,
    Duration,
    RelativeTo,
    Frequency,
    Weekday,
    Skip,
    EventType,
    Scale,
    Object,
    Type(JSCalendarType),
}

impl EventPart {
    pub(super) fn keeps(self, value: &EventValue<'_>) -> bool {
        match (self, value) {
            (_, Value::Null)
            | (EventPart::Member, Value::Bool(true))
            | (EventPart::Flag, Value::Bool(_))
            | (EventPart::Text | EventPart::Privacy, Value::Str(_)) => true,
            (EventPart::TextMediaType, Value::Str(media_type)) => media_type.is_text_media_type(),
            (EventPart::Integer { min, max }, Value::Number(number)) => number
                .as_i64()
                .is_some_and(|number| (min..=max).contains(&number)),
            (
                EventPart::Integers { .. } | EventPart::Days | EventPart::Months,
                Value::Array(items),
            ) => self
                .element()
                .is_none_or(|part| items.iter().all(|item| part.keeps(item))),
            (part, Value::Element(element)) => part.keeps_element(element),
            (EventPart::Object, Value::Object(_)) => true,
            (EventPart::Trigger, Value::Object(trigger)) if trigger.has_unknown_type() => true,
            (part, Value::Object(object)) if part.is_object() => {
                part.is_complete(object)
                    && object
                        .iter()
                        .all(|(key, value)| part.keeps_member(key, value))
            }
            (part, _) => part.keeps_other_types(),
        }
    }

    fn keeps_element(self, element: &JSCalendarValue<Id, BlobId>) -> bool {
        match (self, element) {
            (EventPart::LocalDateTime, JSCalendarValue::DateTime(date_time)) => date_time.is_local,
            (EventPart::Type(expected), JSCalendarValue::Type(value)) => expected == *value,
            (
                EventPart::EventType,
                JSCalendarValue::Type(JSCalendarType::Event | JSCalendarType::Task),
            )
            | (EventPart::UtcDateTime, JSCalendarValue::DateTime(_))
            | (EventPart::Duration, JSCalendarValue::Duration(_))
            | (EventPart::RelativeTo, JSCalendarValue::RelativeTo(_))
            | (EventPart::Frequency, JSCalendarValue::Frequency(_))
            | (EventPart::Weekday, JSCalendarValue::Weekday(_))
            | (EventPart::Month, JSCalendarValue::Month(_))
            | (EventPart::Skip, JSCalendarValue::Skip(_))
            | (EventPart::Scale, JSCalendarValue::CalendarScale(_))
            | (EventPart::Privacy, JSCalendarValue::Privacy(_)) => true,
            (part, _) => part.keeps_other_types(),
        }
    }

    pub(super) fn keeps_member(self, key: &EventKey<'_>, value: &EventValue<'_>) -> bool {
        match (self, key) {
            (EventPart::Occurrence, Key::Property(JSCalendarProperty::Pointer(pointer)))
                if value.is_null() =>
            {
                !pointer.as_slice().is_alert_trigger()
            }
            (EventPart::Overrides, key)
                if !matches!(key, Key::Property(JSCalendarProperty::DateTime(_))) =>
            {
                value.is_null()
            }
            (part, key) => part
                .member(key)
                .map_or(value.is_null() || part != EventPart::Day, |part| {
                    part.keeps(value)
                }),
        }
    }

    pub(super) fn drops_null_members(self, value: &EventValue<'_>) -> bool {
        matches!(self, EventPart::Relations | EventPart::VirtualLocations)
            && value
                .as_object()
                .is_some_and(|members| members.values().any(Value::is_null))
    }

    pub(super) fn was_lost(self, value: &EventValue<'_>, current: &EventValue<'_>) -> bool {
        match value {
            Value::Object(members) if self.is_map() => members.iter().all(|(key, member)| {
                self.keeps_member(key, member)
                    || current
                        .as_object_and_get(key)
                        .is_some_and(|current| !self.keeps_member(key, current))
            }),
            _ => !self.keeps(current),
        }
    }

    pub(super) fn is_map(self) -> bool {
        matches!(
            self,
            EventPart::Overrides
                | EventPart::Participants
                | EventPart::Alerts
                | EventPart::Locations
                | EventPart::VirtualLocations
                | EventPart::Links
                | EventPart::Relations
                | EventPart::Set
        )
    }

    fn is_object(self) -> bool {
        self.is_map()
            || matches!(
                self,
                EventPart::Occurrence
                    | EventPart::Participant
                    | EventPart::Alert
                    | EventPart::Trigger
                    | EventPart::Location
                    | EventPart::VirtualLocation
                    | EventPart::Link
                    | EventPart::Relation
                    | EventPart::Rule
                    | EventPart::Day
            )
    }

    fn keeps_other_types(self) -> bool {
        self == EventPart::Link || (self.is_map() && self != EventPart::Overrides)
    }

    fn is_complete(self, object: &EventMap<'_>) -> bool {
        let get = |property| {
            object
                .get(&Key::Property(property))
                .filter(|value| !value.is_null())
        };
        match self {
            EventPart::Occurrence => {
                !matches!(get(JSCalendarProperty::Excluded), Some(Value::Bool(true)))
                    || object.values().filter(|value| !value.is_null()).count() == 1
            }
            EventPart::Participant => {
                !matches!(
                    get(JSCalendarProperty::CalendarAddress),
                    Some(Value::Str(_))
                ) || [
                    JSCalendarProperty::DelegatedFrom,
                    JSCalendarProperty::DelegatedTo,
                ]
                .into_iter()
                .all(|property| !matches!(get(property), Some(Value::Str(_))))
            }
            EventPart::Alert => get(JSCalendarProperty::Trigger).is_some(),
            EventPart::Trigger => {
                let has_offset = get(JSCalendarProperty::Offset).is_some();
                let has_time = get(JSCalendarProperty::When).is_some();
                match get(JSCalendarProperty::Type) {
                    None => has_offset != has_time,
                    Some(Value::Element(JSCalendarValue::Type(JSCalendarType::OffsetTrigger))) => {
                        has_offset && !has_time
                    }
                    Some(_) => has_time && !has_offset,
                }
            }
            EventPart::VirtualLocation => get(JSCalendarProperty::Uri).is_some(),
            EventPart::Rule => get(JSCalendarProperty::Frequency).is_some(),
            EventPart::Day => get(JSCalendarProperty::Day).is_some(),
            _ => true,
        }
    }

    pub(super) fn element(self) -> Option<EventPart> {
        match self {
            EventPart::Overrides => Some(EventPart::Occurrence),
            EventPart::Participants => Some(EventPart::Participant),
            EventPart::Alerts => Some(EventPart::Alert),
            EventPart::Locations => Some(EventPart::Location),
            EventPart::VirtualLocations => Some(EventPart::VirtualLocation),
            EventPart::Links => Some(EventPart::Link),
            EventPart::Relations => Some(EventPart::Relation),
            EventPart::Set => Some(EventPart::Member),
            EventPart::Days => Some(EventPart::Day),
            EventPart::Months => Some(EventPart::Month),
            EventPart::Integers { min, max } => Some(EventPart::Integer { min, max }),
            _ => None,
        }
    }

    pub(super) fn member(self, key: &EventKey<'_>) -> Option<EventPart> {
        self.element().or_else(|| match key {
            Key::Property(property) => self.property(property),
            _ => None,
        })
    }

    pub(super) fn property(self, property: &JSCalendarProperty<Id>) -> Option<EventPart> {
        match (self, property) {
            (EventPart::Occurrence, JSCalendarProperty::Pointer(pointer)) => {
                pointer.as_slice().part()
            }
            (EventPart::Occurrence, JSCalendarProperty::Excluded) => Some(EventPart::Flag),
            (EventPart::Event, JSCalendarProperty::Type) => Some(EventPart::EventType),
            (EventPart::Event | EventPart::Occurrence, property) => Self::event_property(property),
            (EventPart::Rule, property) => Self::rule_property(property),
            (EventPart::Participant, JSCalendarProperty::Type) => {
                Some(EventPart::Type(JSCalendarType::Participant))
            }
            (EventPart::Alert, JSCalendarProperty::Type) => {
                Some(EventPart::Type(JSCalendarType::Alert))
            }
            (EventPart::Location, JSCalendarProperty::Type) => {
                Some(EventPart::Type(JSCalendarType::Location))
            }
            (EventPart::VirtualLocation, JSCalendarProperty::Type) => {
                Some(EventPart::Type(JSCalendarType::VirtualLocation))
            }
            (EventPart::Link, JSCalendarProperty::Type) => {
                Some(EventPart::Type(JSCalendarType::Link))
            }
            (EventPart::Relation, JSCalendarProperty::Type) => {
                Some(EventPart::Type(JSCalendarType::Relation))
            }
            (EventPart::Day, JSCalendarProperty::Type) => {
                Some(EventPart::Type(JSCalendarType::NDay))
            }
            (
                EventPart::Participant,
                JSCalendarProperty::DelegatedFrom
                | JSCalendarProperty::DelegatedTo
                | JSCalendarProperty::MemberOf,
            )
            | (EventPart::Location, JSCalendarProperty::LocationTypes)
            | (EventPart::VirtualLocation, JSCalendarProperty::Features)
            | (EventPart::Link, JSCalendarProperty::Display)
            | (EventPart::Relation, JSCalendarProperty::Relation) => Some(EventPart::Set),
            (EventPart::Participant | EventPart::Location, JSCalendarProperty::Links) => {
                Some(EventPart::Links)
            }
            (EventPart::Participant, JSCalendarProperty::DescriptionContentType) => {
                Some(EventPart::TextMediaType)
            }
            (EventPart::Alert, JSCalendarProperty::Trigger) => Some(EventPart::Trigger),
            (EventPart::Alert, JSCalendarProperty::RelatedTo) => Some(EventPart::Relations),
            (EventPart::Trigger, JSCalendarProperty::Offset) => Some(EventPart::Duration),
            (EventPart::Trigger, JSCalendarProperty::When) => Some(EventPart::UtcDateTime),
            (EventPart::Trigger, JSCalendarProperty::RelativeTo) => Some(EventPart::RelativeTo),
            (EventPart::VirtualLocation, JSCalendarProperty::Uri) => Some(EventPart::Text),
            (EventPart::Day, JSCalendarProperty::Day) => Some(EventPart::Weekday),
            (EventPart::Day, JSCalendarProperty::NthOfPeriod) => Some(EventPart::Integer {
                min: i64::from(i16::MIN),
                max: i64::from(i16::MAX),
            }),
            _ => None,
        }
    }

    fn event_property(property: &JSCalendarProperty<Id>) -> Option<EventPart> {
        let part = match property {
            JSCalendarProperty::Start | JSCalendarProperty::RecurrenceId => {
                EventPart::LocalDateTime
            }
            JSCalendarProperty::Uid
            | JSCalendarProperty::Locale
            | JSCalendarProperty::MainLocationId
            | JSCalendarProperty::OrganizerCalendarAddress
            | JSCalendarProperty::ProdId => EventPart::Text,
            JSCalendarProperty::ICalendar => EventPart::Object,
            JSCalendarProperty::DescriptionContentType => EventPart::TextMediaType,
            JSCalendarProperty::Privacy => EventPart::Privacy,
            JSCalendarProperty::Keywords | JSCalendarProperty::Categories => EventPart::Set,
            JSCalendarProperty::RecurrenceRule => EventPart::Rule,
            JSCalendarProperty::RecurrenceOverrides => EventPart::Overrides,
            JSCalendarProperty::Participants => EventPart::Participants,
            JSCalendarProperty::Alerts => EventPart::Alerts,
            JSCalendarProperty::Locations => EventPart::Locations,
            JSCalendarProperty::VirtualLocations => EventPart::VirtualLocations,
            JSCalendarProperty::Links => EventPart::Links,
            JSCalendarProperty::RelatedTo => EventPart::Relations,
            _ => return None,
        };
        Some(part)
    }

    fn rule_property(property: &JSCalendarProperty<Id>) -> Option<EventPart> {
        let part = match property {
            JSCalendarProperty::Type => EventPart::Type(JSCalendarType::RecurrenceRule),
            JSCalendarProperty::Frequency => EventPart::Frequency,
            JSCalendarProperty::Until => EventPart::LocalDateTime,
            JSCalendarProperty::FirstDayOfWeek => EventPart::Weekday,
            JSCalendarProperty::Skip => EventPart::Skip,
            JSCalendarProperty::Rscale => EventPart::Scale,
            JSCalendarProperty::ByDay => EventPart::Days,
            JSCalendarProperty::ByMonth => EventPart::Months,
            JSCalendarProperty::Count => EventPart::Integer {
                min: 1,
                max: i64::from(u32::MAX),
            },
            JSCalendarProperty::Interval => EventPart::Integer {
                min: 1,
                max: i64::from(u16::MAX),
            },
            JSCalendarProperty::BySecond
            | JSCalendarProperty::ByMinute
            | JSCalendarProperty::ByHour => EventPart::Integers {
                min: 0,
                max: i64::from(u8::MAX),
            },
            JSCalendarProperty::ByMonthDay | JSCalendarProperty::ByWeekNo => EventPart::Integers {
                min: i64::from(i8::MIN),
                max: i64::from(i8::MAX),
            },
            JSCalendarProperty::ByYearDay => EventPart::Integers {
                min: i64::from(i16::MIN),
                max: i64::from(i16::MAX),
            },
            JSCalendarProperty::BySetPosition => EventPart::Integers {
                min: i64::from(i32::MIN),
                max: i64::from(i32::MAX),
            },
            _ => return None,
        };
        Some(part)
    }
}

trait TriggerObject {
    fn has_unknown_type(&self) -> bool;
}

impl TriggerObject for EventMap<'_> {
    fn has_unknown_type(&self) -> bool {
        self.get(&Key::Property(JSCalendarProperty::Type))
            .is_some_and(|value| {
                !matches!(
                    value,
                    Value::Null
                        | Value::Element(JSCalendarValue::Type(
                            JSCalendarType::OffsetTrigger | JSCalendarType::AbsoluteTrigger
                        ))
                )
            })
    }
}

trait MediaType {
    fn is_text_media_type(&self) -> bool;
}

impl MediaType for str {
    fn is_text_media_type(&self) -> bool {
        self.trim_start()
            .get(..5)
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case("text/"))
    }
}
