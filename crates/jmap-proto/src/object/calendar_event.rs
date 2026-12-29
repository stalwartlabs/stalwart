/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{
    object::{
        AnyId, EMBEDDED_BLOB_REFERENCE_DEPTH, JmapObject, JmapObjectId,
        metadata::{MetadataFilter, MetadataProperty, MetadataRoot},
        pointer::PointerProperty,
    },
    request::{
        MaybeInvalid,
        deserialize::{DeserializeArguments, next_lowercase_value},
    },
};
use calcard::{
    common::timezone::Tz,
    jscalendar::{JSCalendarDateTime, JSCalendarProperty, JSCalendarValue},
};
use jmap_tools::{JsonPointer, JsonPointerItem, Key};
use mail_parser::DateTime;
use std::borrow::Cow;
use types::{blob::BlobId, id::Id};
use utils::text::CowStr;

#[derive(Debug, Clone, Default)]
pub struct CalendarEvent;

impl JmapObject for CalendarEvent {
    type Property = JSCalendarProperty<Id>;

    type Element = JSCalendarValue<Id, BlobId>;

    type Id = Id;

    type Filter = CalendarEventFilter;

    type Comparator = CalendarEventComparator;

    type GetArguments = CalendarEventGetArguments;

    type SetArguments<'de> = CalendarEventSetArguments;

    type QueryArguments = CalendarEventQueryArguments;

    type CopyArguments = ();

    type ParseArguments = ();

    const ID_PROPERTY: Self::Property = JSCalendarProperty::Id;
    const SET_REFERENCE_DEPTH: usize = EMBEDDED_BLOB_REFERENCE_DEPTH;
    const COPY_REFERENCE_DEPTH: usize = EMBEDDED_BLOB_REFERENCE_DEPTH;
}

jmap_object_ids!(JSCalendarValue<Id, BlobId> { id Id blob BlobId reference IdReference });

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CalendarEventFilter {
    InCalendar(MaybeInvalid<Id>),
    After(JSCalendarDateTime),
    Before(JSCalendarDateTime),
    Text(String),
    Title(String),
    Description(String),
    Location(String),
    Owner(String),
    Participant(String),
    Uid(String),
    Metadata(MetadataFilter),
    _T(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CalendarEventComparator {
    Id,
    Uid,
    Start,
    Created,
    Updated,
    _T(String),
}

#[derive(Debug, Clone, Default)]
pub struct CalendarEventGetArguments {
    pub recurrence_overrides_before: Option<JSCalendarDateTime>,
    pub recurrence_overrides_after: Option<JSCalendarDateTime>,
    pub reduce_participants: Option<bool>,
    pub time_zone: Option<MaybeInvalid<Tz>>,
}

#[derive(Debug, Clone, Default)]
pub struct CalendarEventSetArguments {
    pub send_scheduling_messages: Option<bool>,
}

#[derive(Debug, Clone, Default)]
pub struct CalendarEventQueryArguments {
    pub expand_recurrences: Option<bool>,
    pub time_zone: Option<MaybeInvalid<Tz>>,
}

impl CalendarEventGetArguments {
    pub fn resolved_time_zone(&self) -> trc::Result<Tz> {
        self.time_zone
            .as_ref()
            .map_or(Ok(Tz::UTC), MaybeInvalid::to_time_zone)
    }
}

impl CalendarEventQueryArguments {
    pub fn resolved_time_zone(&self) -> trc::Result<Tz> {
        self.time_zone
            .as_ref()
            .map_or(Ok(Tz::UTC), MaybeInvalid::to_time_zone)
    }
}

impl MaybeInvalid<Tz> {
    fn to_time_zone(&self) -> trc::Result<Tz> {
        match self {
            MaybeInvalid::Value(tz) => Ok(*tz),
            MaybeInvalid::Invalid(tz) => Err(trc::JmapEvent::InvalidArguments
                .into_err()
                .details(format!("Invalid timeZone {tz:?}"))),
        }
    }
}

impl<'de> DeserializeArguments<'de> for CalendarEventFilter {
    fn deserialize_argument<A>(&mut self, key: &str, map: &mut A) -> Result<(), A::Error>
    where
        A: serde::de::MapAccess<'de>,
    {
        hashify::fnc_map!(key.as_bytes(),
            b"inCalendar" => {
                *self = CalendarEventFilter::InCalendar(map.next_value()?);
            },
            b"after" => {
                *self = CalendarEventFilter::After(map.next_value::<LocalTime>()?.0);
            },
            b"before" => {
                *self = CalendarEventFilter::Before(map.next_value::<LocalTime>()?.0);
            },
            b"text" => {
                *self = CalendarEventFilter::Text(next_lowercase_value(map)?);
            },
            b"title" => {
                *self = CalendarEventFilter::Title(next_lowercase_value(map)?);
            },
            b"description" => {
                *self = CalendarEventFilter::Description(next_lowercase_value(map)?);
            },
            b"location" => {
                *self = CalendarEventFilter::Location(next_lowercase_value(map)?);
            },
            b"owner" => {
                *self = CalendarEventFilter::Owner(next_lowercase_value(map)?);
            },
            b"participant" => {
                *self = CalendarEventFilter::Participant(next_lowercase_value(map)?);
            },
            b"uid" => {
                *self = CalendarEventFilter::Uid(map.next_value()?);
            },
            _ => {
                *self = match MetadataFilter::try_deserialize(key, map)? {
                    Some(filter) => CalendarEventFilter::Metadata(filter),
                    None => {
                        let _ = map.next_value::<serde::de::IgnoredAny>()?;
                        CalendarEventFilter::_T(key.to_string())
                    }
                };
            }
        );
        Ok(())
    }
}

impl<'de> DeserializeArguments<'de> for CalendarEventComparator {
    fn deserialize_argument<A>(&mut self, key: &str, map: &mut A) -> Result<(), A::Error>
    where
        A: serde::de::MapAccess<'de>,
    {
        if key == "property" {
            let value = map.next_value::<CowStr>()?.0;
            hashify::fnc_map!(value.as_bytes(),
                b"id" => {
                    *self = CalendarEventComparator::Id;
                },
                b"uid" => {
                    *self = CalendarEventComparator::Uid;
                },
                b"start" => {
                    *self = CalendarEventComparator::Start;
                },
                b"created" => {
                    *self = CalendarEventComparator::Created;
                },
                b"updated" => {
                    *self = CalendarEventComparator::Updated;
                },
                _ => {
                    *self = CalendarEventComparator::_T(value.into_owned());
                }
            );
        } else {
            let _ = map.next_value::<serde::de::IgnoredAny>()?;
        }
        Ok(())
    }
}

impl<'de> DeserializeArguments<'de> for CalendarEventGetArguments {
    fn deserialize_argument<A>(&mut self, key: &str, map: &mut A) -> Result<(), A::Error>
    where
        A: serde::de::MapAccess<'de>,
    {
        hashify::fnc_map!(key.as_bytes(),
            b"recurrenceOverridesBefore" => {
                self.recurrence_overrides_before = map.next_value::<Option<LocalTime>>()?.map(|lt| lt.0)
            },
            b"recurrenceOverridesAfter" => {
                self.recurrence_overrides_after = map.next_value::<Option<LocalTime>>()?.map(|lt| lt.0);
            },
            b"reduceParticipants" => {
                self.reduce_participants = map.next_value()?;
            },
            b"timeZone" => {
                self.time_zone = map.next_value()?;
            },
            _ => {
                let _ = map.next_value::<serde::de::IgnoredAny>()?;
            }
        );
        Ok(())
    }
}

impl<'de> DeserializeArguments<'de> for CalendarEventSetArguments {
    fn deserialize_argument<A>(&mut self, key: &str, map: &mut A) -> Result<(), A::Error>
    where
        A: serde::de::MapAccess<'de>,
    {
        hashify::fnc_map!(key.as_bytes(),
            b"sendSchedulingMessages" => {
                self.send_scheduling_messages = map.next_value()?;
            },
            _ => {
                let _ = map.next_value::<serde::de::IgnoredAny>()?;
            }
        );
        Ok(())
    }
}

impl<'de> DeserializeArguments<'de> for CalendarEventQueryArguments {
    fn deserialize_argument<A>(&mut self, key: &str, map: &mut A) -> Result<(), A::Error>
    where
        A: serde::de::MapAccess<'de>,
    {
        hashify::fnc_map!(key.as_bytes(),
            b"expandRecurrences" => {
                self.expand_recurrences = map.next_value()?;
            },
            b"timeZone" => {
                self.time_zone = map.next_value()?;
            },
            _ => {
                let _ = map.next_value::<serde::de::IgnoredAny>()?;
            }
        );
        Ok(())
    }
}

impl CalendarEventFilter {
    pub fn searches_text(&self) -> bool {
        matches!(
            self,
            CalendarEventFilter::Text(_)
                | CalendarEventFilter::Title(_)
                | CalendarEventFilter::Description(_)
                | CalendarEventFilter::Location(_)
                | CalendarEventFilter::Owner(_)
                | CalendarEventFilter::Participant(_)
        )
    }

    pub fn searches_attendees(&self) -> bool {
        matches!(
            self,
            CalendarEventFilter::Text(_) | CalendarEventFilter::Participant(_)
        )
    }

    pub fn into_string(self) -> Cow<'static, str> {
        match self {
            CalendarEventFilter::InCalendar(_) => "inCalendar",
            CalendarEventFilter::After(_) => "after",
            CalendarEventFilter::Before(_) => "before",
            CalendarEventFilter::Text(_) => "text",
            CalendarEventFilter::Title(_) => "title",
            CalendarEventFilter::Description(_) => "description",
            CalendarEventFilter::Location(_) => "location",
            CalendarEventFilter::Owner(_) => "owner",
            CalendarEventFilter::Participant(_) => "participant",
            CalendarEventFilter::Uid(_) => "uid",
            CalendarEventFilter::Metadata(filter) => filter.as_str(),
            CalendarEventFilter::_T(s) => return Cow::Owned(s),
        }
        .into()
    }
}

impl Default for CalendarEventFilter {
    fn default() -> Self {
        CalendarEventFilter::_T(String::new())
    }
}

impl Default for CalendarEventComparator {
    fn default() -> Self {
        CalendarEventComparator::_T(String::new())
    }
}

struct LocalTime(JSCalendarDateTime);

impl<'de> serde::Deserialize<'de> for LocalTime {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let CowStr(value) = CowStr::deserialize(deserializer)?;

        if let Some(dt) = DateTime::parse_rfc3339(&value) {
            Ok(LocalTime(JSCalendarDateTime {
                timestamp: dt.to_timestamp_local(),
                is_local: true,
            }))
        } else {
            Err(serde::de::Error::custom(format!(
                "Invalid datetime: {}",
                value
            )))
        }
    }
}

metadata_property!(JSCalendarProperty<Id>);

jmap_pointer_ids!(JSCalendarProperty<Id>, CalendarIds);
