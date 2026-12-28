/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{
    object::{
        AnyId, JmapObject, JmapObjectId, JmapRight, JmapSharedObject,
        metadata::{MetadataFilter, MetadataProperty, MetadataRoot},
        parse_ref,
        pointer::PointerProperty,
    },
    request::{deserialize::DeserializeArguments, reference::MaybeIdReference},
    types::date::UTCDate,
};
use calcard::{
    common::{IanaParse, timezone::Tz},
    icalendar::ICalendarDuration,
    jscalendar::{JSCalendarAlertAction, JSCalendarRelativeTo, JSCalendarType},
};
use jmap_tools::{Element, JsonPointer, Key, PointerDepth, Property};
use serde::{Serialize, Serializer};
use std::{
    borrow::Cow,
    fmt::{self, Display},
    str::FromStr,
};
use types::{acl::Acl, id::Id, text::Text};
use utils::map::bitmap::Bitmap;

#[derive(Debug, Clone, Default)]
pub struct Calendar;

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CalendarProperty {
    Id,
    Name,
    Description,
    Color,
    SortOrder,
    IsSubscribed,
    IsVisible,
    IsDefault,
    IncludeInAvailability,
    DefaultAlertsWithTime,
    DefaultAlertsWithoutTime,
    TimeZone,
    ShareWith,
    MyRights,
    Metadata,
    PrivateMetadata,

    // Alert object properties
    When,
    Trigger,
    Offset,
    RelativeTo,
    Action,
    Type,

    // Other
    IdValue(Id),
    Rights(CalendarRight),
    Pointer(JsonPointer<CalendarProperty>),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CalendarRight {
    MayReadFreeBusy,
    MayReadItems,
    MayWriteAll,
    MayWriteOwn,
    MayUpdatePrivate,
    MayRSVP,
    MayShare,
    MayDelete,
    MaySetMetadata,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CalendarValue {
    Id(Id),
    IdReference(String),
    IncludeInAvailability(IncludeInAvailability),
    Date(UTCDate),
    Timezone(Tz),
    Action(JSCalendarAlertAction),
    RelativeTo(JSCalendarRelativeTo),
    Type(JSCalendarType),
    Duration(ICalendarDuration),
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IncludeInAvailability {
    #[default]
    All,
    Attending,
    None,
}

property_names!(CalendarProperty {
    "id" => Id,
    "name" => Name,
    "description" => Description,
    "color" => Color,
    "sortOrder" => SortOrder,
    "isSubscribed" => IsSubscribed,
    "isVisible" => IsVisible,
    "isDefault" => IsDefault,
    "includeInAvailability" => IncludeInAvailability,
    "defaultAlertsWithTime" => DefaultAlertsWithTime,
    "defaultAlertsWithoutTime" => DefaultAlertsWithoutTime,
    "timeZone" => TimeZone,
    "shareWith" => ShareWith,
    "myRights" => MyRights,
    "metadata" => Metadata,
    "privateMetadata" => PrivateMetadata,
    "when" => When,
    "trigger" => Trigger,
    "offset" => Offset,
    "relativeTo" => RelativeTo,
    "action" => Action,
    "@type" => Type,
    rights CalendarRight {
        "mayReadFreeBusy" => MayReadFreeBusy,
        "mayReadItems" => MayReadItems,
        "mayWriteAll" => MayWriteAll,
        "mayWriteOwn" => MayWriteOwn,
        "mayUpdatePrivate" => MayUpdatePrivate,
        "mayRSVP" => MayRSVP,
        "mayShare" => MayShare,
        "mayDelete" => MayDelete,
        "maySetMetadata" => MaySetMetadata,
    }
    dynamic {
        IdValue(id) => Text::Id(*id),
        Pointer(pointer) => Text::Display(pointer),
    }
});

shared_property!(CalendarProperty, CalendarRight);

static_names!(IncludeInAvailability {
    "all" => All,
    "attending" => Attending,
    "none" => None,
});

impl Element for CalendarValue {
    type Property = CalendarProperty;

    fn try_parse<P>(key: &Key<'_, Self::Property>, value: &str) -> Option<Self> {
        if let Key::Property(prop) = key {
            match prop.patch_or_prop() {
                CalendarProperty::Id => {
                    parse_ref(value, CalendarValue::Id, CalendarValue::IdReference)
                }
                CalendarProperty::TimeZone => Tz::iana(value).map(CalendarValue::Timezone),
                CalendarProperty::IncludeInAvailability => {
                    IncludeInAvailability::parse(value).map(CalendarValue::IncludeInAvailability)
                }
                CalendarProperty::Type => JSCalendarType::from_str(value)
                    .ok()
                    .map(CalendarValue::Type),
                CalendarProperty::Action => JSCalendarAlertAction::from_str(value)
                    .ok()
                    .map(CalendarValue::Action),
                CalendarProperty::RelativeTo => JSCalendarRelativeTo::from_str(value)
                    .ok()
                    .map(CalendarValue::RelativeTo),
                CalendarProperty::When => UTCDate::from_str(value).ok().map(CalendarValue::Date),
                CalendarProperty::Offset => {
                    ICalendarDuration::parse(value.as_bytes()).map(CalendarValue::Duration)
                }
                _ => None,
            }
        } else {
            None
        }
    }

    fn to_cow(&self) -> Cow<'static, str> {
        match self {
            CalendarValue::Id(id) => id.as_string().into(),
            CalendarValue::IdReference(r) => format!("#{r}").into(),
            CalendarValue::IncludeInAvailability(include) => include.as_str().into(),
            CalendarValue::Date(date) => date.to_string().into(),
            CalendarValue::Action(action) => action.as_str().into(),
            CalendarValue::RelativeTo(relative) => relative.as_str().into(),
            CalendarValue::Type(typ) => typ.as_str().into(),
            CalendarValue::Duration(dur) => dur.to_string().into(),
            CalendarValue::Timezone(tz) => tz.name().unwrap_or_default(),
        }
    }

    fn serialize_text<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            CalendarValue::Id(id) => serializer.serialize_str(id.text().as_str()),
            CalendarValue::IdReference(reference) => {
                serializer.collect_str(&format_args!("#{reference}"))
            }
            CalendarValue::Date(date) => date.serialize(serializer),
            CalendarValue::Duration(duration) => serializer.collect_str(duration),
            CalendarValue::IncludeInAvailability(include) => {
                serializer.serialize_str(include.as_str())
            }
            CalendarValue::Action(action) => serializer.serialize_str(action.as_str()),
            CalendarValue::RelativeTo(relative) => serializer.serialize_str(relative.as_str()),
            CalendarValue::Type(typ) => serializer.serialize_str(typ.as_str()),
            CalendarValue::Timezone(tz) => serializer.serialize_str(&tz.name().unwrap_or_default()),
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct CalendarSetArguments {
    pub on_destroy_remove_events: Option<bool>,
    pub on_success_set_is_default: Option<MaybeIdReference<Id>>,
}

impl<'de> DeserializeArguments<'de> for CalendarSetArguments {
    fn deserialize_argument<A>(&mut self, key: &str, map: &mut A) -> Result<(), A::Error>
    where
        A: serde::de::MapAccess<'de>,
    {
        hashify::fnc_map!(key.as_bytes(),
            b"onDestroyRemoveEvents" => {
                self.on_destroy_remove_events = map.next_value()?;
            },
            b"onSuccessSetIsDefault" => {
                self.on_success_set_is_default = map.next_value()?;
            },
            _ => {
                let _ = map.next_value::<serde::de::IgnoredAny>()?;
            }
        );

        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CalendarFilter {
    Metadata(MetadataFilter),
    _T(String),
}

impl<'de> DeserializeArguments<'de> for CalendarFilter {
    fn deserialize_argument<A>(&mut self, key: &str, map: &mut A) -> Result<(), A::Error>
    where
        A: serde::de::MapAccess<'de>,
    {
        *self = match MetadataFilter::try_deserialize(key, map)? {
            Some(filter) => CalendarFilter::Metadata(filter),
            None => {
                let _ = map.next_value::<serde::de::IgnoredAny>()?;
                CalendarFilter::_T(key.to_string())
            }
        };

        Ok(())
    }
}

impl Default for CalendarFilter {
    fn default() -> Self {
        CalendarFilter::_T("".to_string())
    }
}

impl JmapObject for Calendar {
    type Property = CalendarProperty;

    type Element = CalendarValue;

    type Id = Id;

    type Filter = CalendarFilter;

    type Comparator = ();

    type GetArguments = ();

    type SetArguments<'de> = CalendarSetArguments;

    type QueryArguments = ();

    type CopyArguments = ();

    type ParseArguments = ();

    const ID_PROPERTY: Self::Property = CalendarProperty::Id;

    fn success_reference(
        arguments: &mut CalendarSetArguments,
    ) -> Option<&mut MaybeIdReference<Id>> {
        arguments.on_success_set_is_default.as_mut()
    }
}

impl JmapSharedObject for Calendar {
    type Right = CalendarRight;

    const SHARE_WITH_PROPERTY: Self::Property = CalendarProperty::ShareWith;
}

impl From<Id> for CalendarValue {
    fn from(id: Id) -> Self {
        CalendarValue::Id(id)
    }
}

jmap_object_ids!(CalendarValue { id Id reference IdReference });

const WRITE_ALL_ITEMS: &[Acl] = &[Acl::AddItems, Acl::ModifyItems, Acl::RemoveItems];

impl JmapRight for CalendarRight {
    fn to_acl(&self) -> &'static [Acl] {
        match self {
            CalendarRight::MayReadFreeBusy => &[Acl::SchedulingReadFreeBusy],
            CalendarRight::MayReadItems => &[Acl::Read, Acl::ReadItems],
            CalendarRight::MayWriteAll => &[
                Acl::Modify,
                Acl::AddItems,
                Acl::ModifyItems,
                Acl::RemoveItems,
            ],
            CalendarRight::MayWriteOwn => &[Acl::ModifyItemsOwn],
            CalendarRight::MayUpdatePrivate => &[Acl::ModifyPrivateProperties],
            CalendarRight::MayRSVP => &[Acl::ModifyRSVP],
            CalendarRight::MayShare => &[Acl::Share],
            CalendarRight::MayDelete => &[Acl::Delete],
            CalendarRight::MaySetMetadata => &[Acl::ModifyMetadata],
        }
    }

    fn implied_by_acl(&self) -> &'static [Acl] {
        match self {
            CalendarRight::MayWriteOwn => WRITE_ALL_ITEMS,
            CalendarRight::MayUpdatePrivate | CalendarRight::MayRSVP => &[Acl::ModifyItems],
            _ => &[],
        }
    }

    fn is_granted(&self, acls: &Bitmap<Acl>) -> bool {
        match self {
            CalendarRight::MayReadFreeBusy => {
                acls.contains_any([Acl::SchedulingReadFreeBusy, Acl::ReadItems].into_iter())
            }
            CalendarRight::MayWriteAll => acls.contains_all(WRITE_ALL_ITEMS.iter().copied()),
            _ => {
                let implied_by = self.implied_by_acl();
                acls.contains_all(self.to_acl().iter().copied())
                    || (!implied_by.is_empty() && acls.contains_all(implied_by.iter().copied()))
            }
        }
    }

    fn all_rights() -> &'static [Self] {
        Self::ALL
    }
}

impl Display for CalendarProperty {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.to_cow())
    }
}

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../../stalwart-tests/unit/jmap-proto/src/object/calendar/tests.rs"]
mod tests;
