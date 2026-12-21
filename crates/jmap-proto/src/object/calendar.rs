/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{
    object::{
        AnyId, JmapObject, JmapObjectId, JmapRight, JmapSharedObject, MaybeReference,
        metadata::{MetadataFilter, MetadataProperty, MetadataRoot, property_names},
        parse_ref,
    },
    request::{deserialize::DeserializeArguments, reference::MaybeIdReference},
    types::date::UTCDate,
};
use calcard::{
    common::{IanaParse, timezone::Tz},
    icalendar::ICalendarDuration,
    jscalendar::{JSCalendarAlertAction, JSCalendarRelativeTo, JSCalendarType},
};
use jmap_tools::{Element, JsonPointer, JsonPointerItem, Key, PointerDepth, Property};
use serde::{Serialize, Serializer};
use std::{borrow::Cow, fmt::Display, str::FromStr};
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

impl Property for CalendarProperty {
    fn try_parse(key: Option<&Key<'_, Self>>, value: &str) -> Option<Self> {
        Self::try_parse_nested(key, value, PointerDepth::default())
    }

    fn try_parse_nested(
        key: Option<&Key<'_, Self>>,
        value: &str,
        depth: PointerDepth,
    ) -> Option<Self> {
        match key {
            Some(Key::Property(key)) => match key.patch_or_prop() {
                CalendarProperty::ShareWith => {
                    Id::from_str(value).ok().map(CalendarProperty::IdValue)
                }
                _ => CalendarProperty::parse_nested_name(value),
            },
            Some(_) => CalendarProperty::parse_nested_name(value),
            None => CalendarProperty::parse(value, Some(depth)),
        }
    }

    fn is_opaque(&self) -> bool {
        self.metadata_root().is_some()
    }

    fn to_cow(&self) -> Cow<'static, str> {
        self.text().to_cow()
    }

    fn key_eq(&self, other: &Self) -> bool {
        if self.has_dynamic_text() || other.has_dynamic_text() {
            self.text().eq_text(other.text())
        } else {
            self == other
        }
    }

    fn key_eq_str(&self, other: &str) -> bool {
        self.text().eq_str(other)
    }

    fn serialize_text<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.text().serialize(serializer)
    }
}

impl CalendarRight {
    pub fn as_str(&self) -> &'static str {
        match self {
            CalendarRight::MayReadFreeBusy => "mayReadFreeBusy",
            CalendarRight::MayReadItems => "mayReadItems",
            CalendarRight::MayWriteAll => "mayWriteAll",
            CalendarRight::MayWriteOwn => "mayWriteOwn",
            CalendarRight::MayUpdatePrivate => "mayUpdatePrivate",
            CalendarRight::MayRSVP => "mayRSVP",
            CalendarRight::MayShare => "mayShare",
            CalendarRight::MayDelete => "mayDelete",
            CalendarRight::MaySetMetadata => "maySetMetadata",
        }
    }
}

impl IncludeInAvailability {
    fn parse(value: &str) -> Option<Self> {
        hashify::map!(value.as_bytes(), IncludeInAvailability,
            b"all" => IncludeInAvailability::All,
            b"attending" => IncludeInAvailability::Attending,
            b"none" => IncludeInAvailability::None,
        )
        .copied()
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            IncludeInAvailability::All => "all",
            IncludeInAvailability::Attending => "attending",
            IncludeInAvailability::None => "none",
        }
    }
}

impl Element for CalendarValue {
    type Property = CalendarProperty;

    fn try_parse<P>(key: &Key<'_, Self::Property>, value: &str) -> Option<Self> {
        if let Key::Property(prop) = key {
            match prop.patch_or_prop() {
                CalendarProperty::Id => match parse_ref(value) {
                    MaybeReference::Value(v) => Some(CalendarValue::Id(v)),
                    MaybeReference::Reference(v) => Some(CalendarValue::IdReference(v)),
                    MaybeReference::ParseError => None,
                },
                CalendarProperty::TimeZone => Tz::from_str(value).ok().map(CalendarValue::Timezone),
                CalendarProperty::IncludeInAvailability => {
                    IncludeInAvailability::parse(value).map(CalendarValue::IncludeInAvailability)
                }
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

impl CalendarProperty {
    pub fn text(&self) -> Text<'_> {
        Text::Static(match self {
            CalendarProperty::Id => "id",
            CalendarProperty::Name => "name",
            CalendarProperty::Description => "description",
            CalendarProperty::Color => "color",
            CalendarProperty::SortOrder => "sortOrder",
            CalendarProperty::IsSubscribed => "isSubscribed",
            CalendarProperty::IsVisible => "isVisible",
            CalendarProperty::IsDefault => "isDefault",
            CalendarProperty::IncludeInAvailability => "includeInAvailability",
            CalendarProperty::DefaultAlertsWithTime => "defaultAlertsWithTime",
            CalendarProperty::DefaultAlertsWithoutTime => "defaultAlertsWithoutTime",
            CalendarProperty::TimeZone => "timeZone",
            CalendarProperty::ShareWith => "shareWith",
            CalendarProperty::MyRights => "myRights",
            CalendarProperty::Metadata => "metadata",
            CalendarProperty::PrivateMetadata => "privateMetadata",
            CalendarProperty::When => "when",
            CalendarProperty::Trigger => "trigger",
            CalendarProperty::Offset => "offset",
            CalendarProperty::RelativeTo => "relativeTo",
            CalendarProperty::Action => "action",
            CalendarProperty::Type => "@type",
            CalendarProperty::Rights(calendar_right) => calendar_right.as_str(),
            CalendarProperty::Pointer(json_pointer) => return Text::Display(json_pointer),
            CalendarProperty::IdValue(id) => return Text::Id(*id),
        })
    }

    fn has_dynamic_text(&self) -> bool {
        matches!(
            self,
            CalendarProperty::Pointer(_) | CalendarProperty::IdValue(_)
        )
    }

    property_names!(
        CalendarProperty,
        "id" => CalendarProperty::Id,
        "name" => CalendarProperty::Name,
        "description" => CalendarProperty::Description,
        "color" => CalendarProperty::Color,
        "sortOrder" => CalendarProperty::SortOrder,
        "isSubscribed" => CalendarProperty::IsSubscribed,
        "isVisible" => CalendarProperty::IsVisible,
        "isDefault" => CalendarProperty::IsDefault,
        "includeInAvailability" => CalendarProperty::IncludeInAvailability,
        "defaultAlertsWithTime" => CalendarProperty::DefaultAlertsWithTime,
        "defaultAlertsWithoutTime" => CalendarProperty::DefaultAlertsWithoutTime,
        "timeZone" => CalendarProperty::TimeZone,
        "shareWith" => CalendarProperty::ShareWith,
        "myRights" => CalendarProperty::MyRights,
        "mayReadFreeBusy" => CalendarProperty::Rights(CalendarRight::MayReadFreeBusy),
        "mayReadItems" => CalendarProperty::Rights(CalendarRight::MayReadItems),
        "mayWriteAll" => CalendarProperty::Rights(CalendarRight::MayWriteAll),
        "mayWriteOwn" => CalendarProperty::Rights(CalendarRight::MayWriteOwn),
        "mayUpdatePrivate" => CalendarProperty::Rights(CalendarRight::MayUpdatePrivate),
        "mayRSVP" => CalendarProperty::Rights(CalendarRight::MayRSVP),
        "mayShare" => CalendarProperty::Rights(CalendarRight::MayShare),
        "mayDelete" => CalendarProperty::Rights(CalendarRight::MayDelete),
        "maySetMetadata" => CalendarProperty::Rights(CalendarRight::MaySetMetadata),
        "@type" => CalendarProperty::Type,
        "when" => CalendarProperty::When,
        "trigger" => CalendarProperty::Trigger,
        "offset" => CalendarProperty::Offset,
        "relativeTo" => CalendarProperty::RelativeTo,
        "action" => CalendarProperty::Action,
    );

    fn parse(value: &str, patch_depth: Option<PointerDepth>) -> Option<Self> {
        CalendarProperty::parse_name(value).or_else(|| {
            patch_depth
                .filter(|_| value.contains('/'))
                .and_then(|depth| JsonPointer::parse_nested(value, depth))
                .map(CalendarProperty::Pointer)
        })
    }

    fn patch_or_prop(&self) -> &CalendarProperty {
        if let CalendarProperty::Pointer(ptr) = self
            && let Some(JsonPointerItem::Key(Key::Property(prop))) = ptr.last()
        {
            prop
        } else {
            self
        }
    }
}

impl MetadataProperty for CalendarProperty {
    fn as_metadata_root(&self) -> Option<MetadataRoot> {
        match self {
            CalendarProperty::Metadata => Some(MetadataRoot::Shared),
            CalendarProperty::PrivateMetadata => Some(MetadataRoot::Private),
            _ => None,
        }
    }

    fn as_pointer(&self) -> Option<&JsonPointer<Self>> {
        match self {
            CalendarProperty::Pointer(pointer) => Some(pointer),
            _ => None,
        }
    }

    fn from_metadata_root(root: MetadataRoot) -> Self {
        match root {
            MetadataRoot::Shared => CalendarProperty::Metadata,
            MetadataRoot::Private => CalendarProperty::PrivateMetadata,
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

impl FromStr for CalendarProperty {
    type Err = ();

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        CalendarProperty::parse(s, None)
            .or_else(|| {
                MetadataRoot::from_selector(s)
                    .map(|_| CalendarProperty::Pointer(JsonPointer::parse(s)))
            })
            .ok_or(())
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
}

impl JmapSharedObject for Calendar {
    type Right = CalendarRight;

    const SHARE_WITH_PROPERTY: Self::Property = CalendarProperty::ShareWith;
}

impl From<Id> for CalendarProperty {
    fn from(id: Id) -> Self {
        CalendarProperty::IdValue(id)
    }
}

impl TryFrom<CalendarProperty> for Id {
    type Error = ();

    fn try_from(value: CalendarProperty) -> Result<Self, Self::Error> {
        if let CalendarProperty::IdValue(id) = value {
            Ok(id)
        } else {
            Err(())
        }
    }
}

impl TryFrom<CalendarProperty> for CalendarRight {
    type Error = ();

    fn try_from(value: CalendarProperty) -> Result<Self, Self::Error> {
        if let CalendarProperty::Rights(right) = value {
            Ok(right)
        } else {
            Err(())
        }
    }
}

impl From<Id> for CalendarValue {
    fn from(id: Id) -> Self {
        CalendarValue::Id(id)
    }
}

impl JmapObjectId for CalendarValue {
    fn as_id(&self) -> Option<Id> {
        if let CalendarValue::Id(id) = self {
            Some(*id)
        } else {
            None
        }
    }

    fn as_any_id(&self) -> Option<AnyId> {
        if let CalendarValue::Id(id) = self {
            Some(AnyId::Id(*id))
        } else {
            None
        }
    }

    fn as_id_ref(&self) -> Option<&str> {
        if let CalendarValue::IdReference(r) = self {
            Some(r)
        } else {
            None
        }
    }

    fn try_set_id(&mut self, new_id: AnyId) -> bool {
        if let AnyId::Id(new_id) = new_id {
            *self = CalendarValue::Id(new_id);
            return true;
        }
        false
    }
}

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
        &[
            CalendarRight::MayReadFreeBusy,
            CalendarRight::MayReadItems,
            CalendarRight::MayWriteAll,
            CalendarRight::MayWriteOwn,
            CalendarRight::MayUpdatePrivate,
            CalendarRight::MayRSVP,
            CalendarRight::MayShare,
            CalendarRight::MayDelete,
            CalendarRight::MaySetMetadata,
        ]
    }
}

impl From<CalendarRight> for CalendarProperty {
    fn from(right: CalendarRight) -> Self {
        CalendarProperty::Rights(right)
    }
}

impl JmapObjectId for CalendarProperty {
    fn as_id(&self) -> Option<Id> {
        if let CalendarProperty::IdValue(id) = self {
            Some(*id)
        } else {
            None
        }
    }

    fn as_any_id(&self) -> Option<AnyId> {
        if let CalendarProperty::IdValue(id) = self {
            Some(AnyId::Id(*id))
        } else {
            None
        }
    }

    fn as_id_ref(&self) -> Option<&str> {
        None
    }

    fn try_set_id(&mut self, new_id: AnyId) -> bool {
        if let AnyId::Id(new_id) = new_id {
            *self = CalendarProperty::IdValue(new_id);
            return true;
        }
        false
    }
}

impl Display for CalendarProperty {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.to_cow())
    }
}

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../../stalwart-tests/unit/jmap-proto/src/object/calendar/tests.rs"]
mod tests;
