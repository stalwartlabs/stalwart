/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{
    object::{AnyId, JmapObject, JmapObjectId},
    request::deserialize::{CowStr, DeserializeArguments},
    types::date::UTCDate,
};
use jmap_tools::{Element, Key, Property};
use serde::{Serialize, Serializer};
use std::{borrow::Cow, fmt::Display, str::FromStr};
use types::{id::Id, text::Text, type_state::DataType};

#[derive(Debug, Clone, Default)]
pub struct ShareNotification;

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ShareNotificationProperty {
    Id,
    Created,
    ChangedBy,
    ChangedByName,
    ChangedByEmail,
    ChangedByPrincipalId,
    ObjectType,
    ObjectAccountId,
    ObjectId,
    OldRights,
    NewRights,
    Name,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ShareNotificationValue {
    Id(Id),
    Date(UTCDate),
    ObjectType(DataType),
}

impl Property for ShareNotificationProperty {
    fn try_parse(key: Option<&Key<'_, Self>>, value: &str) -> Option<Self> {
        match (key, ShareNotificationProperty::parse(value)?) {
            (
                Some(Key::Property(ShareNotificationProperty::ChangedBy)),
                ShareNotificationProperty::Name,
            ) => Some(ShareNotificationProperty::ChangedByName),
            (_, property) => Some(property),
        }
    }

    fn to_cow(&self) -> Cow<'static, str> {
        match self {
            ShareNotificationProperty::Id => "id",
            ShareNotificationProperty::Created => "created",
            ShareNotificationProperty::ChangedBy => "changedBy",
            ShareNotificationProperty::ChangedByName => "name",
            ShareNotificationProperty::ChangedByEmail => "email",
            ShareNotificationProperty::ChangedByPrincipalId => "principalId",
            ShareNotificationProperty::ObjectType => "objectType",
            ShareNotificationProperty::ObjectAccountId => "objectAccountId",
            ShareNotificationProperty::ObjectId => "objectId",
            ShareNotificationProperty::OldRights => "oldRights",
            ShareNotificationProperty::NewRights => "newRights",
            ShareNotificationProperty::Name => "name",
        }
        .into()
    }

    fn key_eq(&self, other: &Self) -> bool {
        self == other
            || matches!(
                (self, other),
                (
                    ShareNotificationProperty::Name | ShareNotificationProperty::ChangedByName,
                    ShareNotificationProperty::Name | ShareNotificationProperty::ChangedByName
                )
            )
    }
}

impl Element for ShareNotificationValue {
    type Property = ShareNotificationProperty;

    fn try_parse<P>(key: &Key<'_, Self::Property>, value: &str) -> Option<Self> {
        if let Key::Property(prop) = key {
            match prop {
                ShareNotificationProperty::Id
                | ShareNotificationProperty::ChangedByPrincipalId
                | ShareNotificationProperty::ObjectAccountId
                | ShareNotificationProperty::ObjectId => {
                    Id::from_str(value).ok().map(ShareNotificationValue::Id)
                }
                ShareNotificationProperty::Created => UTCDate::from_str(value)
                    .ok()
                    .map(ShareNotificationValue::Date),
                _ => None,
            }
        } else {
            None
        }
    }

    fn to_cow(&self) -> Cow<'static, str> {
        self.text().to_cow()
    }

    fn serialize_text<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            ShareNotificationValue::Date(date) => date.serialize(serializer),
            value => value.text().serialize(serializer),
        }
    }
}

impl ShareNotificationValue {
    pub fn text(&self) -> Text<'_> {
        match self {
            ShareNotificationValue::Id(id) => Text::Id(*id),
            ShareNotificationValue::Date(date) => Text::Display(date),
            ShareNotificationValue::ObjectType(ty) => Text::Static(ty.as_str()),
        }
    }
}

impl ShareNotificationProperty {
    fn parse(value: &str) -> Option<Self> {
        hashify::fnc_map!(value.as_bytes(),
            b"id" => Some(ShareNotificationProperty::Id),
            b"created" => Some(ShareNotificationProperty::Created),
            b"changedBy" => Some(ShareNotificationProperty::ChangedBy),
            b"name" => Some(ShareNotificationProperty::Name),
            b"email" => Some(ShareNotificationProperty::ChangedByEmail),
            b"principalId" => Some(ShareNotificationProperty::ChangedByPrincipalId),
            b"objectType" => Some(ShareNotificationProperty::ObjectType),
            b"objectAccountId" => Some(ShareNotificationProperty::ObjectAccountId),
            b"objectId" => Some(ShareNotificationProperty::ObjectId),
            b"oldRights" => Some(ShareNotificationProperty::OldRights),
            b"newRights" => Some(ShareNotificationProperty::NewRights),
            _ => None
        )
    }
}

impl FromStr for ShareNotificationProperty {
    type Err = ();

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        ShareNotificationProperty::parse(s).ok_or(())
    }
}

impl JmapObject for ShareNotification {
    type Property = ShareNotificationProperty;

    type Element = ShareNotificationValue;

    type Id = Id;

    type Filter = ShareNotificationFilter;

    type Comparator = ShareNotificationComparator;

    type GetArguments = ();

    type SetArguments<'de> = ();

    type QueryArguments = ();

    type CopyArguments = ();

    type ParseArguments = ();

    const ID_PROPERTY: Self::Property = ShareNotificationProperty::Id;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ShareNotificationFilter {
    After(UTCDate),
    Before(UTCDate),
    ObjectType(DataType),
    ObjectAccountId(Id),
    _T(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ShareNotificationComparator {
    Created,
    _T(String),
}

impl<'de> DeserializeArguments<'de> for ShareNotificationFilter {
    fn deserialize_argument<A>(&mut self, key: &str, map: &mut A) -> Result<(), A::Error>
    where
        A: serde::de::MapAccess<'de>,
    {
        hashify::fnc_map!(key.as_bytes(),
            b"after" => {
                *self = ShareNotificationFilter::After(map.next_value()?);
            },
            b"before" => {
                *self = ShareNotificationFilter::Before(map.next_value()?);
            },
            b"objectType" => {
                *self = ShareNotificationFilter::ObjectType(map.next_value()?);
            },
            b"objectAccountId" => {
                *self = ShareNotificationFilter::ObjectAccountId(map.next_value()?);
            },
            _ => {
                *self = ShareNotificationFilter::_T(key.to_string());
                let _ = map.next_value::<serde::de::IgnoredAny>()?;
            }
        );
        Ok(())
    }
}

impl<'de> DeserializeArguments<'de> for ShareNotificationComparator {
    fn deserialize_argument<A>(&mut self, key: &str, map: &mut A) -> Result<(), A::Error>
    where
        A: serde::de::MapAccess<'de>,
    {
        if key == "property" {
            let value = map.next_value::<CowStr>()?.0;
            hashify::fnc_map!(value.as_bytes(),
                b"created" => {
                    *self = ShareNotificationComparator::Created;
                },
                _ => {
                    *self = ShareNotificationComparator::_T(value.into_owned());
                }
            );
        } else {
            let _ = map.next_value::<serde::de::IgnoredAny>()?;
        }
        Ok(())
    }
}

impl ShareNotificationFilter {
    pub fn into_string(self) -> Cow<'static, str> {
        match self {
            ShareNotificationFilter::After(_) => "after",
            ShareNotificationFilter::Before(_) => "before",
            ShareNotificationFilter::ObjectType(_) => "objectType",
            ShareNotificationFilter::ObjectAccountId(_) => "objectAccountId",
            ShareNotificationFilter::_T(s) => return Cow::Owned(s),
        }
        .into()
    }
}

impl ShareNotificationComparator {
    pub fn into_string(self) -> Cow<'static, str> {
        match self {
            ShareNotificationComparator::Created => "created",
            ShareNotificationComparator::_T(s) => return Cow::Owned(s),
        }
        .into()
    }
}

impl Default for ShareNotificationFilter {
    fn default() -> Self {
        ShareNotificationFilter::_T(String::new())
    }
}

impl Default for ShareNotificationComparator {
    fn default() -> Self {
        ShareNotificationComparator::_T(String::new())
    }
}

impl TryFrom<ShareNotificationProperty> for Id {
    type Error = ();

    fn try_from(_: ShareNotificationProperty) -> Result<Self, Self::Error> {
        Err(())
    }
}

impl From<Id> for ShareNotificationValue {
    fn from(id: Id) -> Self {
        ShareNotificationValue::Id(id)
    }
}

impl JmapObjectId for ShareNotificationValue {
    fn as_id(&self) -> Option<Id> {
        if let ShareNotificationValue::Id(id) = self {
            Some(*id)
        } else {
            None
        }
    }

    fn as_any_id(&self) -> Option<AnyId> {
        if let ShareNotificationValue::Id(id) = self {
            Some(AnyId::Id(*id))
        } else {
            None
        }
    }

    fn as_id_ref(&self) -> Option<&str> {
        None
    }

    fn try_set_id(&mut self, _: AnyId) -> bool {
        false
    }
}

impl JmapObjectId for ShareNotificationProperty {
    fn as_id(&self) -> Option<Id> {
        None
    }

    fn as_any_id(&self) -> Option<AnyId> {
        None
    }

    fn as_id_ref(&self) -> Option<&str> {
        None
    }

    fn try_set_id(&mut self, _: AnyId) -> bool {
        false
    }
}

impl Display for ShareNotificationProperty {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.to_cow())
    }
}
