/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{
    object::{AnyId, JmapObject, JmapObjectId},
    request::{capability::Capability, deserialize::DeserializeArguments},
};
use jmap_tools::{Element, Key, Property};
use serde::{Serialize, Serializer};
use std::{
    borrow::Cow,
    fmt::{self, Display},
    str::FromStr,
};
use types::{id::Id, text::Text};
use utils::text::CowStr;

#[derive(Debug, Clone, Default)]
pub struct Principal;

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PrincipalProperty {
    Id,
    Type,
    Name,
    Description,
    Email,
    Timezone,
    Capabilities,
    Accounts,
    IdValue(Id),
    Capability(Capability),
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PrincipalValue {
    Id(Id),
    Type(PrincipalType),
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PrincipalType {
    Individual,
    Group,
    Resource,
    Location,
    Other,
}

property_names!(PrincipalProperty {
    "id" => Id,
    "type" => Type,
    "name" => Name,
    "description" => Description,
    "email" => Email,
    "timeZone" => Timezone,
    "capabilities" => Capabilities,
    "accounts" => Accounts,
    dynamic {
        IdValue(id) => Text::Id(*id),
        Capability(capability) => Text::Static(capability.as_str()),
    }
});

impl Property for PrincipalProperty {
    fn try_parse(_: Option<&Key<'_, Self>>, value: &str) -> Option<Self> {
        PrincipalProperty::parse_name(value)
    }

    property_text!();
}

impl Element for PrincipalValue {
    type Property = PrincipalProperty;

    fn try_parse<P>(key: &Key<'_, Self::Property>, value: &str) -> Option<Self> {
        if let Key::Property(prop) = key {
            match prop {
                PrincipalProperty::Id => Id::from_str(value).ok().map(PrincipalValue::Id),
                PrincipalProperty::Type => PrincipalType::parse(value).map(PrincipalValue::Type),
                _ => None,
            }
        } else {
            None
        }
    }

    value_text!();
}

impl PrincipalValue {
    pub fn text(&self) -> Text<'_> {
        match self {
            PrincipalValue::Id(id) => Text::Id(*id),
            PrincipalValue::Type(t) => Text::Static(t.as_str()),
        }
    }
}

impl PrincipalProperty {
    pub fn as_str(&self) -> &'static str {
        if let Text::Static(text) = self.text() {
            text
        } else {
            ""
        }
    }
}

static_names!(PrincipalType {
    "individual" => Individual,
    "group" => Group,
    "resource" => Resource,
    "location" => Location,
    "other" => Other,
});

impl FromStr for PrincipalProperty {
    type Err = ();

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        PrincipalProperty::parse_name(s).ok_or(())
    }
}

impl JmapObject for Principal {
    type Property = PrincipalProperty;

    type Element = PrincipalValue;

    type Id = Id;

    type Filter = PrincipalFilter;

    type Comparator = PrincipalComparator;

    type GetArguments = ();

    type SetArguments<'de> = ();

    type QueryArguments = ();

    type CopyArguments = ();

    type ParseArguments = ();

    const ID_PROPERTY: Self::Property = PrincipalProperty::Id;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PrincipalFilter {
    AccountIds(Vec<Id>),
    Email(String),
    Name(String),
    Text(String),
    Type(PrincipalType),
    Timezone(String),
    CalendarAddress(String),
    _T(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PrincipalComparator {
    Name,
    Email,
    Type,
    _T(String),
}

impl<'de> DeserializeArguments<'de> for PrincipalFilter {
    fn deserialize_argument<A>(&mut self, key: &str, map: &mut A) -> Result<(), A::Error>
    where
        A: serde::de::MapAccess<'de>,
    {
        hashify::fnc_map!(key.as_bytes(),
            b"accountIds" => {
                *self = PrincipalFilter::AccountIds(map.next_value()?);
            },
            b"email" => {
                *self = PrincipalFilter::Email(map.next_value()?);
            },
            b"name" => {
                *self = PrincipalFilter::Name(map.next_value()?);
            },
            b"text" => {
                *self = PrincipalFilter::Text(map.next_value()?);
            },
            b"type" => {
                *self = PrincipalFilter::Type(map.next_value()?);
            },
            b"timeZone" => {
                *self = PrincipalFilter::Timezone(map.next_value()?);
            },
            b"calendarAddress" => {
                *self = PrincipalFilter::CalendarAddress(map.next_value()?);
            },
            _ => {
                *self = PrincipalFilter::_T(key.to_string());
                let _ = map.next_value::<serde::de::IgnoredAny>()?;
            }
        );

        Ok(())
    }
}

impl<'de> DeserializeArguments<'de> for PrincipalComparator {
    fn deserialize_argument<A>(&mut self, key: &str, map: &mut A) -> Result<(), A::Error>
    where
        A: serde::de::MapAccess<'de>,
    {
        if key == "property" {
            let value = map.next_value::<CowStr>()?.0;
            hashify::fnc_map!(value.as_bytes(),
                b"name" => {
                    *self = PrincipalComparator::Name;
                },
                b"email" => {
                    *self = PrincipalComparator::Email;
                },
                b"type" => {
                    *self = PrincipalComparator::Type;
                },
                _ => {
                    *self = PrincipalComparator::_T(value.into_owned());
                }
            );
        } else {
            let _ = map.next_value::<serde::de::IgnoredAny>()?;
        }

        Ok(())
    }
}

impl Default for PrincipalFilter {
    fn default() -> Self {
        PrincipalFilter::_T("".to_string())
    }
}

impl Default for PrincipalComparator {
    fn default() -> Self {
        PrincipalComparator::_T("".to_string())
    }
}

impl<'de> serde::Deserialize<'de> for PrincipalType {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        PrincipalType::parse(&CowStr::deserialize(deserializer)?.0)
            .ok_or_else(|| serde::de::Error::custom("invalid JMAP PrincipalType"))
    }
}

impl From<Id> for PrincipalValue {
    fn from(id: Id) -> Self {
        PrincipalValue::Id(id)
    }
}

jmap_object_ids!(PrincipalValue { id Id });

impl Display for PrincipalFilter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            PrincipalFilter::AccountIds(_) => "accountIds",
            PrincipalFilter::Email(_) => "email",
            PrincipalFilter::Name(_) => "name",
            PrincipalFilter::Text(_) => "text",
            PrincipalFilter::Type(_) => "type",
            PrincipalFilter::Timezone(_) => "timeZone",
            PrincipalFilter::CalendarAddress(_) => "calendarAddress",
            PrincipalFilter::_T(other) => other,
        })
    }
}

impl JmapObjectId for PrincipalProperty {}

impl Display for PrincipalProperty {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}
