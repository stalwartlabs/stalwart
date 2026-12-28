/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{
    object::{AnyId, JmapObject, JmapObjectId},
    request::deserialize::DeserializeArguments,
};
use jmap_tools::{Element, Key, Property};
use serde::{Serialize, Serializer};
use std::{borrow::Cow, str::FromStr};
use types::{id::Id, text::Text, type_state::DataType};
use utils::text::CowStr;

#[derive(Debug, Clone, Default)]
pub struct Quota;

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum QuotaProperty {
    Id,
    ResourceType,
    Used,
    Name,
    Scope,
    Types,
    HardLimit,
    WarnLimit,
    SoftLimit,
    Description,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum QuotaValue {
    Id(Id),
    Types(DataType),
}

static_property!(QuotaProperty {
    "id" => Id,
    "resourceType" => ResourceType,
    "used" => Used,
    "name" => Name,
    "scope" => Scope,
    "types" => Types,
    "hardLimit" => HardLimit,
    "warnLimit" => WarnLimit,
    "softLimit" => SoftLimit,
    "description" => Description,
});

impl Element for QuotaValue {
    type Property = QuotaProperty;

    fn try_parse<P>(key: &Key<'_, Self::Property>, value: &str) -> Option<Self> {
        if let Key::Property(prop) = key {
            match prop {
                QuotaProperty::Id => Id::from_str(value).ok().map(QuotaValue::Id),
                QuotaProperty::Types => DataType::parse(value).map(QuotaValue::Types),
                _ => None,
            }
        } else {
            None
        }
    }

    value_text!();
}

impl QuotaValue {
    pub fn text(&self) -> Text<'_> {
        match self {
            QuotaValue::Id(id) => Text::Id(*id),
            QuotaValue::Types(data_type) => Text::Static(data_type.as_str()),
        }
    }
}

impl JmapObject for Quota {
    type Property = QuotaProperty;

    type Element = QuotaValue;

    type Id = Id;

    type Filter = QuotaFilter;

    type Comparator = QuotaComparator;

    type GetArguments = ();

    type SetArguments<'de> = ();

    type QueryArguments = ();

    type CopyArguments = ();

    type ParseArguments = ();

    const ID_PROPERTY: Self::Property = QuotaProperty::Id;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QuotaFilter {
    Name(String),
    Type(String),
    Scope(String),
    ResourceType(String),
    _T(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QuotaComparator {
    Name,
    Type,
    Used,
    _T(String),
}

impl<'de> DeserializeArguments<'de> for QuotaFilter {
    fn deserialize_argument<A>(&mut self, key: &str, map: &mut A) -> Result<(), A::Error>
    where
        A: serde::de::MapAccess<'de>,
    {
        hashify::fnc_map!(key.as_bytes(),
            b"name" => {
                *self = QuotaFilter::Name(map.next_value()?);
            },
            b"type" => {
                *self = QuotaFilter::Type(map.next_value()?);
            },
            b"scope" => {
                *self = QuotaFilter::Scope(map.next_value()?);
            },
            b"resourceType" => {
                *self = QuotaFilter::ResourceType(map.next_value()?);
            },
            _ => {
                *self = QuotaFilter::_T(key.to_string());
                let _ = map.next_value::<serde::de::IgnoredAny>()?;
            }
        );

        Ok(())
    }
}

impl<'de> DeserializeArguments<'de> for QuotaComparator {
    fn deserialize_argument<A>(&mut self, key: &str, map: &mut A) -> Result<(), A::Error>
    where
        A: serde::de::MapAccess<'de>,
    {
        if key == "property" {
            let value = map.next_value::<CowStr>()?.0;
            hashify::fnc_map!(value.as_bytes(),
                b"name" => {
                    *self = QuotaComparator::Name;
                },
                b"type" => {
                    *self = QuotaComparator::Type;
                },
                b"used" => {
                    *self = QuotaComparator::Used;
                },
                _ => {
                    *self = QuotaComparator::_T(value.into_owned());
                }
            );
        } else {
            let _ = map.next_value::<serde::de::IgnoredAny>()?;
        }

        Ok(())
    }
}

impl Default for QuotaFilter {
    fn default() -> Self {
        QuotaFilter::_T("".to_string())
    }
}

impl Default for QuotaComparator {
    fn default() -> Self {
        QuotaComparator::_T("".to_string())
    }
}

impl From<Id> for QuotaValue {
    fn from(id: Id) -> Self {
        QuotaValue::Id(id)
    }
}

jmap_object_ids!(QuotaValue { id Id });

impl JmapObjectId for QuotaProperty {}
