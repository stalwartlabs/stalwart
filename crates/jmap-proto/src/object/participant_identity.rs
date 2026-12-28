/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{
    object::{AnyId, JmapObject, JmapObjectId},
    request::{deserialize::DeserializeArguments, reference::MaybeIdReference},
};
use jmap_tools::{Element, Key, Property};
use serde::{Serialize, Serializer};
use std::{
    borrow::Cow,
    fmt::{self, Display},
    str::FromStr,
};
use types::{id::Id, text::Text};

#[derive(Debug, Clone, Default)]
pub struct ParticipantIdentity;

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ParticipantIdentityProperty {
    Id,
    Name,
    CalendarAddress,
    IsDefault,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ParticipantIdentityValue {
    Id(Id),
}

static_property!(ParticipantIdentityProperty {
    "id" => Id,
    "name" => Name,
    "calendarAddress" => CalendarAddress,
    "isDefault" => IsDefault,
});

impl Element for ParticipantIdentityValue {
    type Property = ParticipantIdentityProperty;

    fn try_parse<P>(key: &Key<'_, Self::Property>, value: &str) -> Option<Self> {
        if let Key::Property(prop) = key {
            match prop {
                ParticipantIdentityProperty::Id => {
                    Id::from_str(value).ok().map(ParticipantIdentityValue::Id)
                }
                _ => None,
            }
        } else {
            None
        }
    }

    value_text!();
}

impl ParticipantIdentityValue {
    pub fn text(&self) -> Text<'_> {
        match self {
            ParticipantIdentityValue::Id(id) => Text::Id(*id),
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct ParticipantIdentitySetArguments {
    pub on_success_set_is_default: Option<MaybeIdReference<Id>>,
}

impl<'de> DeserializeArguments<'de> for ParticipantIdentitySetArguments {
    fn deserialize_argument<A>(&mut self, key: &str, map: &mut A) -> Result<(), A::Error>
    where
        A: serde::de::MapAccess<'de>,
    {
        hashify::fnc_map!(key.as_bytes(),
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

impl JmapObject for ParticipantIdentity {
    type Property = ParticipantIdentityProperty;

    type Element = ParticipantIdentityValue;

    type Id = Id;

    type Filter = ();

    type Comparator = ();

    type GetArguments = ();

    type SetArguments<'de> = ParticipantIdentitySetArguments;

    type QueryArguments = ();

    type CopyArguments = ();

    type ParseArguments = ();

    const ID_PROPERTY: Self::Property = ParticipantIdentityProperty::Id;

    fn success_reference(
        arguments: &mut ParticipantIdentitySetArguments,
    ) -> Option<&mut MaybeIdReference<Id>> {
        arguments.on_success_set_is_default.as_mut()
    }
}

impl TryFrom<ParticipantIdentityProperty> for Id {
    type Error = ();

    fn try_from(_: ParticipantIdentityProperty) -> Result<Self, Self::Error> {
        Err(())
    }
}

impl From<Id> for ParticipantIdentityValue {
    fn from(id: Id) -> Self {
        ParticipantIdentityValue::Id(id)
    }
}

jmap_object_ids!(ParticipantIdentityValue { id Id });

impl JmapObjectId for ParticipantIdentityProperty {}

impl Display for ParticipantIdentityProperty {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.as_str().fmt(f)
    }
}
