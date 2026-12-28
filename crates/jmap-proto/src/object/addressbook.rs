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
};
use jmap_tools::{Element, JsonPointer, Key, PointerDepth, Property};
use serde::{Serialize, Serializer};
use std::{borrow::Cow, fmt, str::FromStr};
use types::{acl::Acl, id::Id, text::Text};

#[derive(Debug, Clone, Default)]
pub struct AddressBook;

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AddressBookProperty {
    Id,
    Name,
    Description,
    SortOrder,
    IsDefault,
    IsSubscribed,
    ShareWith,
    MyRights,
    Metadata,
    PrivateMetadata,

    // Other
    IdValue(Id),
    Rights(AddressBookRight),
    Pointer(JsonPointer<AddressBookProperty>),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AddressBookRight {
    MayRead,
    MayWrite,
    MayShare,
    MayDelete,
    MaySetMetadata,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AddressBookValue {
    Id(Id),
    IdReference(String),
}

property_names!(AddressBookProperty {
    "id" => Id,
    "name" => Name,
    "description" => Description,
    "sortOrder" => SortOrder,
    "isDefault" => IsDefault,
    "isSubscribed" => IsSubscribed,
    "shareWith" => ShareWith,
    "myRights" => MyRights,
    "metadata" => Metadata,
    "privateMetadata" => PrivateMetadata,
    rights AddressBookRight {
        "mayRead" => MayRead,
        "mayWrite" => MayWrite,
        "mayDelete" => MayDelete,
        "mayShare" => MayShare,
        "maySetMetadata" => MaySetMetadata,
    }
    dynamic {
        IdValue(id) => Text::Id(*id),
        Pointer(pointer) => Text::Display(pointer),
    }
});

shared_property!(AddressBookProperty, AddressBookRight);

impl Element for AddressBookValue {
    type Property = AddressBookProperty;

    fn try_parse<P>(key: &Key<'_, Self::Property>, value: &str) -> Option<Self> {
        if let Key::Property(prop) = key {
            match prop.patch_or_prop() {
                AddressBookProperty::Id => {
                    parse_ref(value, AddressBookValue::Id, AddressBookValue::IdReference)
                }
                _ => None,
            }
        } else {
            None
        }
    }

    value_text!();
}

impl AddressBookValue {
    pub fn text(&self) -> Text<'_> {
        match self {
            AddressBookValue::Id(id) => Text::Id(*id),
            AddressBookValue::IdReference(r) => Text::Reference(r),
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct AddressBookSetArguments {
    pub on_destroy_remove_contents: Option<bool>,
    pub on_success_set_is_default: Option<MaybeIdReference<Id>>,
}

impl<'de> DeserializeArguments<'de> for AddressBookSetArguments {
    fn deserialize_argument<A>(&mut self, key: &str, map: &mut A) -> Result<(), A::Error>
    where
        A: serde::de::MapAccess<'de>,
    {
        hashify::fnc_map!(key.as_bytes(),
            b"onDestroyRemoveContents" => {
                self.on_destroy_remove_contents = map.next_value()?;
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
pub enum AddressBookFilter {
    Metadata(MetadataFilter),
    _T(String),
}

impl<'de> DeserializeArguments<'de> for AddressBookFilter {
    fn deserialize_argument<A>(&mut self, key: &str, map: &mut A) -> Result<(), A::Error>
    where
        A: serde::de::MapAccess<'de>,
    {
        *self = match MetadataFilter::try_deserialize(key, map)? {
            Some(filter) => AddressBookFilter::Metadata(filter),
            None => {
                let _ = map.next_value::<serde::de::IgnoredAny>()?;
                AddressBookFilter::_T(key.to_string())
            }
        };

        Ok(())
    }
}

impl Default for AddressBookFilter {
    fn default() -> Self {
        AddressBookFilter::_T("".to_string())
    }
}

impl JmapObject for AddressBook {
    type Property = AddressBookProperty;

    type Element = AddressBookValue;

    type Id = Id;

    type Filter = AddressBookFilter;

    type Comparator = ();

    type GetArguments = ();

    type SetArguments<'de> = AddressBookSetArguments;

    type QueryArguments = ();

    type CopyArguments = ();

    type ParseArguments = ();

    const ID_PROPERTY: Self::Property = AddressBookProperty::Id;

    fn success_reference(
        arguments: &mut AddressBookSetArguments,
    ) -> Option<&mut MaybeIdReference<Id>> {
        arguments.on_success_set_is_default.as_mut()
    }
}

impl JmapSharedObject for AddressBook {
    type Right = AddressBookRight;

    const SHARE_WITH_PROPERTY: Self::Property = AddressBookProperty::ShareWith;
}

impl From<Id> for AddressBookValue {
    fn from(id: Id) -> Self {
        AddressBookValue::Id(id)
    }
}

jmap_object_ids!(AddressBookValue { id Id reference IdReference });

impl JmapRight for AddressBookRight {
    fn to_acl(&self) -> &'static [Acl] {
        match self {
            AddressBookRight::MayDelete => &[Acl::Delete],
            AddressBookRight::MayShare => &[Acl::Share],
            AddressBookRight::MaySetMetadata => &[Acl::ModifyMetadata],
            AddressBookRight::MayRead => &[Acl::Read, Acl::ReadItems],
            AddressBookRight::MayWrite => &[
                Acl::Modify,
                Acl::AddItems,
                Acl::ModifyItems,
                Acl::RemoveItems,
            ],
        }
    }

    fn all_rights() -> &'static [Self] {
        Self::ALL
    }
}

impl fmt::Display for AddressBookProperty {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.to_cow())
    }
}
