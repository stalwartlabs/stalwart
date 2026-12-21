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
};
use jmap_tools::{Element, JsonPointer, JsonPointerItem, Key, PointerDepth, Property};
use serde::{Serialize, Serializer};
use std::{borrow::Cow, str::FromStr};
use types::{acl::Acl, id::Id, special_use::SpecialUse, text::Text};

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
    Role(SpecialUse),
}

impl Property for AddressBookProperty {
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
                AddressBookProperty::ShareWith => {
                    Id::from_str(value).ok().map(AddressBookProperty::IdValue)
                }
                _ => AddressBookProperty::parse_nested_name(value),
            },
            Some(_) => AddressBookProperty::parse_nested_name(value),
            None => AddressBookProperty::parse(value, Some(depth)),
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

impl AddressBookRight {
    pub fn as_str(&self) -> &'static str {
        match self {
            AddressBookRight::MayRead => "mayRead",
            AddressBookRight::MayWrite => "mayWrite",
            AddressBookRight::MayShare => "mayShare",
            AddressBookRight::MayDelete => "mayDelete",
            AddressBookRight::MaySetMetadata => "maySetMetadata",
        }
    }
}

impl Element for AddressBookValue {
    type Property = AddressBookProperty;

    fn try_parse<P>(key: &Key<'_, Self::Property>, value: &str) -> Option<Self> {
        if let Key::Property(prop) = key {
            match prop.patch_or_prop() {
                AddressBookProperty::Id => match parse_ref(value) {
                    MaybeReference::Value(v) => Some(AddressBookValue::Id(v)),
                    MaybeReference::Reference(v) => Some(AddressBookValue::IdReference(v)),
                    MaybeReference::ParseError => None,
                },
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
        self.text().serialize(serializer)
    }
}

impl AddressBookValue {
    pub fn text(&self) -> Text<'_> {
        match self {
            AddressBookValue::Id(id) => Text::Id(*id),
            AddressBookValue::IdReference(r) => Text::Reference(r),
            AddressBookValue::Role(special_use) => {
                Text::Static(special_use.as_str().unwrap_or_default())
            }
        }
    }
}

impl AddressBookProperty {
    pub fn text(&self) -> Text<'_> {
        Text::Static(match self {
            AddressBookProperty::Id => "id",
            AddressBookProperty::Name => "name",
            AddressBookProperty::Description => "description",
            AddressBookProperty::SortOrder => "sortOrder",
            AddressBookProperty::IsDefault => "isDefault",
            AddressBookProperty::IsSubscribed => "isSubscribed",
            AddressBookProperty::ShareWith => "shareWith",
            AddressBookProperty::MyRights => "myRights",
            AddressBookProperty::Metadata => "metadata",
            AddressBookProperty::PrivateMetadata => "privateMetadata",
            AddressBookProperty::Rights(addressbook_right) => addressbook_right.as_str(),
            AddressBookProperty::Pointer(json_pointer) => return Text::Display(json_pointer),
            AddressBookProperty::IdValue(id) => return Text::Id(*id),
        })
    }

    fn has_dynamic_text(&self) -> bool {
        matches!(
            self,
            AddressBookProperty::Pointer(_) | AddressBookProperty::IdValue(_)
        )
    }

    property_names!(
        AddressBookProperty,
        "id" => AddressBookProperty::Id,
        "name" => AddressBookProperty::Name,
        "description" => AddressBookProperty::Description,
        "sortOrder" => AddressBookProperty::SortOrder,
        "isDefault" => AddressBookProperty::IsDefault,
        "isSubscribed" => AddressBookProperty::IsSubscribed,
        "shareWith" => AddressBookProperty::ShareWith,
        "myRights" => AddressBookProperty::MyRights,
        "mayRead" => AddressBookProperty::Rights(AddressBookRight::MayRead),
        "mayWrite" => AddressBookProperty::Rights(AddressBookRight::MayWrite),
        "mayShare" => AddressBookProperty::Rights(AddressBookRight::MayShare),
        "mayDelete" => AddressBookProperty::Rights(AddressBookRight::MayDelete),
        "maySetMetadata" => AddressBookProperty::Rights(AddressBookRight::MaySetMetadata),
    );

    fn parse(value: &str, patch_depth: Option<PointerDepth>) -> Option<Self> {
        AddressBookProperty::parse_name(value).or_else(|| {
            patch_depth
                .filter(|_| value.contains('/'))
                .and_then(|depth| JsonPointer::parse_nested(value, depth))
                .map(AddressBookProperty::Pointer)
        })
    }

    fn patch_or_prop(&self) -> &AddressBookProperty {
        if let AddressBookProperty::Pointer(ptr) = self
            && let Some(JsonPointerItem::Key(Key::Property(prop))) = ptr.last()
        {
            prop
        } else {
            self
        }
    }
}

impl MetadataProperty for AddressBookProperty {
    fn as_metadata_root(&self) -> Option<MetadataRoot> {
        match self {
            AddressBookProperty::Metadata => Some(MetadataRoot::Shared),
            AddressBookProperty::PrivateMetadata => Some(MetadataRoot::Private),
            _ => None,
        }
    }

    fn as_pointer(&self) -> Option<&JsonPointer<Self>> {
        match self {
            AddressBookProperty::Pointer(pointer) => Some(pointer),
            _ => None,
        }
    }

    fn from_metadata_root(root: MetadataRoot) -> Self {
        match root {
            MetadataRoot::Shared => AddressBookProperty::Metadata,
            MetadataRoot::Private => AddressBookProperty::PrivateMetadata,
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

impl FromStr for AddressBookProperty {
    type Err = ();

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        AddressBookProperty::parse(s, None)
            .or_else(|| {
                MetadataRoot::from_selector(s)
                    .map(|_| AddressBookProperty::Pointer(JsonPointer::parse(s)))
            })
            .ok_or(())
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
}

impl JmapSharedObject for AddressBook {
    type Right = AddressBookRight;

    const SHARE_WITH_PROPERTY: Self::Property = AddressBookProperty::ShareWith;
}

impl From<Id> for AddressBookProperty {
    fn from(id: Id) -> Self {
        AddressBookProperty::IdValue(id)
    }
}

impl TryFrom<AddressBookProperty> for Id {
    type Error = ();

    fn try_from(value: AddressBookProperty) -> Result<Self, Self::Error> {
        if let AddressBookProperty::IdValue(id) = value {
            Ok(id)
        } else {
            Err(())
        }
    }
}

impl TryFrom<AddressBookProperty> for AddressBookRight {
    type Error = ();

    fn try_from(value: AddressBookProperty) -> Result<Self, Self::Error> {
        if let AddressBookProperty::Rights(right) = value {
            Ok(right)
        } else {
            Err(())
        }
    }
}

impl From<Id> for AddressBookValue {
    fn from(id: Id) -> Self {
        AddressBookValue::Id(id)
    }
}

impl JmapObjectId for AddressBookValue {
    fn as_id(&self) -> Option<Id> {
        if let AddressBookValue::Id(id) = self {
            Some(*id)
        } else {
            None
        }
    }

    fn as_any_id(&self) -> Option<AnyId> {
        if let AddressBookValue::Id(id) = self {
            Some(AnyId::Id(*id))
        } else {
            None
        }
    }

    fn as_id_ref(&self) -> Option<&str> {
        if let AddressBookValue::IdReference(r) = self {
            Some(r)
        } else {
            None
        }
    }

    fn try_set_id(&mut self, new_id: AnyId) -> bool {
        if let AnyId::Id(new_id) = new_id {
            *self = AddressBookValue::Id(new_id);
            return true;
        }
        false
    }
}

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
        &[
            AddressBookRight::MayRead,
            AddressBookRight::MayWrite,
            AddressBookRight::MayDelete,
            AddressBookRight::MayShare,
            AddressBookRight::MaySetMetadata,
        ]
    }
}

impl From<AddressBookRight> for AddressBookProperty {
    fn from(right: AddressBookRight) -> Self {
        AddressBookProperty::Rights(right)
    }
}

impl JmapObjectId for AddressBookProperty {
    fn as_id(&self) -> Option<Id> {
        if let AddressBookProperty::IdValue(id) = self {
            Some(*id)
        } else {
            None
        }
    }

    fn as_any_id(&self) -> Option<AnyId> {
        if let AddressBookProperty::IdValue(id) = self {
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
            *self = AddressBookProperty::IdValue(new_id);
            return true;
        }
        false
    }
}

impl std::fmt::Display for AddressBookProperty {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.to_cow())
    }
}
