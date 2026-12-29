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
    types::date::UTCDate,
};
use calcard::jscontact::{JSContactProperty, JSContactValue};
use jmap_tools::{JsonPointer, JsonPointerItem, Key};
use std::borrow::Cow;
use types::{blob::BlobId, id::Id};
use utils::text::CowStr;

#[derive(Debug, Clone, Default)]
pub struct ContactCard;

impl JmapObject for ContactCard {
    type Property = JSContactProperty<Id>;

    type Element = JSContactValue<Id, BlobId>;

    type Id = Id;

    type Filter = ContactCardFilter;

    type Comparator = ContactCardComparator;

    type GetArguments = ();

    type SetArguments<'de> = ();

    type QueryArguments = ();

    type CopyArguments = ();

    type ParseArguments = ();

    const ID_PROPERTY: Self::Property = JSContactProperty::Id;
    const SET_REFERENCE_DEPTH: usize = EMBEDDED_BLOB_REFERENCE_DEPTH;
    const COPY_REFERENCE_DEPTH: usize = EMBEDDED_BLOB_REFERENCE_DEPTH;
}

jmap_object_ids!(JSContactValue<Id, BlobId> { id Id blob BlobId reference IdReference });

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ContactCardFilter {
    InAddressBook(MaybeInvalid<Id>),
    Uid(String),
    HasMember(String),
    Kind(String),
    CreatedBefore(UTCDate),
    CreatedAfter(UTCDate),
    UpdatedBefore(UTCDate),
    UpdatedAfter(UTCDate),
    Text(String),
    Name(String),
    NameGiven(String),
    NameSurname(String),
    NameSurname2(String),
    Nickname(String),
    Organization(String),
    Email(String),
    Phone(String),
    OnlineService(String),
    Address(String),
    Note(String),
    Metadata(MetadataFilter),
    _T(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ContactCardComparator {
    Created,
    Updated,
    NameGiven,
    NameSurname,
    NameSurname2,
    _T(String),
}

impl<'de> DeserializeArguments<'de> for ContactCardFilter {
    fn deserialize_argument<A>(&mut self, key: &str, map: &mut A) -> Result<(), A::Error>
    where
        A: serde::de::MapAccess<'de>,
    {
        hashify::fnc_map!(key.as_bytes(),
            b"inAddressBook" => {
                *self = ContactCardFilter::InAddressBook(map.next_value()?);
            },
            b"uid" => {
                *self = ContactCardFilter::Uid(map.next_value()?);
            },
            b"hasMember" => {
                *self = ContactCardFilter::HasMember(map.next_value()?);
            },
            b"kind" => {
                *self = ContactCardFilter::Kind(map.next_value()?);
            },
            b"createdBefore" => {
                *self = ContactCardFilter::CreatedBefore(map.next_value()?);
            },
            b"createdAfter" => {
                *self = ContactCardFilter::CreatedAfter(map.next_value()?);
            },
            b"updatedBefore" => {
                *self = ContactCardFilter::UpdatedBefore(map.next_value()?);
            },
            b"updatedAfter" => {
                *self = ContactCardFilter::UpdatedAfter(map.next_value()?);
            },
            b"text" => {
                *self = ContactCardFilter::Text(next_lowercase_value(map)?);
            },
            b"name" => {
                *self = ContactCardFilter::Name(next_lowercase_value(map)?);
            },
            b"name/given" => {
                *self = ContactCardFilter::NameGiven(next_lowercase_value(map)?);
            },
            b"name/surname" => {
                *self = ContactCardFilter::NameSurname(next_lowercase_value(map)?);
            },
            b"name/surname2" => {
                *self = ContactCardFilter::NameSurname2(next_lowercase_value(map)?);
            },
            b"nickname" => {
                *self = ContactCardFilter::Nickname(next_lowercase_value(map)?);
            },
            b"organization" => {
                *self = ContactCardFilter::Organization(next_lowercase_value(map)?);
            },
            b"email" => {
                *self = ContactCardFilter::Email(next_lowercase_value(map)?);
            },
            b"phone" => {
                *self = ContactCardFilter::Phone(next_lowercase_value(map)?);
            },
            b"onlineService" => {
                *self = ContactCardFilter::OnlineService(next_lowercase_value(map)?);
            },
            b"address" => {
                *self = ContactCardFilter::Address(next_lowercase_value(map)?);
            },
            b"note" => {
                *self = ContactCardFilter::Note(next_lowercase_value(map)?);
            },
            _ => {
                *self = match MetadataFilter::try_deserialize(key, map)? {
                    Some(filter) => ContactCardFilter::Metadata(filter),
                    None => {
                        let _ = map.next_value::<serde::de::IgnoredAny>()?;
                        ContactCardFilter::_T(key.to_string())
                    }
                };
            }
        );
        Ok(())
    }
}

impl<'de> DeserializeArguments<'de> for ContactCardComparator {
    fn deserialize_argument<A>(&mut self, key: &str, map: &mut A) -> Result<(), A::Error>
    where
        A: serde::de::MapAccess<'de>,
    {
        if key == "property" {
            let value = map.next_value::<CowStr>()?.0;
            hashify::fnc_map!(value.as_bytes(),
                b"created" => {
                    *self = ContactCardComparator::Created;
                },
                b"updated" => {
                    *self = ContactCardComparator::Updated;
                },
                b"name/given" => {
                    *self = ContactCardComparator::NameGiven;
                },
                b"name/surname" => {
                    *self = ContactCardComparator::NameSurname;
                },
                b"name/surname2" => {
                    *self = ContactCardComparator::NameSurname2;
                },
                _ => {
                    *self = ContactCardComparator::_T(value.into_owned());
                }
            );
        } else {
            let _ = map.next_value::<serde::de::IgnoredAny>()?;
        }
        Ok(())
    }
}

impl ContactCardFilter {
    pub fn into_string(self) -> Cow<'static, str> {
        match self {
            ContactCardFilter::InAddressBook(_) => "inAddressBook",
            ContactCardFilter::Uid(_) => "uid",
            ContactCardFilter::HasMember(_) => "hasMember",
            ContactCardFilter::Kind(_) => "kind",
            ContactCardFilter::CreatedBefore(_) => "createdBefore",
            ContactCardFilter::CreatedAfter(_) => "createdAfter",
            ContactCardFilter::UpdatedBefore(_) => "updatedBefore",
            ContactCardFilter::UpdatedAfter(_) => "updatedAfter",
            ContactCardFilter::Text(_) => "text",
            ContactCardFilter::Name(_) => "name",
            ContactCardFilter::NameGiven(_) => "name/given",
            ContactCardFilter::NameSurname(_) => "name/surname",
            ContactCardFilter::NameSurname2(_) => "name/surname2",
            ContactCardFilter::Nickname(_) => "nickname",
            ContactCardFilter::Organization(_) => "organization",
            ContactCardFilter::Email(_) => "email",
            ContactCardFilter::Phone(_) => "phone",
            ContactCardFilter::OnlineService(_) => "onlineService",
            ContactCardFilter::Address(_) => "address",
            ContactCardFilter::Note(_) => "note",
            ContactCardFilter::Metadata(filter) => filter.as_str(),
            ContactCardFilter::_T(s) => return Cow::Owned(s),
        }
        .into()
    }
}

impl ContactCardComparator {
    pub fn into_string(self) -> Cow<'static, str> {
        match self {
            ContactCardComparator::Created => "created",
            ContactCardComparator::Updated => "updated",
            ContactCardComparator::NameGiven => "name/given",
            ContactCardComparator::NameSurname => "name/surname",
            ContactCardComparator::NameSurname2 => "name/surname2",
            ContactCardComparator::_T(s) => return Cow::Owned(s),
        }
        .into()
    }
}

impl Default for ContactCardFilter {
    fn default() -> Self {
        ContactCardFilter::_T(String::new())
    }
}

impl Default for ContactCardComparator {
    fn default() -> Self {
        ContactCardComparator::_T(String::new())
    }
}

metadata_property!(JSContactProperty<Id>);

jmap_pointer_ids!(JSContactProperty<Id>, AddressBookIds);
