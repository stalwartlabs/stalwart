/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::request::{deserialize::DeserializeArguments, reference::MaybeIdReference};
use jmap_tools::{Element, Key, Map, Null, Property, Value};
use serde::Serialize;
use std::{
    fmt::{self, Debug},
    str::FromStr,
};
use types::{acl::Acl, blob::BlobId, id::Id};
use utils::{map::bitmap::Bitmap, text::CowStr};

#[macro_use]
mod macros;

pub mod addressbook;
pub mod blob;
pub mod calendar;
pub mod calendar_event;
pub mod calendar_event_notification;
pub mod contact;
pub mod email;
pub mod email_submission;
pub mod file_node;
pub mod identity;
#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../../stalwart-tests/unit/jmap-proto/src/object/key_tests.rs"]
mod key_tests;
pub mod mailbox;
pub mod mdn;
pub mod metadata;
pub mod participant_identity;
pub mod pointer;
pub mod principal;
pub mod push_subscription;
pub mod quota;
pub mod registry;
pub mod search_snippet;
pub mod share_notification;
pub mod sieve;
pub mod thread;
pub mod vacation_response;

pub trait JmapObject: fmt::Debug {
    type Property: Property + JmapObjectId + FromStr + Debug + Sync + Send;
    type Element: Element<Property = Self::Property> + JmapObjectId + Debug + Sync + Send;
    type Id: FromStr + TryFrom<AnyId> + Into<Self::Element> + Serialize + Debug + Sync + Send;

    type Filter: Default + for<'de> DeserializeArguments<'de> + Debug + Sync + Send;
    type Comparator: Default + for<'de> DeserializeArguments<'de> + Debug + Sync + Send;

    type GetArguments: Default + for<'de> DeserializeArguments<'de> + Debug + Sync + Send;
    type SetArguments<'de>: Default + DeserializeArguments<'de> + Debug + Sync + Send;
    type QueryArguments: Default + for<'de> DeserializeArguments<'de> + Debug + Sync + Send;
    type CopyArguments: Default + for<'de> DeserializeArguments<'de> + Debug + Sync + Send;
    type ParseArguments: Default + for<'de> DeserializeArguments<'de> + Debug + Sync + Send;

    const ID_PROPERTY: Self::Property;
    const SET_REFERENCE_DEPTH: usize = 1;
    const COPY_REFERENCE_DEPTH: usize = 2;
    const HAS_PARENT: bool = false;
    const REFERENCES_IN_STRINGS: bool = false;

    fn success_reference<'x>(
        _: &'x mut Self::SetArguments<'_>,
    ) -> Option<&'x mut MaybeIdReference<Id>> {
        None
    }

    fn is_empty_update(object: &Map<'_, Self::Property, Self::Element>, id: Id) -> bool {
        object.iter().all(|(key, value)| {
            matches!(key, Key::Property(property) if *property == Self::ID_PROPERTY)
                && value.is_id(id)
        })
    }
}

const EMBEDDED_BLOB_REFERENCE_DEPTH: usize = 8;

pub trait JmapSharedObject: JmapObject {
    type Right: JmapRight + Into<Self::Property> + Debug + Clone + Copy + Sync + Send;

    const SHARE_WITH_PROPERTY: Self::Property;
}

pub trait JmapRight: Clone + Copy + Sized + 'static {
    fn all_rights() -> &'static [Self];
    fn to_acl(&self) -> &'static [Acl];
    fn implied_by_acl(&self) -> &'static [Acl] {
        &[]
    }
    fn is_granted(&self, acls: &Bitmap<Acl>) -> bool {
        let is_granted = |required: &[Acl]| required.iter().all(|acl| acls.contains(*acl));
        is_granted(self.to_acl())
            || (!self.implied_by_acl().is_empty() && is_granted(self.implied_by_acl()))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(untagged)]
pub enum AnyId {
    Id(Id),
    BlobId(BlobId),
}

pub trait JmapObjectId {
    fn as_id(&self) -> Option<Id> {
        None
    }

    fn as_any_id(&self) -> Option<AnyId> {
        self.as_id().map(AnyId::Id)
    }

    fn as_id_ref(&self) -> Option<&str> {
        None
    }

    fn try_set_id(&mut self, _: AnyId) -> bool {
        false
    }
}

pub trait IdValue {
    fn is_id(&self, id: Id) -> bool;
}

impl<P: Property, E: Element + JmapObjectId> IdValue for Value<'_, P, E> {
    fn is_id(&self, id: Id) -> bool {
        match self {
            Value::Element(element) => element.as_id() == Some(id),
            Value::Str(value) => Id::from_str(value).is_ok_and(|value| value == id),
            _ => false,
        }
    }
}

fn parse_ref<T: FromStr, V>(
    value: &str,
    id: impl FnOnce(T) -> V,
    reference: impl FnOnce(String) -> V,
) -> Option<V> {
    if let Some(name) = value.strip_prefix('#') {
        Some(reference(name.to_string()))
    } else {
        T::from_str(value).ok().map(id)
    }
}

impl From<Id> for AnyId {
    fn from(value: Id) -> Self {
        AnyId::Id(value)
    }
}

impl From<BlobId> for AnyId {
    fn from(value: BlobId) -> Self {
        AnyId::BlobId(value)
    }
}

impl TryFrom<AnyId> for Id {
    type Error = ();

    fn try_from(value: AnyId) -> Result<Self, Self::Error> {
        if let AnyId::Id(id) = value {
            Ok(id)
        } else {
            Err(())
        }
    }
}

impl TryFrom<AnyId> for BlobId {
    type Error = ();

    fn try_from(value: AnyId) -> Result<Self, Self::Error> {
        if let AnyId::BlobId(id) = value {
            Ok(id)
        } else {
            Err(())
        }
    }
}

impl<'de> serde::Deserialize<'de> for AnyId {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let CowStr(value) = CowStr::deserialize(deserializer)?;
        if let Some(blob_id) = BlobId::from_base32(value.as_bytes()) {
            Ok(AnyId::BlobId(blob_id))
        } else if let Ok(id) = Id::from_str(&value) {
            Ok(AnyId::Id(id))
        } else {
            Err(serde::de::Error::custom(format!(
                "Invalid AnyId: {}",
                value
            )))
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize)]
pub struct NullObject;

impl JmapObject for NullObject {
    type Property = Null;
    type Element = Null;
    type Id = Null;

    type Filter = ();
    type Comparator = ();

    type GetArguments = ();
    type SetArguments<'de> = ();
    type QueryArguments = ();
    type CopyArguments = ();
    type ParseArguments = ();

    const ID_PROPERTY: Self::Property = Null;
}

impl JmapRight for Null {
    fn all_rights() -> &'static [Self] {
        &[]
    }

    fn to_acl(&self) -> &'static [Acl] {
        &[]
    }
}

impl FromStr for NullObject {
    type Err = ();

    fn from_str(_: &str) -> Result<Self, Self::Err> {
        Err(())
    }
}

impl JmapObjectId for Null {}

impl TryFrom<AnyId> for Null {
    type Error = ();

    fn try_from(_: AnyId) -> Result<Self, Self::Error> {
        Err(())
    }
}
