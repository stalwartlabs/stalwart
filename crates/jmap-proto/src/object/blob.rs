/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{
    object::{AnyId, JmapObject, JmapObjectId, parse_ref},
    request::deserialize::DeserializeArguments,
};
use jmap_tools::{Element, Key, Property};
use serde::{Serialize, Serializer};
use std::{borrow::Cow, str::FromStr};
use types::{blob::BlobId, text::Text};

#[derive(Debug, Clone, Default)]
pub struct Blob;

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum BlobProperty {
    Id,
    BlobId,
    Type,
    Size,
    Digest(DigestProperty),
    Data(DataProperty),
    IsEncodingProblem,
    IsTruncated,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DigestProperty {
    Sha,
    Sha256,
    Sha512,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DataProperty {
    AsText,
    AsBase64,
    Default,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum BlobValue {
    BlobId(Box<BlobId>),
    IdReference(String),
}

const _: () = assert!(size_of::<BlobValue>() <= 24);

static_property!(BlobProperty {
    "id" => Id,
    "blobId" => BlobId,
    "type" => Type,
    "size" => Size,
    "digest:sha" => Digest(DigestProperty::Sha),
    "digest:sha-256" => Digest(DigestProperty::Sha256),
    "digest:sha-512" => Digest(DigestProperty::Sha512),
    "data:asText" => Data(DataProperty::AsText),
    "data:asBase64" => Data(DataProperty::AsBase64),
    "data" => Data(DataProperty::Default),
    "isEncodingProblem" => IsEncodingProblem,
    "isTruncated" => IsTruncated,
});

impl Element for BlobValue {
    type Property = BlobProperty;

    fn try_parse<P>(key: &Key<'_, Self::Property>, value: &str) -> Option<Self> {
        if let Key::Property(prop) = key {
            match prop {
                BlobProperty::BlobId => parse_ref(
                    value,
                    |id| BlobValue::BlobId(Box::new(id)),
                    BlobValue::IdReference,
                ),
                _ => None,
            }
        } else {
            None
        }
    }

    value_text!();
}

impl BlobValue {
    pub fn text(&self) -> Text<'_> {
        match self {
            BlobValue::BlobId(blob_id) => Text::Display(blob_id),
            BlobValue::IdReference(r) => Text::Reference(r),
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct BlobGetArguments {
    pub offset: Option<usize>,
    pub length: Option<usize>,
}

impl<'de> DeserializeArguments<'de> for BlobGetArguments {
    fn deserialize_argument<A>(&mut self, key: &str, map: &mut A) -> Result<(), A::Error>
    where
        A: serde::de::MapAccess<'de>,
    {
        hashify::fnc_map!(key.as_bytes(),
             b"offset" => {
                self.offset = map.next_value()?;
            },
            b"length" => {
                self.length = map.next_value()?;
            },
            _ => {
                let _ = map.next_value::<serde::de::IgnoredAny>()?;
            }
        );

        Ok(())
    }
}

impl JmapObject for Blob {
    type Property = BlobProperty;

    type Element = BlobValue;

    type Id = BlobId;

    type Filter = ();

    type Comparator = ();

    type GetArguments = BlobGetArguments;

    type SetArguments<'de> = ();

    type QueryArguments = ();

    type CopyArguments = ();

    type ParseArguments = ();

    const ID_PROPERTY: Self::Property = BlobProperty::Id;
}

impl From<BlobId> for BlobValue {
    fn from(id: BlobId) -> Self {
        BlobValue::BlobId(id.into())
    }
}

jmap_object_ids!(BlobValue { blob BlobId reference IdReference });

impl JmapObjectId for BlobProperty {}
