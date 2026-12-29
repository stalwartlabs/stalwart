/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::object::{AnyId, JmapObject, JmapObjectId, pointer::PointerProperty};
use jmap_tools::{Element, JsonPointer, Key, PointerDepth, Property};
use serde::{Serialize, Serializer};
use std::{borrow::Cow, str::FromStr};
use types::{id::Id, text::Text};

#[derive(Debug, Clone, Default)]
pub struct Identity;

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IdentityProperty {
    Id,
    Name,
    Email,
    ReplyTo,
    Bcc,
    TextSignature,
    HtmlSignature,
    MayDelete,

    // Other
    Pointer(JsonPointer<IdentityProperty>),
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IdentityValue {
    Id(Id),
}

property_names!(IdentityProperty {
    "id" => Id,
    "name" => Name,
    "email" => Email,
    "replyTo" => ReplyTo,
    "bcc" => Bcc,
    "textSignature" => TextSignature,
    "htmlSignature" => HtmlSignature,
    "mayDelete" => MayDelete,
    dynamic {
        Pointer(pointer) => Text::Display(pointer),
    }
});

patch_property!(IdentityProperty);

impl Element for IdentityValue {
    type Property = IdentityProperty;

    fn try_parse<P>(key: &Key<'_, Self::Property>, value: &str) -> Option<Self> {
        if let Key::Property(prop) = key {
            match prop.patch_or_prop() {
                IdentityProperty::Id => Id::from_str(value).ok().map(IdentityValue::Id),
                _ => None,
            }
        } else {
            None
        }
    }

    value_text!();
}

impl IdentityValue {
    pub fn text(&self) -> Text<'_> {
        match self {
            IdentityValue::Id(id) => Text::Id(*id),
        }
    }
}

impl JmapObject for Identity {
    type Property = IdentityProperty;

    type Element = IdentityValue;

    type Id = Id;

    type Filter = ();

    type Comparator = ();

    type GetArguments = ();

    type SetArguments<'de> = ();

    type QueryArguments = ();

    type CopyArguments = ();

    type ParseArguments = ();

    const ID_PROPERTY: Self::Property = IdentityProperty::Id;
}

impl From<Id> for IdentityValue {
    fn from(id: Id) -> Self {
        IdentityValue::Id(id)
    }
}

jmap_object_ids!(IdentityValue { id Id });

impl JmapObjectId for IdentityProperty {}
