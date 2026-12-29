/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::object::{AnyId, JmapObject, JmapObjectId};
use jmap_tools::{Element, Key, Property};
use serde::{Serialize, Serializer};
use std::{borrow::Cow, str::FromStr};
use types::{id::Id, text::Text};

#[derive(Debug, Clone, Default)]
pub struct Thread;

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ThreadProperty {
    Id,
    EmailIds,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ThreadValue {
    Id(Id),
}

static_property!(ThreadProperty {
    "id" => Id,
    "emailIds" => EmailIds,
});

impl Element for ThreadValue {
    type Property = ThreadProperty;

    fn try_parse<P>(key: &Key<'_, Self::Property>, value: &str) -> Option<Self> {
        if let Key::Property(_) = key {
            Id::from_str(value).ok().map(ThreadValue::Id)
        } else {
            None
        }
    }

    value_text!();
}

impl ThreadValue {
    pub fn text(&self) -> Text<'_> {
        match self {
            ThreadValue::Id(id) => Text::Id(*id),
        }
    }
}

impl JmapObject for Thread {
    type Property = ThreadProperty;

    type Element = ThreadValue;

    type Id = Id;

    type Filter = ();

    type Comparator = ();

    type GetArguments = ();

    type SetArguments<'de> = ();

    type QueryArguments = ();

    type CopyArguments = ();

    type ParseArguments = ();

    const ID_PROPERTY: Self::Property = ThreadProperty::Id;
}

impl From<Id> for ThreadValue {
    fn from(id: Id) -> Self {
        ThreadValue::Id(id)
    }
}

jmap_object_ids!(ThreadValue { id Id });

impl JmapObjectId for ThreadProperty {}
