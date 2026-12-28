/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{
    object::{AnyId, JmapObject, JmapObjectId},
    types::date::UTCDate,
};
use jmap_tools::{Element, Key, Property};
use serde::{Serialize, Serializer};
use std::{borrow::Cow, str::FromStr};
use types::{id::Id, text::Text};

#[derive(Debug, Clone, Default)]
pub struct VacationResponse;

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum VacationResponseProperty {
    Id,
    IsEnabled,
    FromDate,
    ToDate,
    Subject,
    TextBody,
    HtmlBody,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum VacationResponseValue {
    Id(Id),
    Date(UTCDate),
}

static_property!(VacationResponseProperty {
    "id" => Id,
    "isEnabled" => IsEnabled,
    "fromDate" => FromDate,
    "toDate" => ToDate,
    "subject" => Subject,
    "textBody" => TextBody,
    "htmlBody" => HtmlBody,
});

impl Element for VacationResponseValue {
    type Property = VacationResponseProperty;

    fn try_parse<P>(key: &Key<'_, Self::Property>, value: &str) -> Option<Self> {
        if let Key::Property(prop) = key {
            match prop {
                VacationResponseProperty::Id => {
                    Id::from_str(value).ok().map(VacationResponseValue::Id)
                }
                VacationResponseProperty::FromDate | VacationResponseProperty::ToDate => {
                    UTCDate::from_str(value)
                        .ok()
                        .map(VacationResponseValue::Date)
                }
                _ => None,
            }
        } else {
            None
        }
    }

    value_text!(Date);
}

impl VacationResponseValue {
    pub fn text(&self) -> Text<'_> {
        match self {
            VacationResponseValue::Id(id) => Text::Id(*id),
            VacationResponseValue::Date(utcdate) => Text::Display(utcdate),
        }
    }
}

impl JmapObject for VacationResponse {
    type Property = VacationResponseProperty;

    type Element = VacationResponseValue;

    type Id = Id;

    type Filter = ();

    type Comparator = ();

    type GetArguments = ();

    type SetArguments<'de> = ();

    type QueryArguments = ();

    type CopyArguments = ();

    type ParseArguments = ();

    const ID_PROPERTY: Self::Property = VacationResponseProperty::Id;
}

impl From<Id> for VacationResponseValue {
    fn from(id: Id) -> Self {
        VacationResponseValue::Id(id)
    }
}

jmap_object_ids!(VacationResponseValue { id Id });

impl JmapObjectId for VacationResponseProperty {}
