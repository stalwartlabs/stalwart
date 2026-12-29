/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::{
    Collation, MatchType,
    property::{DavProperty, DavValue, LockScope, LockType},
    response::Ace,
};
use crate::{Condition, Depth};
use calcard::{
    icalendar::{ICalendarComponentType, ICalendarParameterName, ICalendarProperty},
    vcard::{VCardParameterName, VCardProperty},
};
use std::fmt;
use types::{TimeRange, metadata::XmlValue};

#[derive(Debug, Clone, PartialEq, Eq, Default)]
#[cfg_attr(
    all(test, stalwart_tests),
    derive(serde::Serialize, serde::Deserialize)
)]
#[cfg_attr(all(test, stalwart_tests), serde(tag = "type", content = "data"))]
pub enum PropFind {
    #[default]
    PropName,
    AllProp(Vec<DavProperty>),
    Prop(Vec<DavProperty>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(
    all(test, stalwart_tests),
    derive(serde::Serialize, serde::Deserialize)
)]
pub struct PropertyUpdate {
    pub ops: Vec<PropertyUpdateOp>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(
    all(test, stalwart_tests),
    derive(serde::Serialize, serde::Deserialize)
)]
pub enum PropertyUpdateOp {
    Set(DavPropertyValue),
    Remove(DavProperty),
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(
    all(test, stalwart_tests),
    derive(serde::Serialize, serde::Deserialize)
)]
pub struct DavPropertyValue {
    pub property: DavProperty,
    pub value: DavValue,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(
    all(test, stalwart_tests),
    derive(serde::Serialize, serde::Deserialize)
)]
pub struct MkCol {
    pub is_mkcalendar: bool,
    pub props: Vec<DavPropertyValue>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(
    all(test, stalwart_tests),
    derive(serde::Serialize, serde::Deserialize)
)]
pub struct LockInfo {
    pub lock_scope: LockScope,
    pub lock_type: LockType,
    pub owner: Option<XmlValue<'static>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(
    all(test, stalwart_tests),
    derive(serde::Serialize, serde::Deserialize)
)]
#[cfg_attr(all(test, stalwart_tests), serde(tag = "type"))]
pub enum Report {
    AddressbookQuery(AddressbookQuery),
    AddressbookMultiGet(MultiGet),
    CalendarQuery(CalendarQuery),
    CalendarMultiGet(MultiGet),
    FreeBusyQuery(FreeBusyQuery),
    SyncCollection(SyncCollection),
    ExpandProperty(ExpandProperty),
    AclPrincipalPropSet(AclPrincipalPropSet),
    PrincipalMatch(PrincipalMatch),
    PrincipalPropertySearch(PrincipalPropertySearch),
    PrincipalSearchPropertySet,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(
    all(test, stalwart_tests),
    derive(serde::Serialize, serde::Deserialize)
)]
pub struct ExpandProperty {
    pub properties: Vec<ExpandPropertyItem>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(
    all(test, stalwart_tests),
    derive(serde::Serialize, serde::Deserialize)
)]
pub struct ExpandPropertyItem {
    pub property: DavProperty,
    pub depth: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(
    all(test, stalwart_tests),
    derive(serde::Serialize, serde::Deserialize)
)]
pub struct AddressbookQuery {
    pub properties: PropFind,
    pub filter: CardFilter,
    pub limit: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(
    all(test, stalwart_tests),
    derive(serde::Serialize, serde::Deserialize)
)]
pub struct VCardPropertyWithGroup {
    pub name: VCardProperty,
    pub group: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(
    all(test, stalwart_tests),
    derive(serde::Serialize, serde::Deserialize)
)]
pub struct CalendarQuery {
    pub properties: PropFind,
    pub filter: Option<CompFilter>,
    pub timezone: Timezone,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(
    all(test, stalwart_tests),
    derive(serde::Serialize, serde::Deserialize)
)]
#[cfg_attr(all(test, stalwart_tests), serde(tag = "type", content = "data"))]
pub enum Timezone {
    Name(String),
    Id(String),
    None,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(
    all(test, stalwart_tests),
    derive(serde::Serialize, serde::Deserialize)
)]
pub struct FreeBusyQuery {
    pub range: Option<TimeRange>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(
    all(test, stalwart_tests),
    derive(serde::Serialize, serde::Deserialize)
)]
pub struct MultiGet {
    pub properties: PropFind,
    pub hrefs: Hrefs,
}

#[derive(Clone, Default, PartialEq, Eq)]
#[cfg_attr(
    all(test, stalwart_tests),
    derive(serde::Serialize, serde::Deserialize),
    serde(from = "Vec<String>", into = "Vec<String>")
)]
pub struct Hrefs {
    text: String,
    ends: Vec<usize>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(
    all(test, stalwart_tests),
    derive(serde::Serialize, serde::Deserialize)
)]
pub struct SyncCollection {
    pub sync_token: Option<String>,
    pub properties: PropFind,
    pub depth: Depth,
    pub limit: Option<u32>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[cfg_attr(
    all(test, stalwart_tests),
    derive(serde::Serialize, serde::Deserialize)
)]
pub enum FilterTest {
    #[default]
    AnyOf,
    AllOf,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(
    all(test, stalwart_tests),
    derive(serde::Serialize, serde::Deserialize)
)]
#[cfg_attr(all(test, stalwart_tests), serde(tag = "type", content = "data"))]
pub enum Presence<T> {
    IsNotDefined,
    IsDefined(T),
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(
    all(test, stalwart_tests),
    derive(serde::Serialize, serde::Deserialize)
)]
pub struct CompFilter {
    pub name: ICalendarComponentType,
    pub test: Presence<CompFilterMatch>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
#[cfg_attr(
    all(test, stalwart_tests),
    derive(serde::Serialize, serde::Deserialize)
)]
pub struct CompFilterMatch {
    pub time_range: Option<TimeRange>,
    pub prop_filters: Vec<CalendarPropFilter>,
    pub comp_filters: Vec<CompFilter>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(
    all(test, stalwart_tests),
    derive(serde::Serialize, serde::Deserialize)
)]
pub struct CalendarPropFilter {
    pub name: ICalendarProperty,
    pub test: Presence<CalendarPropMatch>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
#[cfg_attr(
    all(test, stalwart_tests),
    derive(serde::Serialize, serde::Deserialize)
)]
pub struct CalendarPropMatch {
    pub value: Option<PropValueMatch>,
    pub param_filters: Vec<ParamFilter<ICalendarParameterName>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(
    all(test, stalwart_tests),
    derive(serde::Serialize, serde::Deserialize)
)]
#[cfg_attr(all(test, stalwart_tests), serde(tag = "type", content = "data"))]
pub enum PropValueMatch {
    TimeRange(TimeRange),
    Text(TextMatch),
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(
    all(test, stalwart_tests),
    derive(serde::Serialize, serde::Deserialize)
)]
pub struct ParamFilter<P> {
    pub name: P,
    pub test: Presence<Option<TextMatch>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
#[cfg_attr(
    all(test, stalwart_tests),
    derive(serde::Serialize, serde::Deserialize)
)]
pub struct CardFilter {
    pub test: FilterTest,
    pub prop_filters: Vec<CardPropFilter>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(
    all(test, stalwart_tests),
    derive(serde::Serialize, serde::Deserialize)
)]
pub struct CardPropFilter {
    pub name: VCardPropertyWithGroup,
    pub test: Presence<CardPropMatch>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
#[cfg_attr(
    all(test, stalwart_tests),
    derive(serde::Serialize, serde::Deserialize)
)]
pub struct CardPropMatch {
    pub test: FilterTest,
    pub text_matches: Vec<TextMatch>,
    pub param_filters: Vec<ParamFilter<VCardParameterName>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(
    all(test, stalwart_tests),
    derive(serde::Serialize, serde::Deserialize)
)]
pub struct TextMatch {
    pub match_type: MatchType,
    pub value: String,
    pub collation: Collation,
    pub negate: bool,
    #[cfg_attr(all(test, stalwart_tests), serde(skip))]
    pub(crate) needle: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(
    all(test, stalwart_tests),
    derive(serde::Serialize, serde::Deserialize)
)]
pub struct Acl {
    pub aces: Vec<Ace>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(
    all(test, stalwart_tests),
    derive(serde::Serialize, serde::Deserialize)
)]
pub struct AclPrincipalPropSet {
    pub properties: Vec<DavProperty>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(
    all(test, stalwart_tests),
    derive(serde::Serialize, serde::Deserialize)
)]
pub struct PrincipalMatch {
    pub principal_properties: PrincipalMatchProperties,
    pub properties: Vec<DavProperty>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(
    all(test, stalwart_tests),
    derive(serde::Serialize, serde::Deserialize)
)]
pub enum PrincipalMatchProperties {
    Properties(Vec<DavProperty>),
    Self_,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(
    all(test, stalwart_tests),
    derive(serde::Serialize, serde::Deserialize)
)]
pub struct PrincipalPropertySearch {
    pub property_search: Vec<PropertySearch>,
    pub properties: Vec<DavProperty>,
    pub apply_to_principal_collection_set: bool,
    pub test: FilterTest,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(
    all(test, stalwart_tests),
    derive(serde::Serialize, serde::Deserialize)
)]
pub struct PropertySearch {
    pub properties: Vec<DavProperty>,
    pub match_: String,
}

impl PropertyUpdate {
    pub fn has_changes(&self) -> bool {
        !self.ops.is_empty()
    }

    pub fn changes_only(&self, is_included: impl Fn(&DavProperty) -> bool) -> bool {
        self.ops.iter().all(|op| is_included(op.property()))
    }
}

impl PropertyUpdateOp {
    pub fn property(&self) -> &DavProperty {
        match self {
            PropertyUpdateOp::Set(value) => &value.property,
            PropertyUpdateOp::Remove(property) => property,
        }
    }
}

impl FreeBusyQuery {
    pub fn new(start: i64, end: i64) -> Self {
        FreeBusyQuery {
            range: Some(TimeRange { start, end }),
        }
    }
}

impl Condition<'_> {
    pub fn is_none_match(&self) -> bool {
        match self {
            Condition::ETag { is_not, .. } | Condition::Exists { is_not } => *is_not,
            Condition::StateToken { .. } => false,
        }
    }
}

impl fmt::Debug for Hrefs {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_list().entries(self.iter()).finish()
    }
}

impl Hrefs {
    pub fn iter(&self) -> impl Iterator<Item = &str> {
        let mut start = 0;
        self.ends.iter().map(move |end| {
            let href = self.text.get(start..*end).unwrap_or_default();
            start = *end;
            href
        })
    }

    pub fn len(&self) -> usize {
        self.ends.len()
    }

    pub fn is_empty(&self) -> bool {
        self.ends.is_empty()
    }

    pub(crate) fn try_push<E>(
        &mut self,
        append: impl FnOnce(&mut String) -> Result<bool, E>,
    ) -> Result<(), E> {
        let start = self.text.len();
        if append(&mut self.text)? {
            self.ends.push(self.text.len());
        } else {
            self.text.truncate(start);
        }
        Ok(())
    }
}
