/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{
    object::JmapObject,
    request::deserialize::{DeserializeArguments, deserialize_request},
    types::state::State,
};
use serde::{
    Deserialize, Deserializer,
    de::{self, DeserializeSeed, MapAccess, SeqAccess, Visitor},
};
use std::fmt;
use types::id::Id;
use utils::text::CowStr;

#[derive(Debug, Clone)]
pub struct QueryRequest<T: JmapObject> {
    pub account_id: Id,
    pub filter: Vec<Filter<T::Filter>>,
    pub has_filter_operators: bool,
    pub sort: Option<Vec<Comparator<T::Comparator>>>,
    pub position: Option<i32>,
    pub anchor: Option<Id>,
    pub anchor_offset: Option<i32>,
    pub limit: Option<usize>,
    pub calculate_total: Option<bool>,
    pub arguments: T::QueryArguments,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct QueryResponse {
    #[serde(rename = "accountId")]
    pub account_id: Id,

    #[serde(rename = "queryState")]
    pub query_state: State,

    #[serde(rename = "canCalculateChanges")]
    pub can_calculate_changes: bool,

    #[serde(rename = "position")]
    pub position: i32,

    #[serde(rename = "ids")]
    pub ids: Vec<Id>,

    #[serde(rename = "total")]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub total: Option<usize>,

    #[serde(rename = "limit")]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub limit: Option<usize>,
}

#[derive(Clone, Debug, PartialEq, Eq, rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)]
pub enum Filter<T>
where
    T: for<'de> DeserializeArguments<'de> + Default,
{
    Property(T),
    And,
    Or,
    Not,
    Close,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Comparator<T>
where
    T: for<'de> DeserializeArguments<'de> + Default,
{
    pub is_ascending: bool,
    pub collation: Option<String>,
    pub property: T,
}

impl<'de, T: JmapObject> DeserializeArguments<'de> for QueryRequest<T> {
    fn deserialize_argument<A>(&mut self, key: &str, map: &mut A) -> Result<(), A::Error>
    where
        A: serde::de::MapAccess<'de>,
    {
        hashify::fnc_map!(key.as_bytes(),
            b"accountId" => {
                self.account_id = crate::request::deserialize_account_id(map)?;
            },
            b"filter" => {
                let FilterWrapper {
                    filter,
                    has_operators,
                } = map.next_value::<FilterWrapper<T::Filter>>()?;
                self.filter = filter;
                self.has_filter_operators = has_operators;
            },
            b"sort" => {
                self.sort = map.next_value()?;
            },
            b"calculateTotal" => {
                self.calculate_total = map.next_value()?;
            },
            b"position" => {
                self.position = map.next_value()?;
            },
            b"anchor" => {
                self.anchor = map
                    .next_value::<Option<crate::request::MaybeInvalid<Id>>>()?
                    .map(|anchor| anchor.try_unwrap().unwrap_or(Id::from(u64::MAX)));
            },
            b"anchorOffset" => {
                self.anchor_offset = map.next_value()?;
            },
            b"limit" => {
                self.limit = map.next_value()?;
            },
            _ => {
                self.arguments.deserialize_argument(key, map)?;
            }
        );

        Ok(())
    }
}

impl<'de, T: JmapObject> Deserialize<'de> for QueryRequest<T> {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        deserialize_request(deserializer)
    }
}

impl<T: JmapObject> Default for QueryRequest<T> {
    fn default() -> Self {
        Self {
            account_id: Id::default(),
            filter: vec![],
            has_filter_operators: false,
            sort: None,
            position: None,
            anchor: None,
            anchor_offset: None,
            limit: None,
            calculate_total: None,
            arguments: T::QueryArguments::default(),
        }
    }
}

impl<T: JmapObject> QueryRequest<T> {
    pub fn matches_nothing(&self) -> bool {
        matches!(self.filter.as_slice(), [Filter::Or, Filter::Close])
    }
}

struct FilterMapCollector<'x, T: 'x>(&'x mut Vec<Filter<T>>)
where
    T: for<'de> DeserializeArguments<'de> + Default;

struct FilterListCollector<'x, T: 'x>
where
    T: for<'de> DeserializeArguments<'de> + Default,
{
    filter: &'x mut Vec<Filter<T>>,
    conditions: &'x mut ParsedConditions,
}

#[derive(Debug)]
pub struct FilterWrapper<T>
where
    T: for<'de> DeserializeArguments<'de> + Default,
{
    pub filter: Vec<Filter<T>>,
    pub has_operators: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FilterOutcome {
    Always,
    Never,
    Depends,
}

struct ParsedFilter {
    outcome: FilterOutcome,
    is_operator: bool,
}

#[derive(Default)]
struct ParsedConditions {
    has_always: bool,
    has_never: bool,
    has_depends: bool,
}

impl ParsedFilter {
    const EMPTY: ParsedFilter = ParsedFilter {
        outcome: FilterOutcome::Always,
        is_operator: false,
    };
}

impl ParsedConditions {
    fn insert(&mut self, outcome: FilterOutcome) {
        match outcome {
            FilterOutcome::Always => self.has_always = true,
            FilterOutcome::Never => self.has_never = true,
            FilterOutcome::Depends => self.has_depends = true,
        }
    }

    fn outcome<T>(&self, operator: &Filter<T>) -> FilterOutcome
    where
        T: for<'de> DeserializeArguments<'de> + Default,
    {
        let (decisive, decided, otherwise) = match operator {
            Filter::Or => (self.has_always, FilterOutcome::Always, FilterOutcome::Never),
            Filter::Not => (self.has_always, FilterOutcome::Never, FilterOutcome::Always),
            _ => (self.has_never, FilterOutcome::Never, FilterOutcome::Always),
        };
        if decisive {
            decided
        } else if self.has_depends {
            FilterOutcome::Depends
        } else {
            otherwise
        }
    }
}

impl<'de, T> Deserialize<'de> for FilterWrapper<T>
where
    T: for<'de2> DeserializeArguments<'de2> + Default,
{
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let mut filter = Vec::new();
        let parsed = FilterMapCollector(&mut filter).deserialize(deserializer)?;
        if parsed.outcome == FilterOutcome::Never {
            filter.extend([Filter::Or, Filter::Close]);
        }
        Ok(FilterWrapper {
            filter,
            has_operators: parsed.is_operator,
        })
    }
}

impl<'de, 'x, T> DeserializeSeed<'de> for FilterMapCollector<'x, T>
where
    T: for<'de2> DeserializeArguments<'de2> + Default,
{
    type Value = ParsedFilter;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct FilterVisitor<'x, T: 'x>(&'x mut Vec<Filter<T>>)
        where
            T: for<'de2> DeserializeArguments<'de2> + Default;

        impl<'de, 'x, T> Visitor<'de> for FilterVisitor<'x, T>
        where
            T: for<'de2> DeserializeArguments<'de2> + Default,
        {
            type Value = ParsedFilter;

            fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
                write!(formatter, "a filter object")
            }

            fn visit_unit<E>(self) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                Ok(ParsedFilter::EMPTY)
            }

            fn visit_none<E>(self) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                Ok(ParsedFilter::EMPTY)
            }

            fn visit_map<V>(self, mut map: V) -> Result<Self::Value, V::Error>
            where
                V: MapAccess<'de>,
            {
                let start = self.0.len();
                let mut filter = None;
                let mut has_multiple_filters = false;
                let mut conditions: Option<ParsedConditions> = None;
                let mut op = None;

                while let Some(CowStr(key)) = map.next_key()? {
                    match key.len() {
                        8 if key == "operator" => {
                            let CowStr(operator) = map.next_value()?;
                            op = hashify::fnc_map!(
                                operator.as_bytes(),
                                "AND" => Some(Filter::And),
                                "OR" => Some(Filter::Or),
                                "NOT" => Some(Filter::Not),
                                _ => None,
                            );
                            if op.is_none() {
                                return Err(de::Error::custom(format_args!(
                                    "Unknown filter operator: {operator}"
                                )));
                            }
                        }
                        10 if key == "conditions" => {
                            if conditions.is_none() {
                                self.0.push(Filter::And);
                            }
                            map.next_value_seed(FilterListCollector {
                                filter: self.0,
                                conditions: conditions.get_or_insert_default(),
                            })?;
                        }
                        _ => {
                            if let Some(filter) = filter {
                                if !has_multiple_filters {
                                    self.0.push(Filter::And);
                                    has_multiple_filters = true;
                                }
                                self.0.push(Filter::Property(filter));
                            }
                            let mut new_filter = T::default();
                            new_filter.deserialize_argument(&key, &mut map)?;
                            filter = Some(new_filter);
                        }
                    }
                }

                if let Some(conditions) = conditions {
                    if filter.is_some() {
                        return Err(de::Error::custom(
                            "Cannot mix conditions with property filters",
                        ));
                    }
                    let op = op.unwrap_or(Filter::And);
                    let outcome = conditions.outcome(&op);
                    if outcome == FilterOutcome::Depends {
                        if let Some(operator) = self.0.get_mut(start) {
                            *operator = op;
                        }
                        self.0.push(Filter::Close);
                    } else {
                        self.0.truncate(start);
                    }
                    return Ok(ParsedFilter {
                        outcome,
                        is_operator: true,
                    });
                }

                let outcome = match filter {
                    Some(filter) => {
                        self.0.push(Filter::Property(filter));
                        if has_multiple_filters {
                            self.0.push(Filter::Close);
                        }
                        FilterOutcome::Depends
                    }
                    None => FilterOutcome::Always,
                };
                Ok(ParsedFilter {
                    outcome,
                    is_operator: op.is_some(),
                })
            }
        }

        deserializer.deserialize_any(FilterVisitor(self.0))
    }
}

impl<'de, 'x, T> DeserializeSeed<'de> for FilterListCollector<'x, T>
where
    T: for<'de2> DeserializeArguments<'de2> + Default,
{
    type Value = ();

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: Deserializer<'de>,
    {
        deserializer.deserialize_seq(self)
    }
}

impl<'de, 'x, T> Visitor<'de> for FilterListCollector<'x, T>
where
    T: for<'de2> DeserializeArguments<'de2> + Default,
{
    type Value = ();

    fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
        write!(formatter, "a filter list")
    }

    fn visit_seq<A>(self, mut seq: A) -> Result<(), A::Error>
    where
        A: SeqAccess<'de>,
    {
        while let Some(parsed) = seq.next_element_seed(FilterMapCollector(self.filter))? {
            self.conditions.insert(parsed.outcome);
        }
        Ok(())
    }
}

impl<'de, T> DeserializeArguments<'de> for Comparator<T>
where
    T: for<'de2> DeserializeArguments<'de2> + Default,
{
    fn deserialize_argument<A>(&mut self, key: &str, map: &mut A) -> Result<(), A::Error>
    where
        A: serde::de::MapAccess<'de>,
    {
        hashify::fnc_map!(key.as_bytes(),
            b"isAscending" => {
                self.is_ascending = map.next_value()?;
            },
            b"collation" => {
                self.collation = map.next_value()?;
            },
            _ => {
                self.property.deserialize_argument(key, map)?;
            }
        );

        Ok(())
    }
}

impl<'de, T> Deserialize<'de> for Comparator<T>
where
    T: for<'de2> DeserializeArguments<'de2> + Default,
{
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        deserialize_request(deserializer)
    }
}

impl<T> Comparator<T>
where
    T: for<'de> DeserializeArguments<'de> + Default,
{
    pub fn descending(property: T) -> Self {
        Self {
            property,
            is_ascending: false,
            collation: None,
        }
    }

    pub fn ascending(property: T) -> Self {
        Self {
            property,
            is_ascending: true,
            collation: None,
        }
    }
}

impl<T> Default for Comparator<T>
where
    T: for<'de> DeserializeArguments<'de> + Default,
{
    fn default() -> Self {
        Self {
            is_ascending: true,
            collation: None,
            property: T::default(),
        }
    }
}

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../../stalwart-tests/unit/jmap-proto/src/method/query/tests.rs"]
mod tests;
