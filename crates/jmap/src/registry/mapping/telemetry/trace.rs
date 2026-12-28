/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: LicenseRef-SEL
 *
 * This file is subject to the Stalwart Enterprise License Agreement (SEL) and
 * is NOT open source software.
 *
 */

use crate::registry::{
    mapping::{RegistryGetResponse, RegistryQueryResponse},
    query::RegistryQueryFilters,
};
use jmap_proto::method::query::QueryResponse;
use registry::{
    jmap::{IntoValue, JmapValue},
    schema::{
        prelude::Property,
        structs::{Trace, TraceValue},
    },
    types::datetime::UTCDateTime,
};
use std::{cmp::Ordering, mem, str::FromStr};
use store::{
    ValueKey,
    registry::RegistryFilterOp,
    search::{SearchField, SearchFilter, SearchQuery, TracingSearchField},
    write::{SearchIndex, TelemetryClass, ValueClass, now},
};
use trc::{EventType, Key};
use types::id::Id;
use utils::snowflake::SnowflakeIdGenerator;

const DEFAULT_PERIOD: u64 = 86400;

trait TraceSummary {
    fn summary_value(&self, property: Property) -> Option<JmapValue<'static>>;

    fn first_value(&self, key: Key) -> Option<&TraceValue>;
}

trait SummaryValue {
    fn as_text(&self) -> JmapValue<'static>;

    fn as_number(&self) -> JmapValue<'static>;
}

impl RegistryGetResponse<'_> {
    pub(crate) async fn traces(mut self) -> trc::Result<Self> {
        let ids = match self.ids.take() {
            Some(ids) => ids,
            None => self
                .server
                .search_store()
                .query_global(
                    SearchQuery::new(SearchIndex::Tracing)
                        .with_filter(SearchFilter::integer_gt(SearchField::Id, day_ago())),
                )
                .await?
                .into_iter()
                .take(self.server.core.jmap.get_max_objects)
                .map(Id::from)
                .collect(),
        };

        for id in ids {
            let Some(trace) = self
                .server
                .tracing_store()
                .get_value::<Trace>(ValueKey::from(ValueClass::Telemetry(TelemetryClass::Span(
                    id.id(),
                ))))
                .await?
            else {
                self.not_found(id);
                continue;
            };

            let summary = [
                Property::Timestamp,
                Property::From,
                Property::To,
                Property::Size,
            ]
            .map(|property| {
                let value = self
                    .wants(property)
                    .then(|| trace.summary_value(property))
                    .flatten();
                (property, value)
            });
            let mut trace = trace.into_value();
            if let JmapValue::Object(trace) = &mut trace {
                for (property, value) in summary {
                    if let Some(value) = value {
                        trace.insert_unchecked(property, value);
                    }
                }
            }
            self.insert(id, trace);
        }

        Ok(self)
    }
}

impl RegistryQueryResponse<'_> {
    pub(crate) async fn traces(mut self) -> trc::Result<QueryResponse> {
        let mut tracing_query = Vec::new();
        tracing_query.push(SearchFilter::And);

        self.request
            .extract_filters(|property, op, value| match property {
                Property::Timestamp => {
                    if let Some(value) = value
                        .as_str()
                        .and_then(|s| UTCDateTime::from_str(s).ok())
                        .and_then(|dt| SnowflakeIdGenerator::from_timestamp(dt.timestamp() as u64))
                    {
                        let (value, op) = match op {
                            RegistryFilterOp::Equal => (value, Ordering::Equal),
                            RegistryFilterOp::GreaterThan => (value, Ordering::Greater),
                            RegistryFilterOp::GreaterEqualThan => {
                                (value.saturating_sub(1), Ordering::Greater)
                            }
                            RegistryFilterOp::LowerThan => (value, Ordering::Less),
                            RegistryFilterOp::LowerEqualThan => {
                                (value.saturating_add(1), Ordering::Less)
                            }
                            _ => return false,
                        };

                        tracing_query.push(SearchFilter::Integer {
                            field: SearchField::Id,
                            op,
                            value,
                        });

                        true
                    } else {
                        false
                    }
                }
                Property::Event => {
                    if let Some(typ) = value.as_str().and_then(EventType::parse) {
                        tracing_query.push(SearchFilter::integer_eq(
                            TracingSearchField::EventType,
                            typ.to_id() as u64,
                        ));
                        true
                    } else {
                        false
                    }
                }
                Property::QueueId => {
                    if let Some(queue_id) = value.as_str().and_then(|s| Id::from_str(s).ok()) {
                        tracing_query.push(SearchFilter::integer_eq(
                            TracingSearchField::QueueId,
                            queue_id.id(),
                        ));
                        true
                    } else {
                        false
                    }
                }
                Property::Text => {
                    if let Some(query) = value.as_str() {
                        tracing_query.extend(keyword_filters(query));
                        true
                    } else {
                        false
                    }
                }

                _ => false,
            })?;

        if !tracing_query.iter().any(|f| {
            matches!(
                f,
                SearchFilter::Text {
                    field: SearchField::Tracing(TracingSearchField::Keywords),
                    ..
                } | SearchFilter::Integer {
                    field: SearchField::Tracing(TracingSearchField::QueueId) | SearchField::Id,
                    ..
                }
            )
        }) {
            tracing_query.push(SearchFilter::integer_gt(SearchField::Id, day_ago()));
        }
        tracing_query.push(SearchFilter::End);

        let params = self
            .request
            .extract_parameters(self.server.core.jmap.query_max_results, None)?;

        if !matches!(params.sort_by, Property::Id | Property::Timestamp) {
            return Err(params.unsupported_sort());
        }

        let results = self
            .server
            .search_store()
            .query_global(SearchQuery::new(SearchIndex::Tracing).with_filters(tracing_query))
            .await?;

        let ids = results.into_iter();
        let (total, _) = ids.size_hint();
        if params.sort_ascending {
            self.respond_with_total(total, ids, None)
        } else {
            self.respond_with_total(total, ids.rev(), None)
        }
    }
}

impl TraceSummary for Trace {
    fn summary_value(&self, property: Property) -> Option<JmapValue<'static>> {
        match property {
            Property::Timestamp => self
                .events
                .iter()
                .next()
                .map(|event| event.timestamp.into_value()),
            Property::From => self.first_value(Key::From).map(TraceValue::as_text),
            Property::To => self.first_value(Key::To).map(TraceValue::as_text),
            Property::Size => self.first_value(Key::Size).map(TraceValue::as_number),
            _ => None,
        }
    }

    fn first_value(&self, key: Key) -> Option<&TraceValue> {
        self.events
            .iter()
            .flat_map(|event| event.key_values.iter())
            .find_map(|entry| (entry.key == key).then_some(&entry.value))
    }
}

impl SummaryValue for TraceValue {
    fn as_text(&self) -> JmapValue<'static> {
        match self {
            TraceValue::String(s) => JmapValue::Str(s.value.clone().into()),
            TraceValue::List(values) => {
                let mut result = String::new();
                for value in values.value.iter() {
                    if let TraceValue::String(s) = value {
                        if !result.is_empty() {
                            result.push_str("; ");
                        }
                        result.push_str(&s.value);
                    }
                }
                JmapValue::Str(result.into())
            }
            _ => JmapValue::Null,
        }
    }

    fn as_number(&self) -> JmapValue<'static> {
        match self {
            TraceValue::Integer(i) => JmapValue::Number(i.value.into()),
            TraceValue::UnsignedInt(u) => JmapValue::Number(u.value.into()),
            TraceValue::Float(f) => JmapValue::Number(f.value.into_inner().into()),
            _ => JmapValue::Null,
        }
    }
}

fn day_ago() -> u64 {
    SnowflakeIdGenerator::from_timestamp(now() - DEFAULT_PERIOD).unwrap_or_default()
}

fn keyword_filters(query: &str) -> Vec<SearchFilter> {
    let mut filters = Vec::new();
    let mut buf = String::with_capacity(query.len());
    let mut in_quote = false;
    for ch in query.chars() {
        if ch.is_ascii_whitespace() {
            if in_quote {
                buf.push(' ');
            } else if !buf.is_empty() {
                filters.push(SearchFilter::has_keyword(
                    TracingSearchField::Keywords,
                    mem::take(&mut buf),
                ));
            }
        } else if ch == '"' {
            buf.push(ch);
            if in_quote {
                filters.push(SearchFilter::has_keyword(
                    TracingSearchField::Keywords,
                    mem::take(&mut buf),
                ));
            }
            in_quote = !in_quote;
        } else {
            buf.push(ch);
        }
    }
    if !buf.is_empty() {
        filters.push(SearchFilter::has_keyword(TracingSearchField::Keywords, buf));
    }
    filters
}
