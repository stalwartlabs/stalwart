/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: LicenseRef-SEL
 *
 * This file is subject to the Stalwart Enterprise License Agreement (SEL) and
 * is NOT open source software.
 *
 */

use crate::{
    api::query::QueryResponseBuilder,
    registry::{
        mapping::{RegistryGetResponse, RegistryQueryResponse},
        query::{FilterRange, RegistryQueryFilters},
    },
};
use common::Server;
use jmap_proto::{method::query::QueryResponse, types::state::State};
use registry::{
    jmap::{IntoValue, JmapValue},
    schema::{prelude::Property, structs::Metric},
    types::datetime::UTCDateTime,
};
use std::str::FromStr;
use store::{
    Deserialize, IterateParams, ValueKey,
    ahash::AHashSet,
    registry::RegistryFilterOp,
    write::{TelemetryClass, ValueClass, key::DeserializeBigEndian},
};
use trc::{AddContext, MetricType};
use types::id::Id;
use utils::snowflake::SnowflakeIdGenerator;

trait StoredMetrics: Sync + Send {
    fn metric_ids(&self, max_results: usize) -> impl Future<Output = trc::Result<Vec<Id>>> + Send;
}

impl RegistryGetResponse<'_> {
    pub(crate) async fn metrics(mut self) -> trc::Result<Self> {
        let ids = match self.ids.take() {
            Some(ids) => ids,
            None => {
                self.server
                    .metric_ids(self.server.core.jmap.get_max_objects)
                    .await?
            }
        };

        for id in ids {
            let metric = self
                .server
                .metrics_store()
                .get_value::<Metric>(ValueKey::from(ValueClass::Telemetry(
                    TelemetryClass::Metric(id.id()),
                )))
                .await?
                .map(IntoValue::into_value);
            if let Some(mut metric) = metric {
                if let JmapValue::Object(metric) = &mut metric {
                    let timestamp = SnowflakeIdGenerator::to_timestamp(id.id()) as i64;
                    metric.insert_unchecked(
                        Property::Timestamp,
                        UTCDateTime::from_timestamp(timestamp).into_value(),
                    );
                }
                self.insert(id, metric);
            } else {
                self.not_found(id);
            }
        }

        Ok(self)
    }
}

impl RegistryQueryResponse<'_> {
    pub(crate) async fn metrics(mut self) -> trc::Result<QueryResponse> {
        let mut range = FilterRange::default();
        let mut metric_type = None;
        let mut node_id = None;

        self.request
            .extract_filters(|property, op, value| match property {
                Property::Timestamp => {
                    if let Some(ts) = value.as_str().and_then(|s| UTCDateTime::from_str(s).ok()) {
                        range.narrow(op, ts.timestamp() as u64)
                    } else {
                        false
                    }
                }
                Property::Metric => {
                    metric_type = value
                        .as_array()
                        .map(|types| {
                            types
                                .iter()
                                .filter_map(|name| name.as_str().and_then(MetricType::parse))
                                .collect::<AHashSet<_>>()
                        })
                        .filter(|types| !types.is_empty());
                    metric_type.is_some()
                }
                Property::NodeId => {
                    if let (RegistryFilterOp::Equal, Some(id)) = (op, value.as_u64()) {
                        node_id = Some(id);
                        true
                    } else {
                        false
                    }
                }
                _ => false,
            })?;

        let params = self
            .request
            .extract_parameters(self.server.core.jmap.query_max_results, None)?;

        if range.from != 0 {
            range.from = SnowflakeIdGenerator::from_timestamp(range.from).unwrap_or(0);
        }
        if range.to != u64::MAX {
            range.to = SnowflakeIdGenerator::from_timestamp(range.to).unwrap_or(u64::MAX);
        }

        if let Some(anchor) = self.request.anchor {
            if params.sort_ascending {
                range.from = range.from.max(anchor.id());
            } else {
                range.to = range.to.min(anchor.id());
            }
        }

        let from_key = ValueKey::from(ValueClass::Telemetry(TelemetryClass::Metric(range.from)));
        let to_key = ValueKey::from(ValueClass::Telemetry(TelemetryClass::Metric(range.to)));

        let mut response = QueryResponseBuilder::new_streaming(
            self.server.core.jmap.query_max_results,
            State::Initial,
            &self.request,
        );

        let filter_values = metric_type.is_some() || node_id.is_some();
        let scan = IterateParams::new(from_key, to_key)
            .set_ascending(params.sort_ascending)
            .set_values(filter_values);
        let skip = if self.request.anchor.is_some() {
            self.request.anchor_offset.unwrap_or(0).max(0)
        } else {
            self.request.position.unwrap_or(0)
        };
        let scan = match usize::try_from(skip) {
            Ok(skip) if !response.wants_total() && !filter_values && response.limit > 0 => {
                scan.expect_rows(skip.saturating_add(response.limit))
            }
            _ => scan,
        };

        self.server
            .metrics_store()
            .iterate(scan, |key, value| {
                let id = key.deserialize_be_u64(0)?;

                if filter_values {
                    let (mt, nid) = match Metric::deserialize(value)? {
                        Metric::Counter(metric) | Metric::Gauge(metric) => {
                            (metric.metric, metric.node_id)
                        }
                        Metric::Histogram(metric) => (metric.metric, metric.node_id),
                    };
                    if metric_type
                        .as_ref()
                        .is_some_and(|types| !types.contains(&mt))
                        || node_id.is_some_and(|id| id != nid)
                    {
                        return Ok(true);
                    }
                }

                Ok(response.add_counted(id.into()))
            })
            .await
            .caused_by(trc::location!())?;

        response.build()
    }
}

impl StoredMetrics for Server {
    async fn metric_ids(&self, max_results: usize) -> trc::Result<Vec<Id>> {
        let mut events = Vec::with_capacity(8);

        let from_key = ValueKey::from(ValueClass::Telemetry(TelemetryClass::Metric(0)));
        let to_key = ValueKey::from(ValueClass::Telemetry(TelemetryClass::Metric(u64::MAX)));

        self.metrics_store()
            .iterate(
                IterateParams::new(from_key, to_key)
                    .ascending()
                    .no_values()
                    .limit(max_results),
                |key, _| {
                    events.push(key.deserialize_be_u64(0)?.into());

                    Ok(events.len() < max_results)
                },
            )
            .await
            .caused_by(trc::location!())
            .map(|_| events)
    }
}
