/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{
    api::query::QueryResponseBuilder,
    registry::{
        mapping::{RegistryGetResponse, RegistryQueryResponse},
        query::RegistryQueryFilters,
    },
};
use common::{Server, config::telemetry::LogFiles};
use filter::LogFilter;
use jmap_proto::{method::query::QueryResponse, types::state::State};
use reader::LogReader;
use registry::{
    jmap::IntoValue,
    schema::{enums::TracingLevel, prelude::Property},
    types::{EnumImpl, datetime::UTCDateTime},
};
use std::{io, str::FromStr, sync::Arc};
use store::{ahash::AHashSet, registry::RegistryFilterOp};
use tokio::task::spawn_blocking;

mod filter;
mod line;
mod reader;
mod rev_lines;

trait ConfiguredLogs {
    fn log_files(&self) -> trc::Result<Arc<LogFiles>>;
}

impl RegistryGetResponse<'_> {
    pub(crate) async fn logs(mut self) -> trc::Result<Self> {
        let files = self.server.log_files()?;
        let ids = self.ids.take();
        if ids.as_ref().is_some_and(|ids| ids.is_empty()) {
            return Ok(self);
        }

        let limit = self.server.core.jmap.get_max_objects;
        let requested = ids.clone();
        let entries = read_blocking(move || files.read_entries(ids, limit)).await?;
        if let Some(requested) = requested {
            let found = entries.iter().map(|(id, _)| *id).collect::<AHashSet<_>>();
            for id in requested {
                if !found.contains(&id) {
                    self.not_found(id);
                }
            }
        }
        for (id, log) in entries {
            self.insert(id, log.into_value());
        }

        Ok(self)
    }
}

impl RegistryQueryResponse<'_> {
    pub(crate) async fn logs(mut self) -> trc::Result<QueryResponse> {
        let files = self.server.log_files()?;
        let mut filter = LogFilter::default();

        self.request
            .extract_filters(|property, op, value| match (property, value) {
                (Property::Text, serde_json::Value::String(text)) => {
                    filter.text = Some(text);
                    true
                }
                (Property::Level, serde_json::Value::String(level)) => {
                    filter.level = TracingLevel::parse(&level);
                    filter.level.is_some()
                }
                (Property::Event, serde_json::Value::String(mut event)) => {
                    if event.ends_with('.') {
                        event.pop();
                    }
                    if event.is_empty() {
                        return false;
                    }
                    filter.event = Some(event);
                    true
                }
                (Property::Timestamp, serde_json::Value::String(timestamp)) => {
                    let Ok(timestamp) = UTCDateTime::from_str(&timestamp) else {
                        return false;
                    };
                    let timestamp = timestamp.timestamp();
                    let (from, to) = match op {
                        RegistryFilterOp::Equal => (timestamp, timestamp),
                        RegistryFilterOp::GreaterThan => (timestamp.saturating_add(1), i64::MAX),
                        RegistryFilterOp::GreaterEqualThan => (timestamp, i64::MAX),
                        RegistryFilterOp::LowerThan => (i64::MIN, timestamp.saturating_sub(1)),
                        RegistryFilterOp::LowerEqualThan => (i64::MIN, timestamp),
                        _ => return false,
                    };
                    filter.from = filter.from.max(from);
                    filter.to = filter.to.min(to);
                    filter.from <= filter.to
                }
                _ => false,
            })?;

        let anchor = self.request.anchor.map(|id| id.id());
        let skip_anchor = match self.request.anchor_offset.filter(|_| anchor.is_some()) {
            None | Some(0) => false,
            Some(1) => true,
            Some(_) => {
                return Err(trc::JmapEvent::InvalidArguments
                    .into_err()
                    .details("Only an anchorOffset of 0 or 1 is supported for logs"));
            }
        };
        let limit = self
            .request
            .limit
            .unwrap_or(usize::MAX)
            .min(self.server.core.jmap.query_max_results);

        let params = self
            .request
            .extract_parameters(self.server.core.jmap.query_max_results, Property::Id.into())?;

        if params.sort_by != Property::Id {
            return Err(trc::JmapEvent::UnsupportedSort
                .into_err()
                .details("Only sorting by 'id' is supported for logs"));
        }

        if anchor.is_none() && self.request.position.unwrap_or(0) != 0 {
            return Err(trc::JmapEvent::InvalidArguments
                .into_err()
                .details("Pagination is only possible using anchors for logs"));
        }

        let ids = read_blocking(move || files.read_offsets(&filter, anchor, skip_anchor, limit))
            .await?
            .ok_or_else(|| trc::JmapEvent::AnchorNotFound.into_err())?;
        let mut response = QueryResponseBuilder::new(
            self.server.core.jmap.query_max_results,
            self.server.core.jmap.query_max_results,
            State::Initial,
            &self.request,
        );
        response.response.ids = ids;
        response.anchor_found = true;
        response.build()
    }
}

impl ConfiguredLogs for Server {
    fn log_files(&self) -> trc::Result<Arc<LogFiles>> {
        self.core.metrics.log_files.clone().ok_or_else(|| {
            trc::JmapEvent::InvalidArguments
                .into_err()
                .details("No log tracers configured on the server")
        })
    }
}

async fn read_blocking<T: Send + 'static>(
    read: impl FnOnce() -> io::Result<T> + Send + 'static,
) -> trc::Result<T> {
    spawn_blocking(read)
        .await
        .map_err(|err| {
            trc::EventType::Server(trc::ServerEvent::ThreadError)
                .reason(err)
                .caused_by(trc::location!())
        })?
        .map_err(|err| {
            trc::EventType::Telemetry(trc::TelemetryEvent::LogError)
                .reason(err)
                .details("Failed to read log files")
                .caused_by(trc::location!())
        })
}

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../../../../stalwart-tests/unit/jmap/src/registry/mapping/log/tests.rs"]
mod tests;
