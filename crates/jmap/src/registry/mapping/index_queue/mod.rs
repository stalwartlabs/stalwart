/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{
    api::{
        query::QueryResponseBuilder,
        set::{RecordOutcome, SetFailure},
    },
    registry::{
        mapping::{RegistryGetResponse, RegistryQueryResponse, RegistrySetResponse},
        patch::{PatchObject, PatchOptions},
        query::RegistryQueryFilters,
    },
};
use common::{Server, storage::search::SearchIndexStatus};
use jmap_proto::{error::set::SetError, method::query::QueryResponse, types::state::State};
use partition::{IndexPartitions, PartitionFilter, QueuePartition, SearchIndexType};
use registry::{
    jmap::{IntoValue, JmapValue},
    schema::{
        enums::{IndexStatusType, IndexType},
        prelude::Property,
        structs::{IndexQueueStatus, IndexStatus},
    },
    types::EnumImpl,
};
use std::mem;
use store::{
    registry::RegistryFilterOp,
    write::{BatchBuilder, QueueNotify},
};
use trc::AddContext;
use types::id::Id;

mod partition;

const MAX_QUEUED_ITEMS: u64 = 10000;

trait IndexQueues: Sync + Send {
    fn index_queue_status(
        &self,
        partition: QueuePartition,
        budget: &mut u64,
    ) -> impl Future<Output = trc::Result<Option<IndexQueueStatus>>> + Send;

    fn update_index_queue(
        &self,
        batch: &mut BatchBuilder,
        id: Id,
        value: JmapValue<'_>,
    ) -> impl Future<Output = Result<(), SetFailure<Property>>> + Send;
}

impl RegistryGetResponse<'_> {
    pub(crate) async fn index_queues(mut self) -> trc::Result<Self> {
        let ids = match self.ids.take() {
            Some(ids) => ids,
            None => {
                self.server
                    .index_partitions(PartitionFilter {
                        max_results: self.server.core.jmap.get_max_objects,
                        is_ascending: true,
                        ..Default::default()
                    })
                    .await?
            }
        };

        let mut budget = MAX_QUEUED_ITEMS;
        for id in ids {
            let status = match QueuePartition::from_id(id) {
                Some(partition) => {
                    self.server
                        .index_queue_status(partition, &mut budget)
                        .await?
                }
                None => None,
            };
            match status {
                Some(status) => self.insert(id, status.into_value()),
                None => self.not_found(id),
            }
        }

        Ok(self)
    }
}

impl RegistryQueryResponse<'_> {
    pub(crate) async fn index_queues(mut self) -> trc::Result<QueryResponse> {
        let mut filter = PartitionFilter::default();

        self.request
            .extract_filters(|property, op, value| match property {
                Property::Index => {
                    if matches!(op, RegistryFilterOp::Equal)
                        && let Some(index_) = value
                            .as_str()
                            .and_then(IndexType::parse)
                            .and_then(IndexType::search_index)
                    {
                        filter.index = Some(index_);
                        true
                    } else {
                        false
                    }
                }
                Property::Partition => {
                    if matches!(op, RegistryFilterOp::Equal)
                        && let Some(partition_) = value
                            .as_str()
                            .and_then(|v| v.parse::<u32>().ok())
                            .or_else(|| value.as_u64().and_then(|v| u32::try_from(v).ok()))
                    {
                        filter.partition = Some(partition_);
                        true
                    } else {
                        false
                    }
                }
                Property::Status => {
                    if matches!(op, RegistryFilterOp::Equal)
                        && let Some(status_) = value.as_str().and_then(IndexStatusType::parse)
                    {
                        filter.status = Some(status_);
                        true
                    } else {
                        false
                    }
                }
                _ => false,
            })?;

        if !self.request.is_sorted_only_by(Property::Id) {
            return Err(trc::JmapEvent::UnsupportedSort
                .into_err()
                .details("Only sorting by 'id' is supported for index queues"));
        }

        let has_anchor = self.request.anchor.is_some();
        let params = self
            .request
            .extract_parameters(self.server.core.jmap.query_max_results, None)?;
        let mut response = QueryResponseBuilder::new_streaming(
            self.server.core.jmap.query_max_results,
            State::Initial,
            &self.request,
        );

        filter.max_results = match self.request.position {
            _ if has_anchor || response.wants_total() => usize::MAX,
            Some(position) if position < 0 => usize::MAX,
            position => usize::try_from(position.unwrap_or(0))
                .unwrap_or(usize::MAX)
                .saturating_add(response.limit)
                .saturating_add(1),
        };
        filter.is_ascending = params.sort_ascending;

        for id in self.server.index_partitions(filter).await? {
            if !response.add_counted(id) {
                break;
            }
        }

        response.build()
    }
}

impl RegistrySetResponse<'_> {
    pub(crate) async fn index_queues(mut self) -> trc::Result<Self> {
        self.fail_all_create("Index queues cannot be created");
        self.fail_all_destroy("Index queues cannot be deleted");

        let mut batch = BatchBuilder::new();
        for (id, value) in mem::take(&mut self.update) {
            let result = self.server.update_index_queue(&mut batch, id, value).await;
            self.response.record_update(id, result.map(|_| None))?;
        }

        if !batch.is_empty() {
            self.server
                .commit_batch(batch)
                .await
                .caused_by(trc::location!())?;
            self.server
                .notify_queues(QueueNotify {
                    search_index: true,
                    ..Default::default()
                })
                .await;
        }

        Ok(self)
    }
}

impl IndexQueues for Server {
    async fn index_queue_status(
        &self,
        partition: QueuePartition,
        budget: &mut u64,
    ) -> trc::Result<Option<IndexQueueStatus>> {
        let stored = self
            .search_index_status(partition.index, partition.partition)
            .await
            .caused_by(trc::location!())?;
        let queued = self
            .queued_index_items(partition, budget)
            .await
            .caused_by(trc::location!())?;
        if stored.is_none() && queued.is_empty() {
            return Ok(None);
        }
        Ok(partition.status(queued, stored))
    }

    async fn update_index_queue(
        &self,
        batch: &mut BatchBuilder,
        id: Id,
        value: JmapValue<'_>,
    ) -> Result<(), SetFailure<Property>> {
        let partition = QueuePartition::from_id(id).ok_or_else(SetError::not_found)?;
        let stored = self
            .search_index_status(partition.index, partition.partition)
            .await
            .caused_by(trc::location!())?;
        let attempts = stored.as_ref().map_or(0, |stored| stored.attempts);
        let mut status = partition
            .status(Default::default(), stored)
            .ok_or_else(SetError::not_found)?;
        let previous = status.status.clone();
        status.update_from(value, PatchOptions::default())?;
        if status.status == previous {
            return Ok(());
        }

        match status.status {
            IndexStatus::Running => {
                batch.clear(partition.status_class());
            }
            IndexStatus::Failed(failed) => {
                batch.set(
                    partition.status_class(),
                    SearchIndexStatus {
                        next_retry: failed.next_retry.timestamp().max(0) as u64,
                        attempts,
                        reason: failed.reason,
                    }
                    .serialize(),
                );
            }
        }
        batch.commit_point();
        Ok(())
    }
}
