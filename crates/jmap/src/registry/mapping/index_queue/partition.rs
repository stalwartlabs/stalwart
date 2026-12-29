/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use common::{Server, storage::search::SearchIndexStatus};
use registry::{
    schema::{
        enums::{IndexStatusType, IndexType},
        structs::{IndexQueueStatus, IndexStatus, IndexStatusFailed},
    },
    types::datetime::UTCDateTime,
};
use store::{
    IterateParams, ValueKey,
    write::{SearchIndex, SearchIndexClass, ValueClass},
};
use trc::AddContext;
use types::id::Id;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct QueuePartition {
    pub index: SearchIndex,
    pub partition: u32,
}

#[derive(Default)]
pub(super) struct QueuedItems {
    updates: u64,
    deletions: u64,
}

#[derive(Default)]
pub(super) struct PartitionFilter {
    pub index: Option<SearchIndex>,
    pub partition: Option<u32>,
    pub status: Option<IndexStatusType>,
    pub max_results: usize,
    pub is_ascending: bool,
}

pub(super) trait IndexPartitions: Sync + Send {
    fn queued_index_items(
        &self,
        partition: QueuePartition,
        budget: &mut u64,
    ) -> impl Future<Output = trc::Result<QueuedItems>> + Send;

    fn index_partitions(
        &self,
        filter: PartitionFilter,
    ) -> impl Future<Output = trc::Result<Vec<Id>>> + Send;
}

pub(super) trait SearchIndexType {
    fn search_index(self) -> Option<SearchIndex>;
}

trait RegistryIndexType {
    fn index_type(self) -> Option<IndexType>;
}

impl QueuedItems {
    fn total(&self) -> u64 {
        self.updates + self.deletions
    }

    pub fn is_empty(&self) -> bool {
        self.total() == 0
    }
}

impl QueuePartition {
    pub fn from_id(id: Id) -> Option<Self> {
        let id = id.id();

        if id >> 40 != 0 {
            return None;
        }

        SearchIndex::try_from_u8((id >> 32) as u8).map(|index| QueuePartition {
            index,
            partition: id as u32,
        })
    }

    pub fn to_id(self) -> Id {
        Id::from(((self.index.to_u8() as u64) << 32) | self.partition as u64)
    }

    pub fn status_class(&self) -> ValueClass {
        ValueClass::SearchIndex(SearchIndexClass::QueueStatus {
            index: self.index,
            partition: self.partition,
        })
    }

    pub fn status(
        self,
        queued: QueuedItems,
        stored: Option<SearchIndexStatus>,
    ) -> Option<IndexQueueStatus> {
        Some(IndexQueueStatus {
            index: self.index.index_type()?,
            partition: self.partition as u64,
            queued_updates: queued.updates,
            queued_deletions: queued.deletions,
            status: match stored {
                Some(stored) => IndexStatus::Failed(IndexStatusFailed {
                    reason: stored.reason,
                    next_retry: UTCDateTime::from_timestamp(stored.next_retry as i64),
                }),
                None => IndexStatus::Running,
            },
        })
    }
}

impl IndexPartitions for Server {
    async fn queued_index_items(
        &self,
        partition: QueuePartition,
        budget: &mut u64,
    ) -> trc::Result<QueuedItems> {
        let mut queued = QueuedItems::default();
        if *budget == 0 {
            return Ok(queued);
        }

        let (from_class, to_class) =
            SearchIndexClass::queue_range(partition.index, partition.partition);
        self.store()
            .iterate(
                IterateParams::new(
                    ValueKey::from(ValueClass::SearchIndex(from_class)),
                    ValueKey::from(ValueClass::SearchIndex(to_class)),
                )
                .limit(usize::try_from(*budget).unwrap_or(usize::MAX)),
                |_, value| {
                    if value.first().is_some_and(|flag| *flag != 0) {
                        queued.updates += 1;
                    } else {
                        queued.deletions += 1;
                    }
                    Ok(queued.total() < *budget)
                },
            )
            .await?;
        *budget -= queued.total();
        Ok(queued)
    }

    async fn index_partitions(&self, filter: PartitionFilter) -> trc::Result<Vec<Id>> {
        let (from_key, to_key) = SearchIndexClass::control_range(
            (
                filter.index.unwrap_or(SearchIndex::Email),
                filter.partition.unwrap_or(0),
            ),
            filter
                .index
                .map(|index| (index, filter.partition.unwrap_or(u32::MAX))),
        );

        let mut ids: Vec<Id> = Vec::new();
        let mut pending: Option<(QueuePartition, bool)> = None;
        let matches_status = |has_status: bool| match filter.status {
            Some(IndexStatusType::Failed) => has_status,
            Some(IndexStatusType::Running) => !has_status,
            None => true,
        };

        self.store()
            .iterate(
                IterateParams::new(from_key, to_key)
                    .set_ascending(filter.is_ascending)
                    .no_values()
                    .expect_rows(filter.max_results.saturating_mul(2).saturating_add(2)),
                |key, _| {
                    let &[_, index, p0, p1, p2, p3, control] = key else {
                        return Ok(true);
                    };
                    let Some(index) = SearchIndex::try_from_u8(index) else {
                        return Ok(true);
                    };
                    let queue_partition = QueuePartition {
                        index,
                        partition: u32::from_be_bytes([p0, p1, p2, p3]),
                    };
                    if filter
                        .partition
                        .is_some_and(|partition| partition != queue_partition.partition)
                    {
                        return Ok(true);
                    }
                    let is_status = control == SearchIndexClass::CONTROL_STATUS;

                    if let Some((last, has_status)) = &mut pending
                        && *last == queue_partition
                    {
                        *has_status |= is_status;
                        return Ok(true);
                    }

                    if let Some((last, has_status)) = pending.replace((queue_partition, is_status))
                        && matches_status(has_status)
                    {
                        ids.push(last.to_id());
                        if ids.len() >= filter.max_results {
                            pending = None;
                            return Ok(false);
                        }
                    }

                    Ok(true)
                },
            )
            .await
            .caused_by(trc::location!())?;

        if let Some((last, has_status)) = pending
            && matches_status(has_status)
            && ids.len() < filter.max_results
        {
            ids.push(last.to_id());
        }

        Ok(ids)
    }
}

impl RegistryIndexType for SearchIndex {
    fn index_type(self) -> Option<IndexType> {
        match self {
            SearchIndex::Email => Some(IndexType::Email),
            SearchIndex::Calendar => Some(IndexType::Calendar),
            SearchIndex::Contacts => Some(IndexType::Contacts),
            SearchIndex::File => Some(IndexType::File),
            // SPDX-SnippetBegin
            // SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
            // SPDX-License-Identifier: LicenseRef-SEL
            #[cfg(feature = "enterprise")]
            SearchIndex::Tracing | SearchIndex::InMemory => Some(IndexType::Telemetry),
            // SPDX-SnippetEnd
            #[cfg(not(feature = "enterprise"))]
            SearchIndex::Tracing | SearchIndex::InMemory => None,
        }
    }
}

impl SearchIndexType for IndexType {
    fn search_index(self) -> Option<SearchIndex> {
        match self {
            IndexType::Email => Some(SearchIndex::Email),
            IndexType::Calendar => Some(SearchIndex::Calendar),
            IndexType::Contacts => Some(SearchIndex::Contacts),
            IndexType::File => Some(SearchIndex::File),
            // SPDX-SnippetBegin
            // SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
            // SPDX-License-Identifier: LicenseRef-SEL
            #[cfg(feature = "enterprise")]
            IndexType::Telemetry => Some(SearchIndex::Tracing),
            // SPDX-SnippetEnd
        }
    }
}
