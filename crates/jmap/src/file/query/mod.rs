/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use self::{
    filter::{FileFilters, FileResources},
    sort::NodeSort,
};
use crate::{
    api::{
        metadata::{MetadataType, ObjectMetadata, ResourceScope},
        query::QueryResponseBuilder,
    },
    changes::state::JmapCacheState,
};
use common::{GroupwareResources, Server, auth::AccessToken};
use groupware::cache::GroupwareCache;
use jmap_proto::{
    method::query::{Filter, QueryRequest, QueryResponse},
    object::file_node::{FileNode as FileNodeObject, FileNodeFilter},
    request::capability::CapabilityIds,
};
use store::{roaring::RoaringBitmap, search::SearchQuery, write::SearchIndex};
use types::collection::SyncCollection;

mod filter;
mod sort;

struct NodeScope {
    visible: RoaringBitmap,
    readable: Option<RoaringBitmap>,
}

impl NodeScope {
    fn new(cache: &GroupwareResources, access_token: &AccessToken, account_id: u32) -> Self {
        if access_token.is_member(account_id) {
            NodeScope {
                visible: cache.all_ids(),
                readable: None,
            }
        } else {
            let access = cache.file_access(access_token);
            NodeScope {
                visible: access.discoverable,
                readable: Some(access.readable),
            }
        }
    }

    fn readable_only(&self, mut document_ids: RoaringBitmap) -> RoaringBitmap {
        if let Some(readable) = &self.readable {
            document_ids &= readable;
        }
        document_ids
    }
}

pub trait FileNodeQuery: Sync + Send {
    fn file_node_query(
        &self,
        request: QueryRequest<FileNodeObject>,
        access_token: &AccessToken,
        using: CapabilityIds,
    ) -> impl Future<Output = trc::Result<QueryResponse>> + Send;
}

impl FileNodeQuery for Server {
    async fn file_node_query(
        &self,
        mut request: QueryRequest<FileNodeObject>,
        access_token: &AccessToken,
        using: CapabilityIds,
    ) -> trc::Result<QueryResponse> {
        let account_id = request.account_id.document_id();
        let metadata = ObjectMetadata::new(self, access_token, using, MetadataType::FileNode);
        let sampled = metadata.viewer_change_id(self, account_id).await?;
        let metadata_query =
            metadata.query(request.filter.iter().filter_map(|filter| match filter {
                Filter::Property(FileNodeFilter::Metadata(filter)) => Some(filter),
                _ => None,
            }))?;
        let cache = self
            .fetch_groupware_resources(
                access_token.account_id(),
                account_id,
                SyncCollection::FileNode,
            )
            .await?;
        let scope = NodeScope::new(&cache, access_token, account_id);
        let metadata_matches = metadata
            .evaluate(self, account_id, &metadata_query, || {
                ResourceScope::All.flagged_documents(&cache, scope.readable.as_ref())
            })
            .await?;
        let filter = std::mem::take(&mut request.filter);
        let mut filters = FileFilters::new(self, &cache, &scope, account_id, metadata_matches);
        filters.conditions.reserve(filter.len());
        for cond in filter {
            filters.push(cond).await?;
        }
        let FileFilters {
            conditions,
            uses_fts,
            ..
        } = filters;
        let sort = NodeSort::parse(request.sort.take().unwrap_or_default())?;
        let NodeScope {
            mut visible,
            readable,
        } = scope;
        if let Some(depth) = request.arguments.depth {
            visible &= cache
                .tree_with_depth(depth as usize)
                .map(|resource| resource.document_id())
                .collect::<RoaringBitmap>();
        }

        let results = if uses_fts {
            self.search_store()
                .filter_account(
                    SearchQuery::new(SearchIndex::File)
                        .with_filters(conditions)
                        .with_account_id(account_id)
                        .with_mask(visible),
                )
                .await?
        } else {
            SearchQuery::new(SearchIndex::InMemory)
                .with_filters(conditions)
                .with_mask(visible)
                .filter()
                .into_bitmap()
        };

        let mut response = QueryResponseBuilder::new(
            results.len() as usize,
            self.core.jmap.query_max_results,
            sampled.state(cache.get_state(false)),
            &request,
        );
        if sort.is_empty() {
            for document_id in results {
                if !response.add(0, document_id) {
                    break;
                }
            }
        } else {
            for entry in sort.entries(&cache, readable.as_ref(), &results) {
                if !response.add(0, entry.document_id()) {
                    break;
                }
            }
        }

        response.build()
    }
}
