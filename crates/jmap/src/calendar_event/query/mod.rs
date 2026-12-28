/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use self::{
    expand::{EventExpansion, ExpandableQuery},
    filter::EventFilters,
    sort::EventSort,
    visibility::EventScope,
};
use crate::{
    api::{
        metadata::{MatchContainers, MetadataType, ObjectMetadata, ResourceScope},
        query::QueryResponseBuilder,
    },
    changes::state::JmapCacheState,
};
use calcard::common::timezone::Tz;
use common::{GroupwareResources, Server, auth::AccessToken};
use groupware::cache::GroupwareCache;
use jmap_proto::{
    method::query::{Filter, QueryRequest, QueryResponse},
    object::{
        calendar::{self, CalendarFilter},
        calendar_event::{self, CalendarEventFilter},
    },
    request::capability::CapabilityIds,
};
use nlp::language::Language;
use store::{roaring::RoaringBitmap, search::SearchQuery, write::SearchIndex};
use types::{acl::Acl, collection::SyncCollection};

mod expand;
mod filter;
mod sort;
mod visibility;

struct EventQuery<'x> {
    server: &'x Server,
    access_token: &'x AccessToken,
    account_id: u32,
    cache: &'x GroupwareResources,
    default_tz: Tz,
    default_language: Language,
    expand_recurrences: bool,
}

enum ResultMode<'x> {
    Events(EventSort),
    Instances(EventExpansion<'x>),
}

pub trait CalendarEventQuery: Sync + Send {
    fn calendar_event_query(
        &self,
        request: QueryRequest<calendar_event::CalendarEvent>,
        access_token: &AccessToken,
        using: CapabilityIds,
    ) -> impl Future<Output = trc::Result<QueryResponse>> + Send;

    fn calendar_query(
        &self,
        request: QueryRequest<calendar::Calendar>,
        access_token: &AccessToken,
        using: CapabilityIds,
    ) -> impl Future<Output = trc::Result<QueryResponse>> + Send;
}

impl CalendarEventQuery for Server {
    async fn calendar_event_query(
        &self,
        mut request: QueryRequest<calendar_event::CalendarEvent>,
        access_token: &AccessToken,
        using: CapabilityIds,
    ) -> trc::Result<QueryResponse> {
        let account_id = request.account_id.document_id();
        let metadata = ObjectMetadata::new(self, access_token, using, MetadataType::CalendarEvent);
        let sampled = metadata.viewer_change_id(self, account_id).await?;
        let metadata_query =
            metadata.query(request.filter.iter().filter_map(|filter| match filter {
                Filter::Property(CalendarEventFilter::Metadata(filter)) => Some(filter),
                _ => None,
            }))?;
        let cache = self
            .fetch_groupware_resources(
                access_token.account_id(),
                account_id,
                SyncCollection::Calendar,
            )
            .await?;
        let query = EventQuery {
            server: self,
            access_token,
            account_id,
            cache: &cache,
            default_tz: request.arguments.resolved_time_zone()?,
            default_language: self.core.email.default_language,
            expand_recurrences: request.arguments.expand_recurrences.unwrap_or(false),
        };
        if query.expand_recurrences {
            request.assert_is_expandable()?;
        }

        let mut scope =
            EventScope::new(&query, &request.filter, !metadata_query.is_empty()).await?;
        let metadata_matches = metadata
            .evaluate(self, account_id, &metadata_query, || {
                scope.flagged_documents(&cache)
            })
            .await?;
        if request.matches_nothing() {
            scope.mask.clear();
        }
        let filter = std::mem::take(&mut request.filter);
        let mut filters = EventFilters::new(&query, &scope, metadata_matches, filter.len());
        for cond in filter {
            filters.push(cond).await?;
        }
        let EventFilters {
            conditions,
            instance_text,
            time_range,
            ..
        } = filters;
        let mode = if query.expand_recurrences {
            ResultMode::Instances(EventExpansion::new(&query, time_range, instance_text)?)
        } else {
            ResultMode::Events(EventSort::parse(request.sort.take().unwrap_or_default())?)
        };

        let results = self
            .search_store()
            .filter_account(
                SearchQuery::new(SearchIndex::Calendar)
                    .with_filters(conditions)
                    .with_account_id(account_id)
                    .with_mask(scope.mask),
            )
            .await?;
        let query_state = sampled.state(cache.get_state(false));
        let max_results = self.core.jmap.query_max_results;

        match mode {
            ResultMode::Events(sort) => {
                let results = sort.apply(&query, results);
                let mut response =
                    QueryResponseBuilder::new(results.len(), max_results, query_state, &request);
                for document_id in results {
                    if !response.add(0, document_id) {
                        break;
                    }
                }
                response.build()
            }
            ResultMode::Instances(expansion) => {
                let mut instances = expansion
                    .instances(results, scope.hidden_attendees.as_ref())
                    .await?;
                let mut response =
                    QueryResponseBuilder::new(instances.len(), max_results, query_state, &request);
                response.response.can_calculate_changes = false;
                if let Some(comparators) = &request.sort {
                    instances.sort_by(|a, b| a.cmp_with(b, comparators));
                }
                for instance in instances {
                    if !response.add(instance.prefix, instance.document_id) {
                        break;
                    }
                }
                response.build()
            }
        }
    }

    async fn calendar_query(
        &self,
        request: QueryRequest<calendar::Calendar>,
        access_token: &AccessToken,
        using: CapabilityIds,
    ) -> trc::Result<QueryResponse> {
        let metadata = ObjectMetadata::new(self, access_token, using, MetadataType::Calendar);
        let mut metadata_filters = Vec::new();
        for filter in &request.filter {
            match filter {
                Filter::Property(CalendarFilter::Metadata(filter)) => {
                    metadata_filters.push(filter);
                }
                Filter::Property(CalendarFilter::_T(other)) => {
                    return Err(trc::JmapEvent::UnsupportedFilter
                        .into_err()
                        .details(other.clone()));
                }
                Filter::And | Filter::Or | Filter::Not | Filter::Close => {}
            }
        }
        let metadata_query = metadata.query(metadata_filters)?;

        let account_id = request.account_id.document_id();
        let sampled = metadata.viewer_change_id(self, account_id).await?;
        let cache = self
            .fetch_groupware_resources(
                access_token.account_id(),
                account_id,
                SyncCollection::Calendar,
            )
            .await?;

        let is_member = access_token.is_member(account_id);
        let readable = if is_member {
            cache.document_ids(true).collect::<RoaringBitmap>()
        } else {
            cache.shared_containers(access_token, [Acl::Read, Acl::ReadItems], true)
        };
        let leaves = metadata
            .evaluate(self, account_id, &metadata_query, || {
                ResourceScope::Containers
                    .flagged_documents(&cache, (!is_member).then_some(&readable))
            })
            .await?;
        let results = request.filter.matching_containers(leaves, readable);

        let mut response = QueryResponseBuilder::new(
            results.len() as usize,
            self.core.jmap.query_max_results,
            sampled.state(cache.get_state(true)),
            &request,
        );

        for document_id in results {
            if !response.add(0, document_id) {
                break;
            }
        }

        response.build()
    }
}
