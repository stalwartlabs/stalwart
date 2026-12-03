/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::{QUOTA_RESOURCE_TYPE, QUOTA_SCOPE, quota_types};
use crate::api::query::QueryResponseBuilder;
use common::{Server, auth::AccessToken};
use jmap_proto::{
    method::query::{Filter, QueryRequest, QueryResponse},
    object::quota::{Quota, QuotaComparator, QuotaFilter},
    request::capability::CapabilityIds,
    types::state::State,
};
use std::future::Future;
use store::{
    roaring::RoaringBitmap,
    search::{SearchFilter, SearchQuery},
    write::SearchIndex,
};
use trc::AddContext;
use types::type_state::DataType;

pub trait QuotaQuery: Sync + Send {
    fn quota_query(
        &self,
        request: QueryRequest<Quota>,
        access_token: &AccessToken,
        using: CapabilityIds,
    ) -> impl Future<Output = trc::Result<QueryResponse>> + Send;
}

impl QuotaQuery for Server {
    async fn quota_query(
        &self,
        mut request: QueryRequest<Quota>,
        _access_token: &AccessToken,
        using: CapabilityIds,
    ) -> trc::Result<QueryResponse> {
        let account = self
            .account(request.account_id.document_id())
            .await
            .caused_by(trc::location!())?;
        let mut quota_ids = RoaringBitmap::new();
        if account.disk_quota() > 0 && quota_types(using).next().is_some() {
            quota_ids.insert(0);
        }

        let mut filters = Vec::with_capacity(request.filter.len());
        for cond in std::mem::take(&mut request.filter) {
            match cond {
                Filter::Property(cond) => {
                    let is_match = match cond {
                        QuotaFilter::Name(name) => account.name().contains(name.as_str()),
                        QuotaFilter::Scope(scope) => scope == QUOTA_SCOPE,
                        QuotaFilter::ResourceType(resource_type) => {
                            resource_type == QUOTA_RESOURCE_TYPE
                        }
                        QuotaFilter::Type(typ) => DataType::parse(&typ)
                            .is_some_and(|typ| quota_types(using).any(|t| t == typ)),
                        QuotaFilter::_T(unsupported) => {
                            return Err(trc::JmapEvent::UnsupportedFilter
                                .into_err()
                                .details(unsupported));
                        }
                    };
                    filters.push(SearchFilter::is_in_set(if is_match {
                        quota_ids.clone()
                    } else {
                        RoaringBitmap::new()
                    }));
                }
                Filter::And => {
                    filters.push(SearchFilter::And);
                }
                Filter::Or => {
                    filters.push(SearchFilter::Or);
                }
                Filter::Not => {
                    filters.push(SearchFilter::Not);
                }
                Filter::Close => {
                    filters.push(SearchFilter::End);
                }
            }
        }

        for comparator in request.sort.take().unwrap_or_default() {
            if let QuotaComparator::_T(unsupported) = comparator.property {
                return Err(trc::JmapEvent::UnsupportedSort
                    .into_err()
                    .details(unsupported));
            }
        }

        let results = SearchQuery::new(SearchIndex::InMemory)
            .with_filters(filters)
            .with_mask(quota_ids)
            .filter()
            .into_bitmap();

        let mut response = QueryResponseBuilder::new(
            results.len() as usize,
            self.core.jmap.query_max_results,
            State::Initial,
            &request,
        );
        response.response.can_calculate_changes = false;

        for document_id in &results {
            if !response.add(0, document_id) {
                break;
            }
        }

        response.build()
    }
}
