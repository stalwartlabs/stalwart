/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{
    api::{
        metadata::{MetadataType, ObjectMetadata},
        query::QueryResponseBuilder,
    },
    changes::state::StateManager,
};
use common::{Server, auth::AccessToken};
use email::sieve::ingest::SieveScriptIngest;
use jmap_proto::{
    method::query::{Filter, QueryRequest, QueryResponse},
    object::sieve::{Sieve, SieveComparator, SieveFilter},
    request::capability::CapabilityIds,
};
use std::{future::Future, mem};
use store::{
    IndexKeyPrefix, IterateParams, U32_LEN,
    roaring::RoaringBitmap,
    search::{SearchFilter, SearchQuery},
    write::{SearchIndex, key::DeserializeBigEndian},
};
use trc::AddContext;
use types::{
    collection::{Collection, SyncCollection},
    field::SieveField,
};

pub trait SieveScriptQuery: Sync + Send {
    fn sieve_script_query(
        &self,
        request: QueryRequest<Sieve>,
        access_token: &AccessToken,
        using: CapabilityIds,
    ) -> impl Future<Output = trc::Result<QueryResponse>> + Send;
}

impl SieveScriptQuery for Server {
    async fn sieve_script_query(
        &self,
        mut request: QueryRequest<Sieve>,
        access_token: &AccessToken,
        using: CapabilityIds,
    ) -> trc::Result<QueryResponse> {
        let account_id = request.account_id.document_id();
        let object_metadata =
            ObjectMetadata::new(self, access_token, using, MetadataType::SieveScript);
        let sampled = object_metadata.viewer_change_id(self, account_id).await?;
        let state = sampled.state(
            self.get_state(account_id, SyncCollection::SieveScript)
                .await?,
        );
        let mut filters = Vec::with_capacity(request.filter.len());
        let active_script_id = if request
            .filter
            .iter()
            .any(|f| matches!(f, Filter::Property(SieveFilter::IsActive(_))))
            || request.sort.as_ref().is_some_and(|s| {
                s.iter()
                    .any(|c| matches!(c.property, SieveComparator::IsActive))
            }) {
            self.sieve_script_get_active_id(account_id).await?
        } else {
            None
        };

        let mut document_ids = RoaringBitmap::new();
        let mut names = Vec::new();
        self.store()
            .iterate(
                IterateParams::new(
                    IndexKeyPrefix {
                        account_id,
                        collection: Collection::SieveScript.into(),
                        field: SieveField::Name.into(),
                    },
                    IndexKeyPrefix {
                        account_id,
                        collection: Collection::SieveScript.into(),
                        field: u8::from(SieveField::Name) + 1,
                    },
                )
                .no_values(),
                |key, _| {
                    let document_id = key.deserialize_be_u32(key.len() - U32_LEN)?;

                    names.push((
                        document_id,
                        key.get(IndexKeyPrefix::len()..key.len() - U32_LEN)
                            .and_then(|v| str::from_utf8(v).ok())
                            .unwrap_or_default()
                            .to_string(),
                    ));

                    document_ids.insert(document_id);

                    Ok(true)
                },
            )
            .await
            .caused_by(trc::location!())?;

        let metadata =
            object_metadata.query(request.filter.iter().filter_map(|filter| match filter {
                Filter::Property(SieveFilter::Metadata(filter)) => Some(filter),
                _ => None,
            }))?;
        let mut metadata_matches = object_metadata
            .evaluate(self, account_id, &metadata, || &document_ids)
            .await?
            .into_iter();

        for cond in mem::take(&mut request.filter) {
            match cond {
                Filter::Property(cond) => match cond {
                    SieveFilter::Name(name) => {
                        let name = name.to_lowercase();

                        filters.push(SearchFilter::is_in_set(RoaringBitmap::from_iter(
                            names
                                .iter()
                                .filter_map(|(id, n)| n.contains(&name).then_some(*id)),
                        )));
                    }
                    SieveFilter::IsActive(is_active) => {
                        if is_active {
                            if let Some(active_script_id) = active_script_id {
                                filters.push(SearchFilter::is_in_set(RoaringBitmap::from_iter([
                                    active_script_id,
                                ])));
                            } else {
                                // No active script, so no results
                                filters.push(SearchFilter::is_in_set(RoaringBitmap::new()));
                            }
                        } else {
                            let mut inactive_set = document_ids.clone();
                            if let Some(active_script_id) = active_script_id {
                                inactive_set.remove(active_script_id);
                            }
                            filters.push(SearchFilter::is_in_set(inactive_set));
                        }
                    }
                    SieveFilter::Metadata(_) => filters.push(SearchFilter::is_in_set(
                        metadata_matches.next().unwrap_or_default(),
                    )),
                    SieveFilter::_T(other) => {
                        return Err(trc::JmapEvent::UnsupportedFilter.into_err().details(other));
                    }
                },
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

        let mut name_ascending = None;
        let mut active_ascending = None;
        for comparator in request
            .sort
            .take()
            .filter(|s| !s.is_empty())
            .unwrap_or_default()
        {
            match comparator.property {
                SieveComparator::Name => {
                    name_ascending.get_or_insert(comparator.is_ascending);
                }
                SieveComparator::IsActive => {
                    if name_ascending.is_none() {
                        active_ascending.get_or_insert(comparator.is_ascending);
                    }
                }
                SieveComparator::_T(other) => {
                    return Err(trc::JmapEvent::UnsupportedSort.into_err().details(other));
                }
            };
        }
        if name_ascending == Some(false) {
            names.reverse();
        }

        let results = SearchQuery::new(SearchIndex::InMemory)
            .with_filters(filters)
            .with_mask(document_ids)
            .filter()
            .into_bitmap();

        let mut response = QueryResponseBuilder::new(
            results.len() as usize,
            self.core.jmap.query_max_results,
            state,
            &request,
        );

        let active = active_script_id
            .filter(|active_id| active_ascending.is_some() && results.contains(*active_id));
        let (first, last) = if active_ascending == Some(false) {
            (active, None)
        } else {
            (None, active)
        };
        let by_name = names
            .into_iter()
            .map(|(document_id, _)| document_id)
            .filter(|document_id| results.contains(*document_id) && Some(*document_id) != active);
        for document_id in first.into_iter().chain(by_name).chain(last) {
            if !response.add(0, document_id) {
                break;
            }
        }

        response.build()
    }
}
