/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{
    api::{
        items::{MatchedItems, RankItems},
        metadata::{MatchContainers, MetadataType, ObjectMetadata, ResourceScope},
        query::QueryResponseBuilder,
    },
    changes::state::JmapCacheState,
};
use common::{GroupwareResources, Server, auth::AccessToken};
use groupware::cache::GroupwareCache;
use jmap_proto::{
    method::query::{Filter, QueryRequest, QueryResponse},
    object::{
        addressbook::{AddressBook, AddressBookFilter},
        contact::{ContactCard, ContactCardComparator, ContactCardFilter},
    },
    request::{MaybeInvalid, capability::CapabilityIds},
};
use nlp::language::Language;
use std::vec::IntoIter;
use store::{
    roaring::RoaringBitmap,
    search::{ContactSearchField, QueryResults, SearchFilter, SearchQuery},
    write::SearchIndex,
};
use types::{acl::Acl, collection::SyncCollection};
use utils::sanitize_email;

pub trait ContactCardQuery: Sync + Send {
    fn contact_card_query(
        &self,
        request: QueryRequest<ContactCard>,
        access_token: &AccessToken,
        using: CapabilityIds,
    ) -> impl Future<Output = trc::Result<QueryResponse>> + Send;

    fn address_book_query(
        &self,
        request: QueryRequest<AddressBook>,
        access_token: &AccessToken,
        using: CapabilityIds,
    ) -> impl Future<Output = trc::Result<QueryResponse>> + Send;
}

impl ContactCardQuery for Server {
    async fn contact_card_query(
        &self,
        mut request: QueryRequest<ContactCard>,
        access_token: &AccessToken,
        using: CapabilityIds,
    ) -> trc::Result<QueryResponse> {
        let account_id = request.account_id.document_id();
        let metadata = ObjectMetadata::new(self, access_token, using, MetadataType::ContactCard);
        let sampled = metadata.viewer_change_id(self, account_id).await?;
        let metadata_query =
            metadata.query(request.filter.iter().filter_map(|filter| match filter {
                Filter::Property(ContactCardFilter::Metadata(filter)) => Some(filter),
                _ => None,
            }))?;
        let cache = self
            .fetch_groupware_resources(
                access_token.account_id(),
                account_id,
                SyncCollection::AddressBook,
            )
            .await?;
        let is_shared = access_token.is_shared(account_id);
        let mut mask = if is_shared {
            cache.shared_items(access_token, [Acl::ReadItems], true)
        } else {
            cache.document_ids(false).collect()
        };
        let metadata_matches = metadata
            .evaluate(self, account_id, &metadata_query, || {
                ResourceScope::Items.flagged_documents(&cache, is_shared.then_some(&mask))
            })
            .await?;
        if request.matches_nothing() {
            mask.clear();
        }
        let filter = std::mem::take(&mut request.filter);
        let mut filters = ContactFilters {
            cache: &cache,
            default_language: self.core.email.default_language,
            metadata_matches: metadata_matches.into_iter(),
            conditions: Vec::with_capacity(filter.len()),
        };
        for cond in filter {
            filters.push(cond)?;
        }
        let sort = request
            .sort
            .take()
            .unwrap_or_default()
            .into_iter()
            .map(|comparator| {
                ContactSortKey::parse(comparator.property).map(|key| (key, comparator.is_ascending))
            })
            .collect::<trc::Result<Vec<_>>>()?;

        let results = self
            .search_store()
            .filter_account(
                SearchQuery::new(SearchIndex::Contacts)
                    .with_filters(filters.conditions)
                    .with_account_id(account_id)
                    .with_mask(mask),
            )
            .await?;
        let results = if results.len() > 1 && !sort.is_empty() {
            let items = cache.matched_items(&results);
            let comparators = sort
                .into_iter()
                .map(|(key, is_ascending)| match key {
                    ContactSortKey::Created => {
                        items.rank_by(|item| item.created_at(), is_ascending)
                    }
                    ContactSortKey::Updated => {
                        items.rank_by(|item| item.modified_at(), is_ascending)
                    }
                })
                .collect();
            QueryResults::new(results, comparators).into_sorted()
        } else {
            results.into_iter().collect()
        };

        let mut response = QueryResponseBuilder::new(
            results.len(),
            self.core.jmap.query_max_results,
            sampled.state(cache.get_state(false)),
            &request,
        );

        for document_id in results {
            if !response.add(0, document_id) {
                break;
            }
        }

        response.build()
    }

    async fn address_book_query(
        &self,
        request: QueryRequest<AddressBook>,
        access_token: &AccessToken,
        using: CapabilityIds,
    ) -> trc::Result<QueryResponse> {
        let metadata = ObjectMetadata::new(self, access_token, using, MetadataType::AddressBook);
        let mut metadata_filters = Vec::new();
        for filter in &request.filter {
            match filter {
                Filter::Property(AddressBookFilter::Metadata(filter)) => {
                    metadata_filters.push(filter);
                }
                Filter::Property(AddressBookFilter::_T(other)) => {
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
                SyncCollection::AddressBook,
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

#[derive(Debug, Clone, Copy)]
enum ContactSortKey {
    Created,
    Updated,
}

impl ContactSortKey {
    fn parse(property: ContactCardComparator) -> trc::Result<Self> {
        match property {
            ContactCardComparator::Created => Ok(ContactSortKey::Created),
            ContactCardComparator::Updated => Ok(ContactSortKey::Updated),
            unsupported => Err(trc::JmapEvent::UnsupportedSort
                .into_err()
                .details(unsupported.into_string())),
        }
    }
}

const TEXT_KEYWORD_FIELDS: &[ContactSearchField] = &[
    ContactSearchField::Name,
    ContactSearchField::Nickname,
    ContactSearchField::Organization,
    ContactSearchField::Email,
    ContactSearchField::Phone,
    ContactSearchField::OnlineService,
    ContactSearchField::Address,
];

struct ContactFilters<'x> {
    cache: &'x GroupwareResources,
    default_language: Language,
    metadata_matches: IntoIter<RoaringBitmap>,
    conditions: Vec<SearchFilter>,
}

impl ContactFilters<'_> {
    fn push(&mut self, filter: Filter<ContactCardFilter>) -> trc::Result<()> {
        let condition = match filter {
            Filter::Property(ContactCardFilter::Text(text)) => {
                self.conditions.push(SearchFilter::Or);
                self.conditions.extend(
                    TEXT_KEYWORD_FIELDS
                        .iter()
                        .map(|field| SearchFilter::has_keyword(*field, text.clone())),
                );
                self.conditions.push(self.note(text));
                SearchFilter::End
            }
            Filter::Property(condition) => self.condition(condition)?,
            Filter::And => SearchFilter::And,
            Filter::Or => SearchFilter::Or,
            Filter::Not => SearchFilter::Not,
            Filter::Close => SearchFilter::End,
        };
        self.conditions.push(condition);
        Ok(())
    }

    fn note(&self, text: String) -> SearchFilter {
        SearchFilter::has_text_detect(ContactSearchField::Note, text, self.default_language)
    }

    fn condition(&mut self, condition: ContactCardFilter) -> trc::Result<SearchFilter> {
        let cache = self.cache;
        Ok(match condition {
            ContactCardFilter::InAddressBook(MaybeInvalid::Value(id)) => SearchFilter::is_in_set(
                RoaringBitmap::from_iter(cache.children_ids(id.document_id())),
            ),
            ContactCardFilter::Name(value)
            | ContactCardFilter::NameGiven(value)
            | ContactCardFilter::NameSurname(value)
            | ContactCardFilter::NameSurname2(value) => {
                SearchFilter::has_keyword(ContactSearchField::Name, value)
            }
            ContactCardFilter::Nickname(value) => {
                SearchFilter::has_keyword(ContactSearchField::Nickname, value)
            }
            ContactCardFilter::Organization(value) => {
                SearchFilter::has_keyword(ContactSearchField::Organization, value)
            }
            ContactCardFilter::Phone(value) => {
                SearchFilter::has_keyword(ContactSearchField::Phone, value)
            }
            ContactCardFilter::OnlineService(value) => {
                SearchFilter::has_keyword(ContactSearchField::OnlineService, value)
            }
            ContactCardFilter::Address(value) => {
                SearchFilter::has_keyword(ContactSearchField::Address, value)
            }
            ContactCardFilter::Email(email) => SearchFilter::has_keyword(
                ContactSearchField::Email,
                sanitize_email(&email).unwrap_or(email),
            ),
            ContactCardFilter::HasMember(value) => {
                SearchFilter::has_keyword(ContactSearchField::Member, value)
            }
            ContactCardFilter::Note(value) => self.note(value),
            ContactCardFilter::Kind(value) => {
                SearchFilter::text_eq(ContactSearchField::Kind, value)
            }
            ContactCardFilter::Uid(uid) => SearchFilter::is_in_set(cache.uid_matches(&uid)),
            ContactCardFilter::CreatedBefore(date) => {
                let date = date.timestamp();
                SearchFilter::is_in_set(
                    cache.matching(|r| r.created_at().is_some_and(|created| created < date)),
                )
            }
            ContactCardFilter::CreatedAfter(date) => {
                let date = date.timestamp();
                SearchFilter::is_in_set(
                    cache.matching(|r| r.created_at().is_some_and(|created| created > date)),
                )
            }
            ContactCardFilter::UpdatedBefore(date) => {
                let date = date.timestamp();
                SearchFilter::is_in_set(
                    cache.matching(|r| r.modified_at().is_some_and(|modified| modified < date)),
                )
            }
            ContactCardFilter::UpdatedAfter(date) => {
                let date = date.timestamp();
                SearchFilter::is_in_set(
                    cache.matching(|r| r.modified_at().is_some_and(|modified| modified > date)),
                )
            }
            ContactCardFilter::Metadata(_) => {
                SearchFilter::is_in_set(self.metadata_matches.next().unwrap_or_default())
            }
            unsupported => {
                return Err(trc::JmapEvent::UnsupportedFilter
                    .into_err()
                    .details(unsupported.into_string()));
            }
        })
    }
}
