/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

mod sort;

use crate::{
    api::{
        metadata::{MetadataType, ObjectMetadata},
        query::QueryResponseBuilder,
    },
    changes::state::JmapCacheState,
};
use common::{Server, auth::AccessToken};
use email::cache::{MessageCacheFetch, mailbox::MailboxCacheAccess};
use jmap_proto::{
    method::query::{Filter, QueryRequest, QueryResponse},
    object::mailbox::{Mailbox, MailboxFilter},
    request::capability::CapabilityIds,
};
use sort::MailboxSort;
use std::{future::Future, mem};
use store::{
    roaring::RoaringBitmap,
    search::{SearchFilter, SearchQuery},
    write::SearchIndex,
};
use types::{acl::Acl, collection::Collection, metadata::MetadataKinds, special_use::SpecialUse};
use utils::text::IgnoreCaseNeedle;

pub trait MailboxQuery: Sync + Send {
    fn mailbox_query(
        &self,
        request: QueryRequest<Mailbox>,
        access_token: &AccessToken,
        using: CapabilityIds,
    ) -> impl Future<Output = trc::Result<QueryResponse>> + Send;
}

impl MailboxQuery for Server {
    async fn mailbox_query(
        &self,
        mut request: QueryRequest<Mailbox>,
        access_token: &AccessToken,
        using: CapabilityIds,
    ) -> trc::Result<QueryResponse> {
        let account_id = request.account_id.document_id();
        let personal_id = access_token.personal_id(account_id, Collection::Mailbox);
        let filter_as_tree = request.arguments.filter_as_tree.unwrap_or(false);
        let mut filters = Vec::with_capacity(request.filter.len());
        let object_metadata = ObjectMetadata::new(self, access_token, using, MetadataType::Mailbox);
        let sampled = object_metadata.viewer_change_id(self, account_id).await?;
        let mailboxes = self.get_cached_messages(account_id).await?;
        let readable: RoaringBitmap = if access_token.is_shared(account_id) {
            mailboxes.shared_mailboxes(access_token, Acl::Read)
        } else {
            mailboxes.mailbox_ids(|_| true)
        };
        let metadata =
            object_metadata.query(request.filter.iter().filter_map(|filter| match filter {
                Filter::Property(MailboxFilter::Metadata(filter)) => Some(filter),
                _ => None,
            }))?;
        let mut metadata_matches = object_metadata
            .evaluate(self, account_id, &metadata, || {
                mailboxes.mailbox_ids(|mailbox| {
                    mailbox.metadata_kinds.contains(MetadataKinds::JMAP)
                        && readable.contains(mailbox.document_id)
                })
            })
            .await?
            .into_iter();

        for filter in mem::take(&mut request.filter) {
            filters.push(match filter {
                Filter::Property(filter) => SearchFilter::is_in_set(match filter {
                    MailboxFilter::ParentId(parent_id) => {
                        let parent_id = parent_id
                            .and_then(|id| id.try_unwrap().map(|id| id.document_id()))
                            .unwrap_or(u32::MAX);
                        mailboxes.mailbox_ids(|mailbox| mailbox.parent_id == parent_id)
                    }
                    MailboxFilter::Name(name) => {
                        #[cfg(any(feature = "dev_mode", stalwart_tests))]
                        {
                            if name == "__sleep" {
                                tokio::time::sleep(std::time::Duration::from_secs(1)).await;
                            }
                        }
                        let name = IgnoreCaseNeedle::new(&name);
                        mailboxes.mailbox_ids(|mailbox| name.contains(&mailbox.name))
                    }
                    MailboxFilter::Role(role) => {
                        let role = role.unwrap_or(SpecialUse::None);
                        mailboxes.mailbox_ids(|mailbox| mailbox.role == role)
                    }
                    MailboxFilter::HasAnyRole(has_role) => mailboxes
                        .mailbox_ids(|mailbox| (mailbox.role != SpecialUse::None) == has_role),
                    MailboxFilter::IsSubscribed(is_subscribed) => {
                        mailboxes.mailbox_ids(|mailbox| {
                            mailbox.subscribers.contains(&personal_id) == is_subscribed
                        })
                    }
                    MailboxFilter::Metadata(_) => metadata_matches.next().unwrap_or_default(),
                    MailboxFilter::_T(other) => {
                        return Err(trc::JmapEvent::UnsupportedFilter.into_err().details(other));
                    }
                }),
                Filter::And => SearchFilter::And,
                Filter::Or => SearchFilter::Or,
                Filter::Not => SearchFilter::Not,
                Filter::Close => SearchFilter::End,
            });
        }

        let sort = MailboxSort::new(
            request.sort.take(),
            request.arguments.sort_as_tree.unwrap_or(false),
        )?;
        let mut results = SearchQuery::new(SearchIndex::InMemory)
            .with_filters(filters)
            .with_mask(readable)
            .filter()
            .into_bitmap();

        if filter_as_tree {
            let mut new_results = RoaringBitmap::new();

            for document_id in &results {
                let mut check_id = document_id;
                for _ in 0..self.core.email.mailbox_max_depth {
                    let Some(mailbox) = mailboxes.mailbox_by_id(&check_id) else {
                        break;
                    };
                    match mailbox.parent_id() {
                        Some(parent_id) if results.contains(parent_id) => {
                            check_id = parent_id;
                        }
                        Some(_) => break,
                        None => {
                            new_results.insert(document_id);
                            break;
                        }
                    }
                }
            }

            results = new_results;
        }

        let mut response = QueryResponseBuilder::new(
            results.len() as usize,
            self.core.jmap.query_max_results,
            sampled.state(mailboxes.get_state(true)),
            &request,
        );

        for document_id in sort.sort(&mailboxes.mailboxes, &results) {
            if !response.add(0, document_id) {
                break;
            }
        }

        response.build()
    }
}
