/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{
    api::query::QueryResponseBuilder,
    principal::{DirectoryQuery, PrincipalRef, get::PrincipalGet},
};
use common::{
    Server,
    auth::{AccessToken, EmailCache},
};
use compact_str::ToCompactString;
use groupware::decode_mailto_address;
use jmap_proto::{
    method::query::{Filter, QueryRequest, QueryResponse},
    object::principal::{Principal, PrincipalFilter, PrincipalType},
    request::capability::{Capability, CapabilityIds},
    types::state::State,
};
use registry::{
    schema::{
        enums::{AccountType, ResourceKind},
        prelude::{ObjectType, Permission, Property},
        structs::MailingList,
    },
    types::EnumImpl,
};
use std::future::Future;
use store::{
    registry::RegistryQuery,
    roaring::RoaringBitmap,
    search::{SearchFilter, SearchQuery},
    write::SearchIndex,
};
use trc::AddContext;
use utils::sanitize_email;

pub trait PrincipalQuery: Sync + Send {
    fn principal_query(
        &self,
        request: QueryRequest<Principal>,
        access_token: &AccessToken,
        using: CapabilityIds,
    ) -> impl Future<Output = trc::Result<QueryResponse>> + Send;
}

impl PrincipalQuery for Server {
    async fn principal_query(
        &self,
        mut request: QueryRequest<Principal>,
        access_token: &AccessToken,
        using: CapabilityIds,
    ) -> trc::Result<QueryResponse> {
        if !self.core.groupware.allow_directory_query
            && !access_token.has_permission(Permission::SysAccountQuery)
        {
            return Err(trc::JmapEvent::Forbidden
                .into_err()
                .details("The administrator has disabled directory queries."));
        }

        let needs_all_ids = request.filter.is_empty()
            || request.filter.iter().any(|cond| {
                matches!(
                    cond,
                    Filter::Not | Filter::Property(PrincipalFilter::AccountIds(_))
                )
            });
        let search = PrincipalSearch::new(self, access_token, needs_all_ids).await?;
        let mut account_filters = Vec::with_capacity(request.filter.len());
        let mut list_filters = Vec::with_capacity(if search.list_mailing_lists {
            request.filter.len()
        } else {
            0
        });
        for cond in std::mem::take(&mut request.filter) {
            let (account_filter, list_filter) = match cond {
                Filter::Property(cond) => {
                    let matches = search.matches(cond, using).await?;
                    (
                        SearchFilter::is_in_set(matches.accounts),
                        SearchFilter::is_in_set(matches.lists),
                    )
                }
                Filter::And => (SearchFilter::And, SearchFilter::And),
                Filter::Or => (SearchFilter::Or, SearchFilter::Or),
                Filter::Not => (SearchFilter::Not, SearchFilter::Not),
                Filter::Close => (SearchFilter::End, SearchFilter::End),
            };
            account_filters.push(account_filter);
            if search.list_mailing_lists {
                list_filters.push(list_filter);
            }
        }

        let list_results = if search.list_mailing_lists {
            list_filters.matching_ids(search.all_lists)
        } else {
            RoaringBitmap::new()
        };
        let results = account_filters.matching_ids(search.all_accounts);

        let mut response = QueryResponseBuilder::new(
            usize::try_from(results.len().saturating_add(list_results.len())).unwrap_or(usize::MAX),
            self.core.jmap.query_max_results,
            State::Initial,
            &request,
        );

        for id in results
            .into_iter()
            .map(PrincipalRef::Account)
            .chain(list_results.into_iter().map(PrincipalRef::MailingList))
        {
            if !response.add_id(id.id()) {
                break;
            }
        }

        response.build()
    }
}

fn contains_ignore_ascii_case(haystack: &str, needle: &str) -> bool {
    haystack
        .as_bytes()
        .windows(needle.len())
        .any(|window| window.eq_ignore_ascii_case(needle.as_bytes()))
}

trait DirectoryFilters {
    fn matching_ids(self, all_ids: Option<RoaringBitmap>) -> RoaringBitmap;
}

impl DirectoryFilters for Vec<SearchFilter> {
    fn matching_ids(self, all_ids: Option<RoaringBitmap>) -> RoaringBitmap {
        let mask = all_ids.unwrap_or_else(|| {
            self.iter()
                .filter_map(|filter| match filter {
                    SearchFilter::DocumentSet(set) => Some(set),
                    _ => None,
                })
                .fold(RoaringBitmap::new(), |mut mask, set| {
                    mask |= set;
                    mask
                })
        });

        SearchQuery::new(SearchIndex::InMemory)
            .with_filters(self)
            .with_mask(mask)
            .filter()
            .into_bitmap()
    }
}

trait DirectoryText {
    fn matches_text(&self, text: &str) -> bool;
}

impl DirectoryText for MailingList {
    fn matches_text(&self, text: &str) -> bool {
        let mut tokens = text
            .split(|ch: char| !ch.is_alphanumeric())
            .filter(|token| !token.is_empty())
            .peekable();
        tokens.peek().is_some()
            && tokens.all(|token| {
                contains_ignore_ascii_case(&self.name, token)
                    || self
                        .description
                        .as_deref()
                        .is_some_and(|description| contains_ignore_ascii_case(description, token))
                    || self
                        .aliases
                        .values()
                        .any(|alias| alias.enable && contains_ignore_ascii_case(&alias.name, token))
            })
    }
}

#[derive(Debug, Default)]
struct PrincipalMatches {
    accounts: RoaringBitmap,
    lists: RoaringBitmap,
}

struct PrincipalSearch<'x> {
    server: &'x Server,
    access_token: &'x AccessToken,
    list_mailing_lists: bool,
    all_accounts: Option<RoaringBitmap>,
    all_lists: Option<RoaringBitmap>,
}

impl<'x> PrincipalSearch<'x> {
    async fn new(
        server: &'x Server,
        access_token: &'x AccessToken,
        needs_all_ids: bool,
    ) -> trc::Result<Self> {
        let mut search = PrincipalSearch {
            server,
            access_token,
            list_mailing_lists: server.core.groupware.list_mailing_lists,
            all_accounts: None,
            all_lists: None,
        };
        if needs_all_ids {
            search.all_accounts = Some(
                search
                    .query(access_token.directory_query(ObjectType::Account))
                    .await?,
            );
            if search.list_mailing_lists {
                search.all_lists = Some(
                    search
                        .query(access_token.directory_query(ObjectType::MailingList))
                        .await?,
                );
            }
        }
        Ok(search)
    }

    async fn query(&self, query: RegistryQuery) -> trc::Result<RoaringBitmap> {
        self.server
            .registry()
            .query::<RoaringBitmap>(query)
            .await
            .caused_by(trc::location!())
    }

    async fn matches(
        &self,
        filter: PrincipalFilter,
        using: CapabilityIds,
    ) -> trc::Result<PrincipalMatches> {
        match filter {
            PrincipalFilter::Email(address) => Ok(PrincipalMatches {
                accounts: self.accounts_by_email(&address).await?,
                lists: self.lists_by_email(&address).await?,
            }),
            PrincipalFilter::CalendarAddress(address)
                if using.contains(Capability::PrincipalsAvailability) =>
            {
                Ok(PrincipalMatches {
                    accounts: match sanitize_email(decode_mailto_address(&address).as_ref()) {
                        Some(address) => self.accounts_by_email(&address).await?,
                        None => RoaringBitmap::new(),
                    },
                    lists: RoaringBitmap::new(),
                })
            }
            PrincipalFilter::AccountIds(ids) => Ok(PrincipalMatches {
                accounts: ids
                    .into_iter()
                    .filter_map(PrincipalRef::account_id)
                    .filter(|id| {
                        self.all_accounts
                            .as_ref()
                            .is_some_and(|ids| ids.contains(*id))
                    })
                    .collect(),
                lists: RoaringBitmap::new(),
            }),
            PrincipalFilter::Name(text) | PrincipalFilter::Text(text) => Ok(PrincipalMatches {
                lists: self.lists_by_text(&text).await?,
                accounts: self.accounts_by_text(text).await?,
            }),
            PrincipalFilter::Type(principal_type) => self.by_type(principal_type).await,
            other => Err(trc::JmapEvent::UnsupportedFilter
                .into_err()
                .details(other.to_compact_string())),
        }
    }

    async fn by_type(&self, principal_type: PrincipalType) -> trc::Result<PrincipalMatches> {
        let (property, value) = match principal_type {
            PrincipalType::Individual => (Property::Type, AccountType::User.to_id()),
            PrincipalType::Group => (Property::Type, AccountType::Group.to_id()),
            PrincipalType::Location => (Property::Kind, ResourceKind::Room.to_id()),
            PrincipalType::Resource => (Property::Kind, ResourceKind::Equipment.to_id()),
            PrincipalType::Other => return Ok(PrincipalMatches::default()),
        };
        Ok(PrincipalMatches {
            accounts: self
                .query(
                    self.access_token
                        .directory_query(ObjectType::Account)
                        .equal(property, value),
                )
                .await?,
            lists: match (principal_type, &self.all_lists) {
                (PrincipalType::Group, Some(all_lists)) => all_lists.clone(),
                (PrincipalType::Group, None) if self.list_mailing_lists => {
                    self.query(self.access_token.directory_query(ObjectType::MailingList))
                        .await?
                }
                _ => RoaringBitmap::new(),
            },
        })
    }

    async fn accounts_by_email(&self, address: &str) -> trc::Result<RoaringBitmap> {
        Ok(
            match self.server.account_id_from_email(address, false).await? {
                Some(account_id)
                    if self
                        .server
                        .visible_principal(self.access_token, account_id)
                        .await?
                        .is_some() =>
                {
                    RoaringBitmap::from_iter([account_id])
                }
                _ => RoaringBitmap::new(),
            },
        )
    }

    async fn accounts_by_text(&self, text: String) -> trc::Result<RoaringBitmap> {
        let mut ids = if text.contains('@') {
            self.accounts_by_email(&text).await?
        } else {
            RoaringBitmap::new()
        };
        ids |= self
            .query(
                self.access_token
                    .directory_query(ObjectType::Account)
                    .text(Property::Text, text),
            )
            .await?;
        Ok(ids)
    }

    async fn lists_by_email(&self, address: &str) -> trc::Result<RoaringBitmap> {
        if !self.list_mailing_lists {
            return Ok(RoaringBitmap::new());
        }
        Ok(match self.server.rcpt_id_from_email(address).await? {
            Some(EmailCache::MailingList(list_id))
                if self
                    .server
                    .visible_mailing_list(self.access_token, list_id)
                    .await?
                    .is_some() =>
            {
                RoaringBitmap::from_iter([list_id])
            }
            _ => RoaringBitmap::new(),
        })
    }

    async fn lists_by_text(&self, text: &str) -> trc::Result<RoaringBitmap> {
        if !self.list_mailing_lists {
            return Ok(RoaringBitmap::new());
        }
        let mut ids = if text.contains('@') {
            self.lists_by_email(text).await?
        } else {
            RoaringBitmap::new()
        };
        let candidates = self
            .query(
                self.access_token
                    .directory_query(ObjectType::MailingList)
                    .text(Property::Text, text),
            )
            .await?;
        for list_id in candidates {
            if !ids.contains(list_id)
                && self
                    .server
                    .registry()
                    .object::<MailingList>(list_id.into())
                    .await
                    .caused_by(trc::location!())?
                    .is_some_and(|list| list.matches_text(text))
            {
                ids.insert(list_id);
            }
        }
        Ok(ids)
    }
}
