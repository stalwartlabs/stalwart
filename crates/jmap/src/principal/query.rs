/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{
    api::query::QueryResponseBuilder,
    principal::{PrincipalRef, directory_query, get::PrincipalGet},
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

        let list_mailing_lists = self.core.groupware.list_mailing_lists;
        let needs_all_ids = request.filter.is_empty()
            || request.filter.iter().any(|cond| {
                matches!(
                    cond,
                    Filter::Not | Filter::Property(PrincipalFilter::AccountIds(_))
                )
            });
        let principal_ids = if needs_all_ids {
            Some(
                self.registry()
                    .query::<RoaringBitmap>(directory_query(ObjectType::Account, access_token))
                    .await
                    .caused_by(trc::location!())?,
            )
        } else {
            None
        };
        let all_list_ids = if list_mailing_lists && needs_all_ids {
            Some(
                self.registry()
                    .query::<RoaringBitmap>(directory_query(ObjectType::MailingList, access_token))
                    .await
                    .caused_by(trc::location!())?,
            )
        } else {
            None
        };

        let mut filters = Vec::with_capacity(request.filter.len());
        let mut list_filters = Vec::with_capacity(if list_mailing_lists {
            request.filter.len()
        } else {
            0
        });
        for cond in std::mem::take(&mut request.filter) {
            let list_filter = match cond {
                Filter::Property(cond) => match cond {
                    PrincipalFilter::Email(address) => {
                        let account_id = self.account_id_from_email(&address, false).await?;
                        filters.push(SearchFilter::is_in_set(
                            visible_principal_ids(self, access_token, account_id).await?,
                        ));
                        if list_mailing_lists {
                            SearchFilter::is_in_set(
                                visible_list_ids(self, access_token, &address).await?,
                            )
                        } else {
                            continue;
                        }
                    }
                    PrincipalFilter::CalendarAddress(address)
                        if using.contains(Capability::PrincipalsAvailability) =>
                    {
                        let account_id =
                            match sanitize_email(decode_mailto_address(&address).as_ref()) {
                                Some(address) => {
                                    self.account_id_from_email(&address, false).await?
                                }
                                None => None,
                            };
                        filters.push(SearchFilter::is_in_set(
                            visible_principal_ids(self, access_token, account_id).await?,
                        ));
                        SearchFilter::is_in_set(RoaringBitmap::new())
                    }
                    PrincipalFilter::AccountIds(ids) => {
                        filters.push(SearchFilter::is_in_set(
                            ids.into_iter()
                                .filter_map(PrincipalRef::account_id)
                                .filter(|id| {
                                    principal_ids.as_ref().is_some_and(|ids| ids.contains(*id))
                                })
                                .collect::<RoaringBitmap>(),
                        ));
                        SearchFilter::is_in_set(RoaringBitmap::new())
                    }
                    PrincipalFilter::Name(text) | PrincipalFilter::Text(text) => {
                        let has_address = text.contains('@');
                        let list_ids = if list_mailing_lists {
                            let mut ids = if has_address {
                                visible_list_ids(self, access_token, &text).await?
                            } else {
                                RoaringBitmap::new()
                            };
                            let candidates = self
                                .registry()
                                .query::<RoaringBitmap>(
                                    directory_query(ObjectType::MailingList, access_token)
                                        .text(Property::Text, text.as_str()),
                                )
                                .await
                                .caused_by(trc::location!())?;
                            for list_id in candidates {
                                if !ids.contains(list_id)
                                    && list_matches_text(self, list_id, &text).await?
                                {
                                    ids.insert(list_id);
                                }
                            }
                            Some(ids)
                        } else {
                            None
                        };

                        let mut ids = if has_address {
                            let account_id = self.account_id_from_email(&text, false).await?;
                            visible_principal_ids(self, access_token, account_id).await?
                        } else {
                            RoaringBitmap::new()
                        };
                        ids |= self
                            .registry()
                            .query::<RoaringBitmap>(
                                directory_query(ObjectType::Account, access_token)
                                    .text(Property::Text, text),
                            )
                            .await
                            .caused_by(trc::location!())?;
                        filters.push(SearchFilter::is_in_set(ids));

                        match list_ids {
                            Some(ids) => SearchFilter::is_in_set(ids),
                            None => continue,
                        }
                    }
                    PrincipalFilter::Type(principal_type) => {
                        let (property, value) = match principal_type {
                            PrincipalType::Individual => {
                                (Property::Type, AccountType::User.to_id())
                            }
                            PrincipalType::Group => (Property::Type, AccountType::Group.to_id()),
                            PrincipalType::Location => (Property::Kind, ResourceKind::Room.to_id()),
                            PrincipalType::Resource => {
                                (Property::Kind, ResourceKind::Equipment.to_id())
                            }
                            PrincipalType::Other => {
                                filters.push(SearchFilter::is_in_set(Default::default()));
                                if list_mailing_lists {
                                    list_filters.push(SearchFilter::is_in_set(Default::default()));
                                }
                                continue;
                            }
                        };

                        filters.push(SearchFilter::is_in_set(
                            self.registry()
                                .query::<RoaringBitmap>(
                                    directory_query(ObjectType::Account, access_token)
                                        .equal(property, value),
                                )
                                .await
                                .caused_by(trc::location!())?,
                        ));

                        match (principal_type, &all_list_ids) {
                            _ if !list_mailing_lists => continue,
                            (PrincipalType::Group, Some(all_list_ids)) => {
                                SearchFilter::is_in_set(all_list_ids.clone())
                            }
                            (PrincipalType::Group, None) => SearchFilter::is_in_set(
                                self.registry()
                                    .query::<RoaringBitmap>(directory_query(
                                        ObjectType::MailingList,
                                        access_token,
                                    ))
                                    .await
                                    .caused_by(trc::location!())?,
                            ),
                            _ => SearchFilter::is_in_set(RoaringBitmap::new()),
                        }
                    }
                    other => {
                        return Err(trc::JmapEvent::UnsupportedFilter
                            .into_err()
                            .details(other.to_compact_string()));
                    }
                },
                Filter::And => {
                    filters.push(SearchFilter::And);
                    SearchFilter::And
                }
                Filter::Or => {
                    filters.push(SearchFilter::Or);
                    SearchFilter::Or
                }
                Filter::Not => {
                    filters.push(SearchFilter::Not);
                    SearchFilter::Not
                }
                Filter::Close => {
                    filters.push(SearchFilter::End);
                    SearchFilter::End
                }
            };
            if list_mailing_lists {
                list_filters.push(list_filter);
            }
        }

        let results = filter_ids(filters, principal_ids);
        let list_results = if list_mailing_lists {
            filter_ids(list_filters, all_list_ids)
        } else {
            RoaringBitmap::new()
        };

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

fn filter_ids(filters: Vec<SearchFilter>, all_ids: Option<RoaringBitmap>) -> RoaringBitmap {
    let mask = all_ids.unwrap_or_else(|| {
        filters
            .iter()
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
        .with_filters(filters)
        .with_mask(mask)
        .filter()
        .into_bitmap()
}

async fn list_matches_text(server: &Server, list_id: u32, text: &str) -> trc::Result<bool> {
    let Some(list) = server
        .registry()
        .object::<MailingList>(list_id.into())
        .await
        .caused_by(trc::location!())?
    else {
        return Ok(false);
    };
    let mut tokens = text
        .split(|ch: char| !ch.is_alphanumeric())
        .filter(|token| !token.is_empty())
        .peekable();
    Ok(tokens.peek().is_some()
        && tokens.all(|token| {
            contains_ignore_ascii_case(&list.name, token)
                || list
                    .description
                    .as_deref()
                    .is_some_and(|description| contains_ignore_ascii_case(description, token))
                || list
                    .aliases
                    .values()
                    .any(|alias| alias.enable && contains_ignore_ascii_case(&alias.name, token))
        }))
}

fn contains_ignore_ascii_case(haystack: &str, needle: &str) -> bool {
    haystack
        .as_bytes()
        .windows(needle.len())
        .any(|window| window.eq_ignore_ascii_case(needle.as_bytes()))
}

async fn visible_list_ids(
    server: &Server,
    access_token: &AccessToken,
    address: &str,
) -> trc::Result<RoaringBitmap> {
    Ok(match server.rcpt_id_from_email(address).await? {
        Some(EmailCache::MailingList(list_id))
            if server
                .visible_mailing_list(access_token, list_id)
                .await?
                .is_some() =>
        {
            RoaringBitmap::from_iter([list_id])
        }
        _ => RoaringBitmap::new(),
    })
}

async fn visible_principal_ids(
    server: &Server,
    access_token: &AccessToken,
    account_id: Option<u32>,
) -> trc::Result<RoaringBitmap> {
    Ok(match account_id {
        Some(account_id)
            if server
                .visible_principal(access_token, account_id)
                .await?
                .is_some() =>
        {
            RoaringBitmap::from_iter([account_id])
        }
        _ => RoaringBitmap::new(),
    })
}
