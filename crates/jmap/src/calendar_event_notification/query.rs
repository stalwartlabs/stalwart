/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{
    api::{items::MatchedItems, query::QueryResponseBuilder},
    calendar_event_notification::NotificationTypeFlags,
    changes::state::JmapCacheState,
};
use common::{Server, auth::AccessToken};
use groupware::{cache::GroupwareCache, calendar::notification::CalendarNotificationViewers};
use jmap_proto::{
    method::query::{Filter, QueryRequest, QueryResponse},
    object::calendar_event_notification::{
        CalendarEventNotification, CalendarEventNotificationComparator,
        CalendarEventNotificationFilter, CalendarEventNotificationType as NotificationType,
    },
    request::IntoValid,
};
use store::{
    roaring::RoaringBitmap,
    search::{SearchFilter, SearchQuery},
    write::SearchIndex,
};
use trc::AddContext;
use types::collection::SyncCollection;

pub trait CalendarEventNotificationQuery: Sync + Send {
    fn calendar_event_notification_query(
        &self,
        request: QueryRequest<CalendarEventNotification>,
        access_token: &AccessToken,
    ) -> impl Future<Output = trc::Result<QueryResponse>> + Send;
}

impl CalendarEventNotificationQuery for Server {
    async fn calendar_event_notification_query(
        &self,
        mut request: QueryRequest<CalendarEventNotification>,
        access_token: &AccessToken,
    ) -> trc::Result<QueryResponse> {
        let account_id = request.account_id.document_id();
        let mut filters = Vec::with_capacity(request.filter.len());
        let cache = self
            .fetch_groupware_resources(
                access_token.account_id(),
                account_id,
                SyncCollection::CalendarEventNotification,
            )
            .await?;

        let visible_ids = self
            .notification_viewer(access_token, account_id)
            .await
            .caused_by(trc::location!())?
            .visible_notifications(&cache);

        for cond in std::mem::take(&mut request.filter) {
            match cond {
                Filter::Property(cond) => match cond {
                    CalendarEventNotificationFilter::Before(before) => {
                        let before = before.timestamp();
                        filters.push(SearchFilter::is_in_set(cache.matching(|r| {
                            !r.is_container()
                                && r.created_at().is_some_and(|created| created < before)
                        })));
                    }
                    CalendarEventNotificationFilter::After(after) => {
                        let after = after.timestamp();
                        filters.push(SearchFilter::is_in_set(cache.matching(|r| {
                            !r.is_container()
                                && r.created_at().is_some_and(|created| created >= after)
                        })));
                    }
                    CalendarEventNotificationFilter::Type(notification_type) => {
                        filters.push(SearchFilter::is_in_set(cache.matching(|r| {
                            !r.is_container()
                                && r.notification().is_some_and(|notification| {
                                    NotificationType::from_flags(notification.flags)
                                        == notification_type
                                })
                        })));
                    }
                    CalendarEventNotificationFilter::CalendarEventIds(ids) => {
                        let event_ids = ids
                            .into_valid()
                            .map(|id| id.document_id())
                            .collect::<RoaringBitmap>();
                        filters.push(SearchFilter::is_in_set(cache.matching(|r| {
                            !r.is_container()
                                && r.event_id().is_some_and(|id| event_ids.contains(id))
                        })));
                    }
                    unsupported => {
                        return Err(trc::JmapEvent::UnsupportedFilter
                            .into_err()
                            .details(unsupported.into_string()));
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

        let mut is_ascending = true;
        for comparator in request.sort.take().unwrap_or_default() {
            match comparator.property {
                CalendarEventNotificationComparator::Created => {
                    is_ascending = comparator.is_ascending;
                }
                CalendarEventNotificationComparator::_T(unsupported) => {
                    return Err(trc::JmapEvent::UnsupportedSort
                        .into_err()
                        .details(unsupported));
                }
            };
        }
        let results = SearchQuery::new(SearchIndex::InMemory)
            .with_filters(filters)
            .with_mask(visible_ids)
            .filter()
            .into_bitmap();

        let mut response = QueryResponseBuilder::new(
            results.len() as usize,
            self.core.jmap.query_max_results,
            cache.get_state(false),
            &request,
        );

        if !results.is_empty() {
            let mut notifications = results
                .iter()
                .filter_map(|document_id| {
                    cache
                        .item_by_id(document_id)
                        .and_then(|resource| resource.created_at())
                        .map(|created_at| (document_id, created_at))
                })
                .collect::<Vec<_>>();
            notifications
                .sort_unstable_by_key(|(document_id, created_at)| (*created_at, *document_id));
            if !is_ascending {
                notifications.reverse();
            }

            for (document_id, _) in notifications {
                if !response.add(0, document_id) {
                    break;
                }
            }
        }

        response.build()
    }
}
