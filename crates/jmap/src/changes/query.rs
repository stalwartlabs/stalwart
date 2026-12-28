/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{
    calendar_event::query::CalendarEventQuery,
    calendar_event_notification::query::CalendarEventNotificationQuery,
    changes::{get::ChangesLookup, target::LoggedObject},
    contact::query::ContactCardQuery,
    email::query::EmailQuery,
    file::query::FileNodeQuery,
    mailbox::query::MailboxQuery,
    share_notification::query::ShareNotificationQuery,
    submission::query::EmailSubmissionQuery,
};
use common::{MessageStoreCache, Server, auth::AccessToken};
use email::cache::{MessageCacheFetch, email::MessageAccess, mailbox::MailboxCacheAccess};
use jmap_proto::{
    method::{
        changes::{ChangesRequest, ChangesResponse},
        query::QueryResponse,
        query_changes::{AddedItem, QueryChangesResponse},
    },
    object::NullObject,
    request::{QueryChangesRequestMethod, capability::CapabilityIds},
};
use std::future::Future;
use store::{
    ahash::AHashSet,
    roaring::{RoaringBitmap, RoaringTreemap},
};
use trc::AddContext;
use types::{acl::Acl, id::Id};

pub trait QueryChanges: Sync + Send {
    fn query_changes(
        &self,
        request: QueryChangesRequestMethod,
        access_token: &AccessToken,
        using: CapabilityIds,
    ) -> impl Future<Output = trc::Result<QueryChangesResponse>> + Send;

    fn query_delta(
        &self,
        request: ChangesRequest,
        object: LoggedObject,
        access_token: &AccessToken,
        using: CapabilityIds,
    ) -> impl Future<Output = trc::Result<QueryDelta>> + Send;
}

pub struct QueryDelta {
    max_changes: Option<usize>,
    changes: ChangesResponse<NullObject>,
    response: QueryChangesResponse,
}

enum ResultOrder {
    Mutable,
    Immutable { up_to_id: Option<Id> },
}

impl QueryChanges for Server {
    async fn query_changes(
        &self,
        request: QueryChangesRequestMethod,
        access_token: &AccessToken,
        using: CapabilityIds,
    ) -> trc::Result<QueryChangesResponse> {
        match request {
            QueryChangesRequestMethod::Email(request) => {
                let mut delta = self
                    .query_delta(
                        request.changes_request(),
                        LoggedObject::Email,
                        access_token,
                        using,
                    )
                    .await?;
                if delta.is_settled(request.calculate_total) {
                    return Ok(delta.response);
                }

                let account_id = request.account_id.document_id();
                let collapse_threads = request.arguments.collapses_threads();
                let is_mutable = collapse_threads
                    || request.filter.iter().any(|f| !f.is_immutable())
                    || request
                        .sort
                        .as_ref()
                        .is_some_and(|sort| sort.iter().any(|s| !s.is_immutable()));
                let order = if is_mutable {
                    ResultOrder::Mutable
                } else {
                    ResultOrder::Immutable {
                        up_to_id: request.up_to_id,
                    }
                };

                let results = self
                    .email_query((*request).into(), access_token, using)
                    .await?;
                if collapse_threads && delta.changes.has_changes() {
                    let cache = self
                        .get_cached_messages(account_id)
                        .await
                        .caused_by(trc::location!())?;
                    delta.expand_threads(&cache, access_token, account_id);
                }
                delta.finish(results, order)
            }
            QueryChangesRequestMethod::Mailbox(request) => {
                let delta = self
                    .query_delta(
                        request.changes_request(),
                        LoggedObject::Mailbox,
                        access_token,
                        using,
                    )
                    .await?;
                if delta.is_settled(request.calculate_total) {
                    return Ok(delta.response);
                }

                let results = self
                    .mailbox_query((*request).into(), access_token, using)
                    .await?;
                delta.finish(results, ResultOrder::Mutable)
            }
            QueryChangesRequestMethod::EmailSubmission(request) => {
                let delta = self
                    .query_delta(
                        request.changes_request(),
                        LoggedObject::EmailSubmission,
                        access_token,
                        using,
                    )
                    .await?;
                if delta.is_settled(request.calculate_total) {
                    return Ok(delta.response);
                }

                let results = self.email_submission_query((*request).into()).await?;
                delta.finish(results, ResultOrder::Mutable)
            }
            QueryChangesRequestMethod::ContactCard(request) => {
                let delta = self
                    .query_delta(
                        request.changes_request(),
                        LoggedObject::ContactCard,
                        access_token,
                        using,
                    )
                    .await?;
                if delta.is_settled(request.calculate_total) {
                    return Ok(delta.response);
                }

                let results = self
                    .contact_card_query((*request).into(), access_token, using)
                    .await?;
                delta.finish(results, ResultOrder::Mutable)
            }
            QueryChangesRequestMethod::FileNode(request) => {
                let delta = self
                    .query_delta(
                        request.changes_request(),
                        LoggedObject::FileNode,
                        access_token,
                        using,
                    )
                    .await?;
                if delta.is_settled(request.calculate_total) {
                    return Ok(delta.response);
                }

                let results = self
                    .file_node_query((*request).into(), access_token, using)
                    .await?;
                delta.finish(results, ResultOrder::Mutable)
            }
            QueryChangesRequestMethod::CalendarEvent(request) => {
                if request.arguments.expand_recurrences.unwrap_or(false) {
                    return Err(trc::JmapEvent::CannotCalculateChanges.into_err());
                }

                let delta = self
                    .query_delta(
                        request.changes_request(),
                        LoggedObject::CalendarEvent,
                        access_token,
                        using,
                    )
                    .await?;
                if delta.is_settled(request.calculate_total) {
                    return Ok(delta.response);
                }

                let results = self
                    .calendar_event_query((*request).into(), access_token, using)
                    .await?;
                delta.finish(results, ResultOrder::Mutable)
            }
            QueryChangesRequestMethod::CalendarEventNotification(request) => {
                let delta = self
                    .query_delta(
                        request.changes_request(),
                        LoggedObject::CalendarEventNotification,
                        access_token,
                        using,
                    )
                    .await?;
                if delta.is_settled(request.calculate_total) {
                    return Ok(delta.response);
                }

                let results = self
                    .calendar_event_notification_query((*request).into(), access_token)
                    .await?;
                delta.finish(results, ResultOrder::Mutable)
            }
            QueryChangesRequestMethod::ShareNotification(request) => {
                let delta = self
                    .query_delta(
                        request.changes_request(),
                        LoggedObject::ShareNotification,
                        access_token,
                        using,
                    )
                    .await?;
                if delta.is_settled(request.calculate_total) {
                    return Ok(delta.response);
                }

                let results = self.share_notification_query((*request).into()).await?;
                delta.finish(results, ResultOrder::Mutable)
            }
            QueryChangesRequestMethod::Principal(_) | QueryChangesRequestMethod::Quota(_) => {
                Err(trc::JmapEvent::CannotCalculateChanges.into_err())
            }
        }
    }

    async fn query_delta(
        &self,
        request: ChangesRequest,
        object: LoggedObject,
        access_token: &AccessToken,
        using: CapabilityIds,
    ) -> trc::Result<QueryDelta> {
        let max_changes = request.max_changes;
        let changes = self
            .logged_changes(request, object, access_token, using)
            .await?
            .response;
        if changes.has_more_changes {
            return Err(
                if max_changes
                    .is_some_and(|max_changes| max_changes <= self.core.jmap.changes_max_results)
                {
                    trc::JmapEvent::TooManyChanges.into_err()
                } else {
                    trc::JmapEvent::CannotCalculateChanges
                        .into_err()
                        .details("There are more changes than the server can return.")
                },
            );
        }

        Ok(QueryDelta {
            max_changes,
            response: QueryChangesResponse {
                account_id: changes.account_id,
                old_query_state: changes.old_state.clone(),
                new_query_state: changes.new_state.clone(),
                total: None,
                removed: vec![],
                added: vec![],
            },
            changes,
        })
    }
}

impl QueryDelta {
    fn is_settled(&self, calculate_total: Option<bool>) -> bool {
        !self.changes.has_changes() && !calculate_total.unwrap_or(false)
    }

    fn expand_threads(
        &mut self,
        cache: &MessageStoreCache,
        access_token: &AccessToken,
        account_id: u32,
    ) {
        let changes = &mut self.changes;
        let mut touched_threads = RoaringBitmap::new();
        let mut changed_ids = RoaringTreemap::new();
        for id in changes.created.iter().chain(changes.updated.iter()) {
            touched_threads.insert(id.prefix_id());
            changed_ids.insert(id.id());
        }
        touched_threads.extend(changes.destroyed.iter().map(|id| id.prefix_id()));
        let access = if access_token.is_shared(account_id) {
            MessageAccess::Mailboxes(cache.shared_mailboxes(access_token, Acl::ReadItems))
        } else {
            MessageAccess::All
        };
        changes.updated.extend(
            cache
                .emails
                .iter()
                .filter(|message| {
                    touched_threads.contains(message.thread_id()) && access.allows(*message)
                })
                .map(|message| Id::from_parts(message.thread_id(), message.document_id()))
                .filter(|id| !changed_ids.contains(id.id())),
        );
    }

    fn finish(
        self,
        results: QueryResponse,
        order: ResultOrder,
    ) -> trc::Result<QueryChangesResponse> {
        let QueryDelta {
            max_changes,
            changes,
            mut response,
        } = self;

        if changes.has_changes() {
            let mut changed = changes.created.iter().copied().collect::<AHashSet<Id>>();
            let up_to_id = match order {
                ResultOrder::Mutable => {
                    changed.extend(changes.updated.iter().copied());
                    response.removed = changes.updated;
                    None
                }
                ResultOrder::Immutable { up_to_id } => up_to_id,
            };
            for (index, id) in results.ids.into_iter().enumerate() {
                if changed.contains(&id) {
                    response.added.push(AddedItem::new(id, index));
                }
                if up_to_id == Some(id) {
                    break;
                }
            }
            response.removed.extend(changes.destroyed);

            if max_changes.is_some_and(|max_changes| {
                response.removed.len() + response.added.len() > max_changes
            }) {
                return Err(trc::JmapEvent::TooManyChanges.into_err());
            }
        }
        response.total = results.total;

        Ok(response)
    }
}
