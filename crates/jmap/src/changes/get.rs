/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{
    api::metadata::ObjectMetadata,
    changes::{
        page::{
            ChangeKind, Coverage, LogRead, MetadataChanges, Page, PageChange, ViewerChange,
            ViewerChanges,
        },
        response::LoggedChanges,
        state::JmapCacheState,
        target::{LoggedObject, ObjectLog},
    },
    participant_identity::changes::ParticipantIdentityChanges,
};
use common::{
    GroupwareResources, MessageStoreCache, Server, auth::AccessToken,
    storage::metadata::MetadataViewer,
};
use email::cache::{MessageCacheFetch, email::MessageCacheAccess, mailbox::MailboxCacheAccess};
use groupware::cache::GroupwareCache;
use jmap_proto::{
    method::changes::{ChangesRequest, ChangesResponse},
    request::{capability::CapabilityIds, method::MethodObject},
    response::ResponseMethod,
    types::state::State,
};
use std::{future::Future, sync::Arc};
use store::{query::log::Query, write::LogCollection};
use trc::AddContext;
use types::collection::SyncCollection;

pub trait ChangesLookup: Sync + Send {
    fn changes(
        &self,
        request: ChangesRequest,
        object: MethodObject,
        access_token: &AccessToken,
        using: CapabilityIds,
    ) -> impl Future<Output = trc::Result<ResponseMethod<'static>>> + Send;

    fn logged_changes(
        &self,
        request: ChangesRequest,
        object: LoggedObject,
        access_token: &AccessToken,
        using: CapabilityIds,
    ) -> impl Future<Output = trc::Result<LoggedChanges>> + Send;
}

struct LogReader<'a> {
    server: &'a Server,
    account_id: u32,
    collection: SyncCollection,
    private_viewer: Option<MetadataViewer>,
}

enum Snapshot {
    Messages(Arc<MessageStoreCache>),
    Resources(Arc<GroupwareResources>),
}

impl Snapshot {
    async fn fetch(
        server: &Server,
        access_token: &AccessToken,
        account_id: u32,
        collection: SyncCollection,
    ) -> trc::Result<Option<Self>> {
        match collection {
            SyncCollection::Calendar | SyncCollection::AddressBook | SyncCollection::FileNode => {
                server
                    .fetch_groupware_resources(access_token.account_id(), account_id, collection)
                    .await
                    .caused_by(trc::location!())
                    .map(|resources| Some(Snapshot::Resources(resources)))
            }
            SyncCollection::Email => server
                .get_cached_messages(account_id)
                .await
                .map(|messages| Some(Snapshot::Messages(messages))),
            _ => Ok(None),
        }
    }

    fn state(&self, is_container: bool) -> State {
        match self {
            Snapshot::Messages(cache) => cache.get_state(is_container),
            Snapshot::Resources(cache) => cache.get_state(is_container),
        }
    }

    fn contains(&self, log: &ObjectLog, document_id: u32) -> bool {
        match self {
            Snapshot::Messages(cache) if log.is_container => {
                cache.mailbox_by_id(&document_id).is_some()
            }
            Snapshot::Messages(cache) => cache.email_by_id(&document_id).is_some(),
            Snapshot::Resources(cache) => match log.object {
                LoggedObject::FileNode => {
                    cache.has_item_id(&document_id) || cache.has_container_id(&document_id)
                }
                _ if log.is_container => cache.has_container_id(&document_id),
                _ => cache.has_item_id(&document_id),
            },
        }
    }
}

impl LogReader<'_> {
    async fn read(
        &self,
        query: Query,
        read_shared: bool,
        read_private: bool,
        known_change_id: u64,
    ) -> trc::Result<LogRead> {
        let store = self.server.store();
        let shared = if read_shared {
            Some(
                store
                    .changes(self.account_id, self.collection.into(), query)
                    .await?,
            )
        } else {
            None
        };
        let private_query = if read_private {
            LogRead::private_query(query, shared.as_ref(), known_change_id)
        } else {
            None
        };
        let private = match self.private_viewer.zip(private_query) {
            Some((viewer, query)) => Some(
                store
                    .changes(
                        self.account_id,
                        LogCollection::Private {
                            collection: self.collection,
                            viewer: viewer.account_id(),
                        },
                        query,
                    )
                    .await?,
            ),
            None => None,
        };
        let mut read = LogRead { shared, private };
        if self.collection == SyncCollection::FileNode {
            read.merge_relisted_folders();
        }
        Ok(read)
    }
}

impl ChangesLookup for Server {
    async fn changes(
        &self,
        request: ChangesRequest,
        object: MethodObject,
        access_token: &AccessToken,
        using: CapabilityIds,
    ) -> trc::Result<ResponseMethod<'static>> {
        if object == MethodObject::ParticipantIdentity {
            self.participant_identity_changes(request, access_token)
                .await
                .map(Into::into)
        } else if let Some(object) = LoggedObject::from_method_object(object) {
            self.logged_changes(request, object, access_token, using)
                .await
                .map(Into::into)
        } else {
            Err(trc::JmapEvent::CannotCalculateChanges.into_err())
        }
    }

    async fn logged_changes(
        &self,
        request: ChangesRequest,
        object: LoggedObject,
        access_token: &AccessToken,
        using: CapabilityIds,
    ) -> trc::Result<LoggedChanges> {
        let max_changes = request.page_size(self.core.jmap.changes_max_results)?;
        let log = object.log();
        let account_id = request.account_id.document_id();
        let mut changes = LoggedChanges {
            response: ChangesResponse {
                account_id: request.account_id,
                old_state: request.since_state.clone(),
                new_state: State::Initial,
                has_more_changes: false,
                created: vec![],
                updated: vec![],
                destroyed: vec![],
                updated_properties: None,
            },
            object,
            updated_properties: None,
        };

        let object_metadata = log
            .metadata
            .map(|metadata_type| ObjectMetadata::new(self, access_token, using, metadata_type));
        let metadata = match &object_metadata {
            Some(object_metadata) if object_metadata.support().is_some() => {
                if request.ignore_metadata_only_changes == Some(true) {
                    MetadataChanges::Ignored
                } else {
                    MetadataChanges::Reported
                }
            }
            _ => MetadataChanges::Unsupported,
        };
        let state_viewer = object_metadata
            .as_ref()
            .and_then(ObjectMetadata::state_viewer);
        let viewer_change_id = match (state_viewer, &object_metadata) {
            (Some(viewer), Some(object_metadata)) => {
                self.metadata_viewer_state(viewer, account_id, object_metadata.collection())
                    .await
                    .caused_by(trc::location!())?
                    .change_id
            }
            _ => 0,
        };
        let reader = LogReader {
            server: self,
            account_id,
            collection: log.collection,
            private_viewer: object_metadata
                .as_ref()
                .and_then(ObjectMetadata::viewer)
                .filter(|_| metadata == MetadataChanges::Reported),
        };

        let mut snapshot = None;
        let mut range_end = None;
        let (items_sent, read, coverage) = match &request.since_state {
            State::Initial => {
                let read = reader
                    .read(Query::All, true, viewer_change_id > 0, viewer_change_id)
                    .await?;
                if read.is_empty() {
                    changes.response.new_state = State::from_change_id(viewer_change_id);
                    return Ok(changes);
                }

                (0, read, Coverage::Latest { viewer_change_id })
            }
            State::Exact(change_id) => {
                snapshot = Snapshot::fetch(self, access_token, account_id, log.collection).await?;

                let mut read_shared = true;
                let mut shared_change_id = 0;
                if let Some(snapshot) = &snapshot {
                    let last_state = snapshot.state(log.is_container);
                    if let State::Exact(shared) = last_state {
                        shared_change_id = shared;
                    }
                    changes.response.new_state = last_state.at_least(viewer_change_id);

                    if changes.response.new_state == State::Exact(*change_id) {
                        return Ok(changes);
                    }

                    read_shared = state_viewer.is_none()
                        || *change_id < shared_change_id
                        || *change_id > viewer_change_id;
                }

                let read = reader
                    .read(
                        Query::Since(*change_id),
                        read_shared,
                        viewer_change_id > *change_id,
                        viewer_change_id.max(shared_change_id),
                    )
                    .await?;
                (0, read, Coverage::Latest { viewer_change_id })
            }
            State::Intermediate(state) => {
                let read = reader
                    .read(
                        Query::RangeInclusive(state.from_id, state.to_id),
                        true,
                        viewer_change_id >= state.from_id,
                        viewer_change_id,
                    )
                    .await?;
                if state.items_sent < read.total(log.is_container) {
                    range_end = Some(state.to_id);
                    (state.items_sent, read, Coverage::Range)
                } else {
                    let read = reader
                        .read(
                            Query::Since(state.to_id),
                            true,
                            viewer_change_id >= state.to_id,
                            viewer_change_id,
                        )
                        .await?;
                    (0, read, Coverage::Latest { viewer_change_id })
                }
            }
        };

        if request.since_state != State::Initial {
            if read.is_truncated() {
                return Err(trc::JmapEvent::CannotCalculateChanges
                    .into_err()
                    .details("Change log is truncated"));
            } else if !read.is_valid_since() {
                return Err(trc::JmapEvent::CannotCalculateChanges
                    .into_err()
                    .details("Since state is invalid"));
            }
        }

        let visible_ids = log
            .visible_ids(self, access_token, account_id, read.shared_change_id())
            .await?;
        let exists = |change: &ViewerChange| match (change, &snapshot) {
            (ViewerChange::Private(change), Some(snapshot)) => change
                .id_of_kind(log.is_container)
                .is_some_and(|id| snapshot.contains(&log, id as u32)),
            _ => true,
        };

        let bounds = read.bounds(log.is_container);
        let page = match read.into_changes(log.is_container) {
            ViewerChanges::Shared(shared) => Page::fill(
                shared
                    .into_iter()
                    .filter(|change| change.is_of_kind(log.is_container))
                    .filter_map(|change| log.visible_change(change, visible_ids.as_ref())),
                items_sent,
                max_changes,
                metadata,
                log.partial_properties(),
                &mut changes.response,
            ),
            ViewerChanges::Merged(merged) => Page::fill(
                merged.into_iter().filter(exists).filter_map(|change| {
                    let inner = change.change();
                    log.visible_change(inner, visible_ids.as_ref())
                        .map(|visible| {
                            if visible == inner {
                                change
                            } else {
                                ViewerChange::Shared(visible)
                            }
                        })
                }),
                items_sent,
                max_changes,
                metadata,
                log.partial_properties(),
                &mut changes.response,
            ),
        };

        changes.response.has_more_changes = page.has_more
            || match range_end {
                Some(range_end) if viewer_change_id <= range_end => self
                    .store()
                    .get_last_change_id(account_id, log.collection.into())
                    .await
                    .caused_by(trc::location!())?
                    .is_some_and(|change_id| change_id > range_end),
                Some(_) => true,
                None => false,
            };
        changes.response.new_state = bounds.new_state(
            changes.response.new_state,
            page.has_more.then_some(items_sent + max_changes),
            coverage,
        );
        changes.updated_properties = page.updated_properties;

        Ok(changes)
    }
}
