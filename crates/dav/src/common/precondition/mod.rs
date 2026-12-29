/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

mod locks;

use super::{
    quoted_etag,
    uri::{UriResource, Urn, canonical_dav_uri},
};
use crate::{
    DavError, DavMethod,
    common::lock::{ArchivedLockData, ArchivedLockItem},
    request::DavRequest,
};
use common::{DavResourcePath, GroupwareResources};
use dav_proto::{Condition, If, schema::response::BaseCondition};
use groupware::calendar::privacy::{CachedEventPrivacy, EventPrivacy};
use hyper::StatusCode;
use std::{borrow::Cow, sync::Arc};
use trc::AddContext;
use types::collection::{Collection, SyncCollection};

pub(crate) use locks::LockCaches;

#[derive(Debug)]
pub(crate) struct ResourceState<'x> {
    pub account_id: u32,
    pub collection: Collection,
    pub path: &'x str,
    document: DocumentState,
    is_container: bool,
    etag: Option<Cow<'x, str>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DocumentState {
    Unknown,
    Missing,
    Exists(u32),
}

#[derive(Debug, Default)]
pub(crate) struct RootedLocks<'x>(Option<RootedLocksPath<'x>>);

#[derive(Debug)]
struct RootedLocksPath<'x> {
    account_id: u32,
    collection: Collection,
    path: &'x str,
}

enum StateRef {
    Request(usize),
    Tagged(usize),
    NotFound,
}

type CachedResources = Option<(u32, SyncCollection, Arc<GroupwareResources>)>;

impl<'x> ResourceState<'x> {
    pub fn unknown(account_id: u32, collection: Collection, path: &'x str) -> Self {
        ResourceState {
            account_id,
            collection,
            path,
            document: DocumentState::Unknown,
            is_container: false,
            etag: None,
        }
    }

    pub fn missing(account_id: u32, collection: Collection, path: &'x str) -> Self {
        ResourceState {
            document: DocumentState::Missing,
            ..ResourceState::unknown(account_id, collection, path)
        }
    }

    pub fn existing(
        account_id: u32,
        collection: Collection,
        document_id: u32,
        path: &'x str,
    ) -> Self {
        ResourceState {
            document: DocumentState::Exists(document_id),
            is_container: matches!(collection, Collection::Calendar | Collection::AddressBook),
            ..ResourceState::unknown(account_id, collection, path)
        }
    }

    pub fn located(
        account_id: u32,
        container: Collection,
        resource: Option<DavResourcePath<'_>>,
        path: &'x str,
    ) -> Self {
        match resource {
            Some(resource) => ResourceState {
                is_container: resource.is_container(),
                ..ResourceState::existing(
                    account_id,
                    if resource.is_container() {
                        container
                    } else {
                        container.child_collection().unwrap_or(container)
                    },
                    resource.document_id(),
                    path,
                )
            },
            None => ResourceState::missing(account_id, container, path),
        }
    }

    pub fn with_etag(mut self, etag: impl Into<Cow<'x, str>>) -> Self {
        self.etag = Some(etag.into());
        self
    }

    fn exists(&self) -> bool {
        self.etag.is_some() || matches!(self.document, DocumentState::Exists(_))
    }

    fn changes_members(&self, method: DavMethod) -> bool {
        self.document == DocumentState::Missing
            || matches!(
                method,
                DavMethod::COPY | DavMethod::MOVE | DavMethod::DELETE
            )
    }

    fn paths_to_cover<'y>(&'y self, method: DavMethod, lock_path: &'y str) -> [Option<&'y str>; 2] {
        if lock_path.len() > self.path.len() {
            return [Some(lock_path), None];
        }
        let locked_parent = self
            .path
            .rsplit_once('/')
            .map(|(parent, _)| parent)
            .filter(|_| lock_path.len() < self.path.len());
        if locked_parent.is_some() && self.document == DocumentState::Missing {
            [locked_parent, None]
        } else if matches!(method, DavMethod::DELETE | DavMethod::MOVE) {
            [Some(self.path), locked_parent]
        } else {
            [Some(self.path), None]
        }
    }

    fn needs_contents_lock(&self, method: DavMethod, lock: &ArchivedLockItem, path: &str) -> bool {
        self.is_container
            && lock.is_depth_infinity()
            && path == self.path
            && self.changes_members(method)
    }

    fn is_same_resource(&self, other: &ResourceState<'_>) -> bool {
        self.account_id == other.account_id
            && self.collection == other.collection
            && self.path == other.path
    }
}

impl DavRequest<'_> {
    pub(crate) async fn validate_headers(
        &self,
        method: DavMethod,
        resources: &mut [ResourceState<'_>],
    ) -> crate::Result<()> {
        self.validate_headers_with_locks(method, resources, &mut LockCaches::default())
            .await
    }

    pub(crate) async fn validate_removal<'x>(
        &self,
        method: DavMethod,
        resources: &mut [ResourceState<'x>],
    ) -> crate::Result<RootedLocks<'x>> {
        let mut locks = LockCaches::default();
        self.validate_headers_with_locks(method, resources, &mut locks)
            .await?;

        let Some(source) = resources
            .first()
            .filter(|_| matches!(method, DavMethod::DELETE | DavMethod::MOVE))
        else {
            return Ok(RootedLocks::default());
        };
        let has_locks = locks
            .of(self.server, source)
            .await?
            .is_some_and(|locks| locks.has_rooted_locks(source.path));

        Ok(RootedLocks(has_locks.then_some(RootedLocksPath {
            account_id: source.account_id,
            collection: source.collection,
            path: source.path,
        })))
    }

    pub(crate) async fn release_rooted_locks(&self, rooted: RootedLocks<'_>) {
        if let Some(RootedLocksPath {
            account_id,
            collection,
            path,
        }) = rooted.0
            && let Err(err) = self.remove_locks_at(account_id, collection, path).await
        {
            trc::error!(
                err.details("Failed to remove the locks of a deleted resource")
                    .account_id(account_id)
                    .caused_by(trc::location!())
            );
        }
    }

    pub(crate) async fn validate_headers_with_locks(
        &self,
        method: DavMethod,
        resources: &mut [ResourceState<'_>],
        locks: &mut LockCaches<'_>,
    ) -> crate::Result<()> {
        let if_headers = self.headers.if_.as_slice();
        if self.headers.overwrite_fail
            && matches!(
                method,
                DavMethod::COPY
                    | DavMethod::MOVE
                    | DavMethod::POST
                    | DavMethod::PUT
                    | DavMethod::PATCH
            )
            && resources.last().is_some_and(|resource| resource.exists())
        {
            return Err(DavError::Code(StatusCode::PRECONDITION_FAILED));
        }

        let lock_response = match method {
            DavMethod::GET | DavMethod::HEAD | DavMethod::LOCK | DavMethod::UNLOCK => Ok(()),
            DavMethod::COPY => {
                self.check_locks(method, resources.get(1..).unwrap_or_default(), locks)
                    .await?
            }
            _ => self.check_locks(method, resources, locks).await?,
        };
        if if_headers.is_empty() {
            return lock_response;
        }

        let tags = if_headers
            .iter()
            .map(|if_| {
                if_.resource
                    .map(|uri| canonical_dav_uri(uri).unwrap_or(Cow::Borrowed(uri)))
            })
            .collect::<Vec<_>>();
        let mut tagged = Vec::new();
        let mut cached = None;

        for (if_, tag) in if_headers.iter().zip(&tags) {
            if if_.list.is_empty() {
                continue;
            }

            let state = match tag {
                Some(uri) => self.tagged_state(uri, resources, &mut tagged).await,
                None if resources.is_empty() => StateRef::NotFound,
                None => StateRef::Request(0),
            };
            let is_match = match state {
                StateRef::Request(pos) => {
                    self.matches_if(if_, resources.get_mut(pos), locks, &mut cached)
                        .await?
                }
                StateRef::Tagged(pos) => {
                    self.matches_if(if_, tagged.get_mut(pos), locks, &mut cached)
                        .await?
                }
                StateRef::NotFound => self.matches_if(if_, None, locks, &mut cached).await?,
            };
            if is_match {
                return lock_response;
            }
        }

        Err(DavError::Code(
            if matches!(method, DavMethod::GET | DavMethod::HEAD)
                && if_headers
                    .iter()
                    .any(|if_| if_.list.iter().any(|cond| cond.is_none_match()))
            {
                StatusCode::NOT_MODIFIED
            } else {
                StatusCode::PRECONDITION_FAILED
            },
        ))
    }

    async fn check_locks(
        &self,
        method: DavMethod,
        resources: &[ResourceState<'_>],
        locks: &mut LockCaches<'_>,
    ) -> trc::Result<crate::Result<()>> {
        for resource in resources {
            if let Some(lock_data) = locks.of(self.server, resource).await? {
                let result = self.assert_not_locked(
                    BaseCondition::LockTokenSubmitted,
                    lock_data
                        .find_locks(resource.path, !matches!(method, DavMethod::ACL))
                        .filter(|(lock_path, lock)| {
                            !self.is_lock_held(lock)
                                && (lock.is_exclusive()
                                    || !resource
                                        .paths_to_cover(method, lock_path)
                                        .into_iter()
                                        .flatten()
                                        .all(|path| {
                                            self.is_covered_by_held_lock(
                                                lock_data,
                                                path,
                                                resource.needs_contents_lock(method, lock, path),
                                            )
                                        }))
                        })
                        .chain(lock_data.find_member_locks(resource.path).filter(
                            |(lock_path, lock)| {
                                resource.changes_members(method)
                                    && !self.is_lock_held(lock)
                                    && (lock.is_exclusive()
                                        || !self
                                            .is_covered_by_held_lock(lock_data, lock_path, false))
                            },
                        ))
                        .map(|(lock_path, _)| lock_path),
                );
                if result.is_err() {
                    return Ok(result);
                }
            }
        }

        Ok(Ok(()))
    }

    fn is_covered_by_held_lock(
        &self,
        locks: &ArchivedLockData,
        path: &str,
        with_contents: bool,
    ) -> bool {
        locks.find_locks(path, false).any(|(_, lock)| {
            (lock.is_depth_infinity() || !with_contents) && self.is_lock_held(lock)
        })
    }

    fn is_lock_held(&self, lock: &ArchivedLockItem) -> bool {
        lock.is_owned_by(self.access_token.account_id()) && self.is_lock_submitted(lock.id())
    }

    fn is_lock_submitted(&self, lock_id: u64) -> bool {
        self.headers
            .if_
            .iter()
            .flat_map(|if_| if_.list.iter())
            .any(|cond| match cond {
                Condition::StateToken { token, .. } => {
                    Urn::parse(token).and_then(|urn| urn.try_unwrap_lock()) == Some(lock_id)
                }
                _ => false,
            })
    }

    async fn tagged_state<'y>(
        &self,
        uri: &'y str,
        resources: &[ResourceState<'_>],
        tagged: &mut Vec<ResourceState<'y>>,
    ) -> StateRef {
        let Ok(UriResource {
            collection,
            account_id: Some(account_id),
            resource: Some(path),
        }) = self.validate_uri(uri).await
        else {
            return StateRef::NotFound;
        };
        let collection = if collection != Collection::FileNode && path.contains('/') {
            collection.child_collection().unwrap_or(collection)
        } else {
            collection
        };
        let state = ResourceState::unknown(account_id, collection, path);

        if let Some(pos) = resources.iter().position(|r| r.is_same_resource(&state)) {
            StateRef::Request(pos)
        } else if let Some(pos) = tagged.iter().position(|r| r.is_same_resource(&state)) {
            StateRef::Tagged(pos)
        } else if self.access_token.has_access(account_id, collection) {
            tagged.push(state);
            StateRef::Tagged(tagged.len() - 1)
        } else {
            StateRef::NotFound
        }
    }

    async fn matches_if(
        &self,
        if_: &If<'_>,
        mut state: Option<&mut ResourceState<'_>>,
        locks: &mut LockCaches<'_>,
        cached: &mut CachedResources,
    ) -> crate::Result<bool> {
        for cond in &if_.list {
            let (is_match, is_not) = match (cond, state.as_deref_mut()) {
                (Condition::StateToken { is_not, token }, Some(state)) => {
                    let is_match = if let Some(id) = Urn::try_extract_sync_id(token) {
                        let change_id = self
                            .cached_resources(state, cached)
                            .await?
                            .highest_change_id;
                        u64::from_str_radix(id, 16) == Ok(change_id)
                    } else if let Some(lock_id) =
                        Urn::parse(token).and_then(|urn| urn.try_unwrap_lock())
                    {
                        locks
                            .of(self.server, state)
                            .await?
                            .is_some_and(|lock_data| {
                                lock_data
                                    .find_locks(state.path, false)
                                    .any(|(_, lock)| lock.id() == lock_id)
                            })
                    } else {
                        false
                    };
                    (is_match, *is_not)
                }
                (Condition::ETag { is_not, tag }, Some(state)) => {
                    let etag = self.current_etag(state, cached).await?;
                    (etag == Some(*tag), *is_not)
                }
                (Condition::Exists { is_not }, Some(state)) => {
                    let etag = self.current_etag(state, cached).await?;
                    (etag.is_some(), *is_not)
                }
                (
                    Condition::StateToken { is_not, .. }
                    | Condition::ETag { is_not, .. }
                    | Condition::Exists { is_not },
                    None,
                ) => (false, *is_not),
            };
            if is_match == is_not {
                return Ok(false);
            }
        }

        Ok(true)
    }

    async fn current_etag<'y>(
        &self,
        state: &'y mut ResourceState<'_>,
        cached: &mut CachedResources,
    ) -> crate::Result<Option<&'y str>> {
        if state.etag.is_none() && state.document != DocumentState::Missing {
            let resources = self.cached_resources(state, cached).await?;
            if state.document == DocumentState::Unknown {
                state.document = resources
                    .by_path(state.path)
                    .map_or(DocumentState::Missing, |resource| {
                        DocumentState::Exists(resource.document_id())
                    });
            }

            if let DocumentState::Exists(document_id) = state.document {
                let resource = match state.collection {
                    Collection::Calendar | Collection::AddressBook => {
                        resources.container_resource_by_id(document_id)
                    }
                    Collection::CalendarEvent
                    | Collection::ContactCard
                    | Collection::CalendarEventNotification => resources.item_by_id(document_id),
                    _ => resources.resources.find_any(document_id),
                };
                let is_owner = self.access_token.is_member(state.account_id);
                state.etag = resource
                    .filter(|resource| {
                        is_owner || resource.event_privacy().is_none_or(EventPrivacy::is_public)
                    })
                    .map(|resource| Cow::Owned(quoted_etag(resource.etag().into())));
            }
        }

        Ok(state.etag.as_deref())
    }

    async fn cached_resources(
        &self,
        state: &ResourceState<'_>,
        cached: &mut CachedResources,
    ) -> trc::Result<Arc<GroupwareResources>> {
        let collection = SyncCollection::from(state.collection);
        if let Some((cached_account_id, cached_collection, resources)) = cached
            && *cached_account_id == state.account_id
            && *cached_collection == collection
        {
            return Ok(resources.clone());
        }

        let resources = self
            .groupware_resources(state.account_id, collection)
            .await
            .caused_by(trc::location!())?;
        *cached = Some((state.account_id, collection, resources.clone()));

        Ok(resources)
    }
}
