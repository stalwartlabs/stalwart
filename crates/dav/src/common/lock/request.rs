/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::{ArchivedLockData, LockData, LockItem, guard::LockGuard};
use crate::{
    DavError, DavErrorCondition, DavMethod,
    common::{
        precondition::{LockCaches, ResourceState},
        uri::Urn,
    },
    file::FileResourcePath,
    request::DavRequest,
};
use dav_proto::{
    Condition, Timeout,
    schema::{
        property::{LockScope, WebDavProperty},
        request::{DavPropertyValue, LockInfo},
        response::{BaseCondition, Href, List, PropResponse},
    },
};
use http_proto::HttpResponse;
use hyper::StatusCode;
use store::{
    Serialize,
    dispatch::lookup::KeyValue,
    write::{Archive, ArchiveBytes, Archiver, now, serialize::rkyv_deserialize},
};
use trc::AddContext;
use types::collection::{Collection, SyncCollection};

pub(crate) enum LockRequest {
    Lock(LockInfo),
    Unlock,
    Refresh,
}

impl DavRequest<'_> {
    pub(crate) async fn handle_lock_request(
        &self,
        request: LockRequest,
    ) -> crate::Result<HttpResponse> {
        let resource = self.request_uri().await?;
        let path = resource
            .resource
            .ok_or(DavError::Code(StatusCode::CONFLICT))?;
        let account_id = resource.account_id;
        if !self.access_token.is_member(account_id) {
            return Err(DavError::Code(StatusCode::FORBIDDEN));
        }
        let status = self
            .lock_status(
                account_id,
                resource.collection,
                path,
                matches!(request, LockRequest::Lock(_)),
            )
            .await?;

        let guard = LockGuard::acquire(self.server, account_id, resource.collection).await?;
        let result = self
            .change_locks(request, account_id, resource.collection, path, status)
            .await;
        guard.release().await;

        result
    }

    async fn change_locks(
        &self,
        request: LockRequest,
        account_id: u32,
        collection: Collection,
        path: &str,
        status: StatusCode,
    ) -> crate::Result<HttpResponse> {
        let lock_key = LockData::key(account_id, collection);
        let archive = self
            .server
            .in_memory_store()
            .key_get::<Archive<ArchiveBytes>>(lock_key.as_slice())
            .await
            .caused_by(trc::location!())?;
        let locks = archive
            .as_ref()
            .map(|archive| archive.unarchive::<LockData>())
            .transpose()
            .caused_by(trc::location!())?;
        let method = match request {
            LockRequest::Lock(_) | LockRequest::Refresh => DavMethod::LOCK,
            LockRequest::Unlock if locks.is_some() => DavMethod::UNLOCK,
            LockRequest::Unlock => return Err(unknown_lock_token(StatusCode::CONFLICT)),
        };
        self.validate_headers_with_locks(
            method,
            &mut [ResourceState::unknown(account_id, collection, path)],
            &mut LockCaches::shared(account_id, collection, locks),
        )
        .await?;

        let now = now();
        let expires = now + self.lock_timeout();
        let new_lock = match &request {
            LockRequest::Lock(info) => Some(self.prepare_lock(info, locks, path, now, expires)?),
            LockRequest::Refresh | LockRequest::Unlock => None,
        };
        let mut lock_data: LockData = locks
            .map(rkyv_deserialize)
            .transpose()
            .caused_by(trc::location!())?
            .unwrap_or_default();
        let base_path = self.headers.base_uri().unwrap_or_default();

        let response = if let Some(lock) = new_lock {
            let response = lock.response(status, format!("{base_path}/{path}"));
            lock_data.insert(path, lock);
            response
        } else if let DavMethod::UNLOCK = method {
            let lock_id = self
                .headers
                .lock_token
                .and_then(Urn::parse)
                .and_then(|urn| urn.try_unwrap_lock())
                .ok_or(DavError::Code(StatusCode::BAD_REQUEST))?;
            if !lock_data.remove(lock_id, path) {
                return Err(unknown_lock_token(StatusCode::CONFLICT));
            }
            HttpResponse::new(StatusCode::NO_CONTENT)
        } else {
            let lock_id = self
                .submitted_lock_id()
                .ok_or(DavError::Code(StatusCode::BAD_REQUEST))?;
            let (scope, lock) = lock_data
                .find_mut(lock_id, path)
                .ok_or_else(|| unknown_lock_token(StatusCode::PRECONDITION_FAILED))?;
            lock.expires = expires;
            lock.response(status, format!("{base_path}/{scope}"))
        };

        self.store_locks(lock_key, lock_data, now).await?;

        Ok(response)
    }

    pub(crate) async fn remove_locks_at(
        &self,
        account_id: u32,
        collection: Collection,
        path: &str,
    ) -> trc::Result<()> {
        let guard = LockGuard::acquire(self.server, account_id, collection).await?;
        let result = self.change_locks_at(account_id, collection, path).await;
        guard.release().await;

        result
    }

    async fn change_locks_at(
        &self,
        account_id: u32,
        collection: Collection,
        path: &str,
    ) -> trc::Result<()> {
        let lock_key = LockData::key(account_id, collection);
        let Some(mut lock_data) = self
            .server
            .in_memory_store()
            .key_get::<Archive<ArchiveBytes>>(lock_key.as_slice())
            .await
            .caused_by(trc::location!())?
            .map(|archive| archive.deserialize::<LockData>())
            .transpose()
            .caused_by(trc::location!())?
        else {
            return Ok(());
        };
        lock_data.remove_rooted(path);

        self.store_locks(lock_key, lock_data, now()).await
    }

    async fn lock_status(
        &self,
        account_id: u32,
        collection: Collection,
        path: &str,
        is_new_lock: bool,
    ) -> crate::Result<StatusCode> {
        let is_file = collection == Collection::FileNode;
        if !is_file && !is_new_lock {
            return Ok(StatusCode::OK);
        }

        match self
            .groupware_resources(account_id, SyncCollection::from(collection))
            .await?
            .by_path(path)
        {
            Some(existing) if is_file && existing.is_symlink() => {
                Err(DavError::Code(StatusCode::NOT_FOUND))
            }
            None if is_new_lock => Ok(StatusCode::CREATED),
            _ => Ok(StatusCode::OK),
        }
    }

    fn prepare_lock(
        &self,
        info: &LockInfo,
        locks: Option<&ArchivedLockData>,
        path: &str,
        now: u64,
        expires: u64,
    ) -> crate::Result<LockItem> {
        if let Some(locks) = locks {
            let is_exclusive = matches!(info.lock_scope, LockScope::Exclusive);
            let is_infinity = self.headers.depth.locks_members();
            self.assert_not_locked(
                BaseCondition::NoConflictingLock,
                locks
                    .find_locks(path, true)
                    .filter(|(lock_path, lock)| {
                        (lock.exclusive || is_exclusive)
                            && (is_infinity || lock_path.len() <= path.len())
                    })
                    .map(|(lock_path, _)| lock_path),
            )?;
        }

        let lock = LockItem::new(
            info,
            self.access_token.account_id(),
            self.headers.depth,
            expires,
            self.server.core.metadata.limits().max_entry_size,
        )?;

        let max_locks = self.server.core.groupware.max_locks_per_user;
        if max_locks > 0
            && locks.is_some_and(|locks| locks.count_active(lock.owner, now) >= max_locks)
        {
            return Err(DavError::Code(StatusCode::TOO_MANY_REQUESTS));
        }

        Ok(lock)
    }

    pub(crate) fn assert_not_locked<'y>(
        &self,
        condition: fn(List<Href>) -> BaseCondition,
        lock_paths: impl Iterator<Item = &'y str>,
    ) -> crate::Result<()> {
        let mut lock_paths = lock_paths.peekable();
        if lock_paths.peek().is_none() {
            return Ok(());
        }
        let base_path = self.headers.base_uri().unwrap_or_default();

        Err(DavErrorCondition::new(
            StatusCode::LOCKED,
            condition(List(
                lock_paths
                    .map(|lock_path| format!("{base_path}/{lock_path}").into())
                    .collect(),
            )),
        )
        .into())
    }

    fn submitted_lock_id(&self) -> Option<u64> {
        self.headers
            .if_
            .iter()
            .flat_map(|if_| if_.list.iter())
            .find_map(|cond| match cond {
                Condition::StateToken {
                    is_not: false,
                    token,
                } => Urn::parse(token).and_then(|urn| urn.try_unwrap_lock()),
                _ => None,
            })
    }

    fn lock_timeout(&self) -> u64 {
        let max_timeout = self.server.core.groupware.max_lock_timeout;
        match self.headers.timeout {
            Timeout::Second(seconds) => std::cmp::min(seconds, max_timeout),
            _ => max_timeout,
        }
    }

    async fn store_locks(
        &self,
        lock_key: Vec<u8>,
        mut lock_data: LockData,
        now: u64,
    ) -> trc::Result<()> {
        let max_expire = lock_data.remove_expired(now);
        if max_expire > 0 {
            self.server
                .in_memory_store()
                .key_set(
                    KeyValue::new(
                        lock_key,
                        Archiver::new(lock_data)
                            .untrusted()
                            .serialize()
                            .caused_by(trc::location!())?,
                    )
                    .expires(max_expire.saturating_sub(now)),
                )
                .await
                .caused_by(trc::location!())
        } else {
            self.server
                .in_memory_store()
                .key_delete(lock_key)
                .await
                .caused_by(trc::location!())
                .map(|_| ())
        }
    }
}

fn unknown_lock_token(status: StatusCode) -> DavError {
    DavErrorCondition::new(status, BaseCondition::LockTokenMatchesRequestUri).into()
}

impl LockItem {
    fn response(&self, status: StatusCode, href: String) -> HttpResponse {
        HttpResponse::new(status)
            .with_lock_token(&self.urn().to_string())
            .with_xml_body(
                PropResponse::new(vec![DavPropertyValue::new(
                    WebDavProperty::LockDiscovery,
                    vec![self.to_active_lock(href)],
                )])
                .to_xml(),
            )
    }
}
