/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::task_manager::{LEASE_DURATION, LEASE_RENEW_INTERVAL};
use common::{
    KV_LOCK_TASK, Server, cache::invalidate::CacheInvalidationBuilder, ipc::CacheInvalidation,
    storage::index::ObjectIndexBuilder,
};
use email::{
    mailbox::Mailbox,
    message::messagedata::{EmailMessageData, MessageData},
};
use registry::{
    schema::{
        enums::{Permission, StorageQuota},
        prelude::{Object, ObjectInner, ObjectType},
        structs::{Account, Permissions, PermissionsList},
    },
    types::id::ObjectId,
};
use std::{future::Future, pin::pin};
use store::{
    Deserialize, InMemoryStore, U32_LEN, ValueKey, rand,
    registry::write::{RegistryWrite, RegistryWriteResult},
    roaring::RoaringBitmap,
    write::{Archive, ArchiveBytes, BatchBuilder, MergeResult, PendingId, ValueClass},
};
use trc::AddContext;
use types::{
    collection::{Collection, SyncCollection},
    field::{Field, MailboxField},
    id::Id,
};
use utils::map::vec_map::VecMap;

const ACCOUNT_LOCK: ValueClass = ValueClass::Property(111);
const ACCOUNT_LEASE_PREFIX: &[u8] = b"imap-uids";
const LOCKED_DISK_QUOTA: u64 = 1;
const MAX_WRITE_ATTEMPTS: usize = 5;
const MAX_PASSES: usize = 10;
const MESSAGES_PER_BATCH: usize = 1000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct AccountLock {
    disk_quota: Option<u64>,
    login: LoginLock,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LoginLock {
    Unchanged,
    Disabled { was_granted: bool },
}

struct AccountLease<'x> {
    store: &'x InMemoryStore,
    key: [u8; ACCOUNT_LEASE_PREFIX.len() + U32_LEN],
    token: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct AssignedUid {
    mailbox_id: u32,
    uid: u32,
    document_id: u32,
    thread_id: u32,
}

pub(crate) async fn recalculate_imap_uids(server: &Server, account_id: u32) -> trc::Result<()> {
    let lease = AccountLease::new(server, account_id);
    if !lease.acquire().await? {
        return Err(trc::StoreEvent::AssertValueFailed
            .into_err()
            .caused_by(trc::location!())
            .details("Another task is recalculating the UIDs of this account"));
    }

    let result = lease.hold(|| recalculate(server, account_id)).await;
    lease.release().await;
    result
}

async fn recalculate(server: &Server, account_id: u32) -> trc::Result<()> {
    let stored = stored_lock(server, account_id).await?;
    let mut has_writes = stored.is_some();
    let result = async {
        lock_account(server, account_id, stored).await?;
        renumber(server, account_id, &mut has_writes).await
    }
    .await;

    match result {
        Err(err) if has_writes => Err(err),
        result => unlock_account(server, account_id).await.and(result),
    }
}

async fn lock_account(
    server: &Server,
    account_id: u32,
    stored: Option<AccountLock>,
) -> trc::Result<()> {
    update_account(server, account_id, |account| {
        Some(AccountLock::engage(account, stored))
    })
    .await
}

async fn unlock_account(server: &Server, account_id: u32) -> trc::Result<()> {
    let Some(lock) = stored_lock(server, account_id).await? else {
        return Ok(());
    };
    update_account(server, account_id, |account| {
        lock.release(account);
        None
    })
    .await?;

    let mut batch = BatchBuilder::new();
    batch
        .with_account_id(account_id)
        .with_collection(Collection::Principal)
        .with_document(0)
        .clear(ACCOUNT_LOCK);
    server
        .store()
        .write_batch(&mut batch)
        .await
        .caused_by(trc::location!())
        .map(|_| ())
}

async fn store_lock(server: &Server, account_id: u32, lock: AccountLock) -> trc::Result<()> {
    let mut batch = BatchBuilder::new();
    batch
        .with_account_id(account_id)
        .with_collection(Collection::Principal)
        .with_document(0)
        .set(ACCOUNT_LOCK, lock.serialize());
    server
        .store()
        .write_batch(&mut batch)
        .await
        .caused_by(trc::location!())
        .map(|_| ())
}

async fn stored_lock(server: &Server, account_id: u32) -> trc::Result<Option<AccountLock>> {
    server
        .store()
        .get_value_fresh::<AccountLock>(ValueKey {
            account_id,
            collection: Collection::Principal.into(),
            document_id: 0,
            class: ACCOUNT_LOCK,
        })
        .await
        .caused_by(trc::location!())
}

async fn update_account(
    server: &Server,
    account_id: u32,
    update: impl Fn(&mut Account) -> Option<AccountLock> + Send,
) -> trc::Result<()> {
    let id = Id::from(account_id);
    let mut attempt = 1;
    loop {
        let Some(current) = server
            .registry()
            .get_fresh(ObjectId::new(ObjectType::Account, id))
            .await
            .caused_by(trc::location!())?
        else {
            return Ok(());
        };
        let ObjectInner::Account(account) = &current.inner else {
            return Ok(());
        };
        let mut account = account.as_ref().clone();
        if let Some(lock) = update(&mut account) {
            store_lock(server, account_id, lock).await?;
        }
        let updated = Object::from(account);
        let result = if updated.inner == current.inner {
            Ok(RegistryWriteResult::Success(id))
        } else {
            server
                .registry()
                .write(RegistryWrite::update(id, &updated, &current))
                .await
        };
        match result {
            Ok(RegistryWriteResult::Success(_)) => {
                return server
                    .invalidate_caches(
                        CacheInvalidationBuilder::from(CacheInvalidation::Account(account_id))
                            .with_invalidation(CacheInvalidation::AccessToken(account_id)),
                    )
                    .await
                    .caused_by(trc::location!());
            }
            Ok(failure) => {
                return Err(trc::StoreEvent::NotSupported
                    .into_err()
                    .caused_by(trc::location!())
                    .details("Failed to update the account")
                    .reason(failure));
            }
            Err(err) if err.is_assertion_failure() && attempt < MAX_WRITE_ATTEMPTS => attempt += 1,
            Err(err) => return Err(err.caused_by(trc::location!())),
        }
    }
}

async fn renumber(server: &Server, account_id: u32, has_writes: &mut bool) -> trc::Result<()> {
    for pass in 0..MAX_PASSES {
        if pass > 0 {
            tokio::time::sleep(server.inner.cache.revalidate.get()).await;
        }
        if !renumber_pass(server, account_id, pass == 0, has_writes).await? {
            return server
                .invalidate_caches(CacheInvalidationBuilder::from(
                    CacheInvalidation::MessageCache(account_id),
                ))
                .await
                .caused_by(trc::location!());
        }
    }

    Err(trc::StoreEvent::AssertValueFailed
        .into_err()
        .caused_by(trc::location!())
        .details("The mailboxes kept changing while their UIDs were recalculated"))
}

async fn renumber_pass(
    server: &Server,
    account_id: u32,
    is_first: bool,
    has_writes: &mut bool,
) -> trc::Result<bool> {
    let mut mailbox_ids = RoaringBitmap::new();
    server
        .archives(
            account_id,
            Collection::Mailbox,
            Field::ARCHIVE,
            &(),
            |mailbox_id, archive| {
                archive.unarchive::<Mailbox>()?;
                mailbox_ids.insert(mailbox_id);
                Ok(true)
            },
        )
        .await
        .caused_by(trc::location!())?;

    let mut uids = Vec::new();
    server
        .message_datas(account_id, &(), |document_id, data| {
            uids.extend(data.mailboxes.iter().map(|mailbox| AssignedUid {
                mailbox_id: mailbox.mailbox_id,
                uid: mailbox.uid,
                document_id,
                thread_id: data.thread_id,
            }));
            Ok(true)
        })
        .await
        .caused_by(trc::location!())?;
    uids.sort_unstable();

    let mut has_changes = false;
    if is_first {
        *has_writes = true;
        for mailbox_id in &mailbox_ids {
            let start = uids.partition_point(|entry| entry.mailbox_id < mailbox_id);
            if uids
                .get(start)
                .is_none_or(|entry| entry.mailbox_id != mailbox_id)
            {
                has_changes |= renew_mailbox(server, account_id, mailbox_id, 0).await?;
            }
        }
    }

    let mut changed = Vec::new();
    for entries in uids.chunk_by(|a, b| a.mailbox_id == b.mailbox_id) {
        let Some(mailbox_id) = entries
            .first()
            .map(|entry| entry.mailbox_id)
            .filter(|mailbox_id| mailbox_ids.contains(*mailbox_id))
        else {
            continue;
        };
        if !is_first {
            let last_assigned = server
                .store()
                .get_counter(ValueKey {
                    account_id,
                    collection: Collection::Mailbox.into(),
                    document_id: mailbox_id,
                    class: ValueClass::MailboxUid,
                })
                .await
                .caused_by(trc::location!())?;
            if has_valid_uids(entries, last_assigned) {
                continue;
            }
        }
        if renew_mailbox(server, account_id, mailbox_id, entries.len()).await? {
            has_changes = true;
            changed.extend(
                entries
                    .iter()
                    .zip(1u32..)
                    .filter(|(entry, uid)| entry.uid != *uid)
                    .map(|(entry, uid)| AssignedUid { uid, ..*entry }),
            );
        }
    }
    drop(uids);

    changed.sort_unstable_by_key(|entry| entry.document_id);
    let mut batch = BatchBuilder::new();
    let mut batched = 0;
    for entries in changed.chunk_by(|a, b| a.document_id == b.document_id) {
        assign_uids(&mut batch, account_id, entries);
        batched += 1;
        if batched == MESSAGES_PER_BATCH {
            server
                .commit_batch(std::mem::take(&mut batch))
                .await
                .caused_by(trc::location!())?;
            batched = 0;
        }
    }
    if batched > 0 {
        server
            .commit_batch(batch)
            .await
            .caused_by(trc::location!())?;
    }

    Ok(has_changes)
}

fn has_valid_uids(entries: &[AssignedUid], last_assigned: i64) -> bool {
    entries.first().is_none_or(|entry| entry.uid != 0)
        && entries
            .iter()
            .zip(entries.iter().skip(1))
            .all(|(entry, next)| entry.uid != next.uid)
        && entries
            .last()
            .is_none_or(|entry| i64::from(entry.uid) <= last_assigned)
}

async fn renew_mailbox(
    server: &Server,
    account_id: u32,
    mailbox_id: u32,
    total_messages: usize,
) -> trc::Result<bool> {
    let mut attempt = 1;
    loop {
        let Some(mailbox) = server
            .store()
            .get_value_fresh::<Archive<ArchiveBytes>>(ValueKey::archive(
                account_id,
                Collection::Mailbox,
                mailbox_id,
            ))
            .await
            .caused_by(trc::location!())?
        else {
            return Ok(false);
        };
        let mailbox = mailbox
            .into_deserialized::<Mailbox>()
            .caused_by(trc::location!())?;
        let mut new_mailbox = mailbox.inner.clone();
        new_mailbox.uid_validity = new_mailbox.uid_validity.checked_add(1).unwrap_or(1);

        let mut batch = BatchBuilder::new();
        batch
            .with_account_id(account_id)
            .with_collection(Collection::Mailbox)
            .with_document(mailbox_id)
            .custom(
                ObjectIndexBuilder::new()
                    .with_current(mailbox)
                    .with_changes(new_mailbox),
            )
            .caused_by(trc::location!())?
            .clear(MailboxField::UidCounter);
        if total_messages > 0 {
            batch.add(MailboxField::UidCounter, total_messages as i64);
        }
        match server.commit_batch(batch).await {
            Ok(_) => return Ok(true),
            Err(err) if err.is_assertion_failure() && attempt < MAX_WRITE_ATTEMPTS => attempt += 1,
            Err(err) => return Err(err.caused_by(trc::location!())),
        }
    }
}

fn assign_uids(batch: &mut BatchBuilder, account_id: u32, entries: &[AssignedUid]) {
    let Some(&AssignedUid {
        document_id,
        thread_id,
        ..
    }) = entries.first()
    else {
        return;
    };
    let uids = entries
        .iter()
        .map(|entry| (entry.mailbox_id, entry.uid))
        .collect::<Vec<_>>();
    batch
        .with_account_id(account_id)
        .with_collection(Collection::Email)
        .with_document(document_id)
        .log_item_update(SyncCollection::Email, Some(PendingId::Assigned(thread_id)))
        .merge_fnc(Field::ARCHIVE, move |ids, bytes| {
            let Some(bytes) = bytes else {
                return Ok(MergeResult::Skip);
            };
            let mut data = MessageData::deserialize(bytes)?;
            for mailbox in data.mailboxes.iter_mut() {
                if let Some((_, uid)) = uids.iter().find(|(id, _)| *id == mailbox.mailbox_id) {
                    mailbox.uid = *uid;
                }
            }
            data.serialize_with_change_id(ids.current_change_id())
                .map(MergeResult::Update)
        });
}

impl<'x> AccountLease<'x> {
    fn new(server: &'x Server, account_id: u32) -> Self {
        let mut key = [0; ACCOUNT_LEASE_PREFIX.len() + U32_LEN];
        let (prefix, id) = key.split_at_mut(ACCOUNT_LEASE_PREFIX.len());
        prefix.copy_from_slice(ACCOUNT_LEASE_PREFIX);
        id.copy_from_slice(&account_id.to_be_bytes());
        AccountLease {
            store: server.in_memory_store(),
            key,
            token: rand::random(),
        }
    }

    async fn acquire(&self) -> trc::Result<bool> {
        self.store
            .try_lease(KV_LOCK_TASK, &self.key, self.token, LEASE_DURATION)
            .await
            .caused_by(trc::location!())
    }

    async fn hold<F>(&self, task: impl FnOnce() -> F) -> trc::Result<()>
    where
        F: Future<Output = trc::Result<()>>,
    {
        let mut task = pin!(task());
        let mut has_failed = false;
        loop {
            tokio::select! {
                result = &mut task => return result,
                _ = tokio::time::sleep(LEASE_RENEW_INTERVAL) => {
                    match self
                        .store
                        .renew_lease(KV_LOCK_TASK, &self.key, self.token, LEASE_DURATION)
                        .await
                    {
                        Ok(true) => has_failed = false,
                        Ok(false) => {
                            return Err(trc::StoreEvent::AssertValueFailed
                                .into_err()
                                .caused_by(trc::location!())
                                .details("The lease on the account was lost"));
                        }
                        Err(err) if has_failed => return Err(err.caused_by(trc::location!())),
                        Err(err) => {
                            has_failed = true;
                            trc::error!(
                                err.details("Failed to renew the lease on the account")
                                    .caused_by(trc::location!())
                            );
                        }
                    }
                }
            }
        }
    }

    async fn release(&self) {
        if let Err(err) = self
            .store
            .release_lease(KV_LOCK_TASK, &self.key, self.token)
            .await
        {
            trc::error!(
                err.details("Failed to release the lease on the account")
                    .caused_by(trc::location!())
            );
        }
    }
}

impl AccountLock {
    fn engage(account: &mut Account, stored: Option<AccountLock>) -> Self {
        let (quotas, login) = match account {
            Account::User(user) => (&mut user.quotas, disable_login(&mut user.permissions)),
            Account::Group(group) => (&mut group.quotas, LoginLock::Unchanged),
            Account::Resource(resource) => (&mut resource.quotas, LoginLock::Unchanged),
        };
        let disk_quota = quotas.get(&StorageQuota::MaxDiskQuota).copied();
        quotas.set(StorageQuota::MaxDiskQuota, LOCKED_DISK_QUOTA);

        AccountLock {
            disk_quota: match stored {
                Some(stored) if disk_quota == Some(LOCKED_DISK_QUOTA) => stored.disk_quota,
                _ => disk_quota,
            },
            login: match (login, stored) {
                (LoginLock::Unchanged, Some(stored)) => stored.login,
                _ => login,
            },
        }
    }

    fn release(&self, account: &mut Account) {
        let quotas = match account {
            Account::User(user) => {
                if let LoginLock::Disabled { was_granted } = self.login {
                    enable_login(&mut user.permissions, was_granted);
                }
                &mut user.quotas
            }
            Account::Group(group) => &mut group.quotas,
            Account::Resource(resource) => &mut resource.quotas,
        };
        self.release_quota(quotas);
    }

    fn release_quota(&self, quotas: &mut VecMap<StorageQuota, u64>) {
        if quotas.get(&StorageQuota::MaxDiskQuota) == Some(&LOCKED_DISK_QUOTA) {
            match self.disk_quota {
                Some(disk_quota) => {
                    quotas.set(StorageQuota::MaxDiskQuota, disk_quota);
                }
                None => {
                    quotas.remove(&StorageQuota::MaxDiskQuota);
                }
            }
        }
    }

    fn serialize(&self) -> Vec<u8> {
        let mut bytes = vec![match self.login {
            LoginLock::Unchanged => 0,
            LoginLock::Disabled { was_granted: false } => 1,
            LoginLock::Disabled { was_granted: true } => 2,
        }];
        if let Some(disk_quota) = self.disk_quota {
            bytes.extend_from_slice(&disk_quota.to_be_bytes());
        }
        bytes
    }
}

impl Deserialize for AccountLock {
    fn deserialize(bytes: &[u8]) -> trc::Result<Self> {
        let lock = bytes.split_first().and_then(|(login, disk_quota)| {
            Some(AccountLock {
                disk_quota: if disk_quota.is_empty() {
                    None
                } else {
                    Some(u64::from_be_bytes(disk_quota.try_into().ok()?))
                },
                login: match login {
                    0 => LoginLock::Unchanged,
                    1 => LoginLock::Disabled { was_granted: false },
                    2 => LoginLock::Disabled { was_granted: true },
                    _ => return None,
                },
            })
        });
        lock.ok_or_else(|| trc::Error::corrupted_key(b"", bytes.into(), trc::location!()))
    }
}

fn disable_login(permissions: &mut Permissions) -> LoginLock {
    let list = match permissions {
        Permissions::Inherit => {
            let mut list = PermissionsList::default();
            list.disabled_permissions.push(Permission::Authenticate);
            *permissions = Permissions::Merge(list);
            return LoginLock::Disabled { was_granted: false };
        }
        Permissions::Merge(list) | Permissions::Replace(list) => list,
    };
    if list
        .disabled_permissions
        .contains(&Permission::Authenticate)
    {
        return LoginLock::Unchanged;
    }
    let was_granted = list.enabled_permissions.contains(&Permission::Authenticate);
    list.enabled_permissions
        .inner_mut()
        .retain(|permission| *permission != Permission::Authenticate);
    list.disabled_permissions.push(Permission::Authenticate);
    LoginLock::Disabled { was_granted }
}

fn enable_login(permissions: &mut Permissions, was_granted: bool) {
    let (list, is_merge) = match permissions {
        Permissions::Inherit => return,
        Permissions::Merge(list) => (list, true),
        Permissions::Replace(list) => (list, false),
    };
    list.disabled_permissions
        .inner_mut()
        .retain(|permission| *permission != Permission::Authenticate);
    if was_granted {
        list.enabled_permissions.push(Permission::Authenticate);
    }
    if is_merge && list.enabled_permissions.is_empty() && list.disabled_permissions.is_empty() {
        *permissions = Permissions::Inherit;
    }
}

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../../../stalwart-tests/unit/services/src/task_manager/tasks/imap_uids/tests.rs"]
mod tests;
