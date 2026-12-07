/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::*;
use crate::cache::{MessageCacheFetch, mailbox::MailboxCacheAccess};
use common::{MessageStoreCache, Server, storage::index::ObjectIndexBuilder};
use registry::schema::enums::StorageQuota;
use std::{future::Future, sync::Arc};
use store::write::BatchBuilder;
use trc::AddContext;
use types::collection::Collection;

pub trait MailboxFnc: Sync + Send {
    fn create_system_folders(
        &self,
        account_id: u32,
    ) -> impl Future<Output = trc::Result<()>> + Send;

    fn mailbox_create_path(
        &self,
        account_id: u32,
        path: &str,
    ) -> impl Future<Output = trc::Result<Option<u32>>> + Send;

    fn create_mailbox_path(
        &self,
        account_id: u32,
        path: &str,
        cache: Arc<MessageStoreCache>,
    ) -> impl Future<Output = trc::Result<Option<u32>>> + Send;
}

impl MailboxFnc for Server {
    async fn create_system_folders(&self, account_id: u32) -> trc::Result<()> {
        #[cfg(stalwart_tests)]
        if account_id == 0 {
            return Ok(());
        }

        let mut batch = BatchBuilder::new();
        batch
            .with_account_id(account_id)
            .with_collection(Collection::Mailbox);

        // Create mailboxes
        let mut last_document_id = ARCHIVE_ID;
        for folder in &self.core.email.default_folders {
            if !folder.create {
                continue;
            }
            let document_id = match folder.special_use {
                SpecialUse::Inbox => INBOX_ID,
                SpecialUse::Trash => TRASH_ID,
                SpecialUse::Junk => JUNK_ID,
                SpecialUse::Drafts => DRAFTS_ID,
                SpecialUse::Sent => SENT_ID,
                SpecialUse::Archive => ARCHIVE_ID,
                SpecialUse::None
                | SpecialUse::Important
                | SpecialUse::Memos
                | SpecialUse::Scheduled
                | SpecialUse::Snoozed => {
                    last_document_id += 1;
                    last_document_id
                }
                SpecialUse::Shared => unreachable!(),
            };

            let mut object = Mailbox::new(folder.name.clone()).with_role(folder.special_use);
            if folder.subscribe {
                object.add_subscriber(account_id);
            }
            batch
                .with_document(document_id)
                .custom(ObjectIndexBuilder::<(), _>::new().with_changes(object))
                .caused_by(trc::location!())?;
        }

        batch.reserve_document_ids(account_id, Collection::Mailbox, last_document_id + 1);

        self.commit_batch(batch).await.caused_by(trc::location!())?;

        Ok(())
    }

    async fn mailbox_create_path(&self, account_id: u32, path: &str) -> trc::Result<Option<u32>> {
        let cache = self
            .get_cached_messages(account_id)
            .await
            .caused_by(trc::location!())?;
        match self.create_mailbox_path(account_id, path, cache).await {
            Err(err) if err.is_assertion_failure() => {
                let cache = self
                    .get_current_messages(account_id)
                    .await
                    .caused_by(trc::location!())?;
                self.create_mailbox_path(account_id, path, cache).await
            }
            result => result,
        }
    }

    async fn create_mailbox_path(
        &self,
        account_id: u32,
        path: &str,
        cache: Arc<MessageStoreCache>,
    ) -> trc::Result<Option<u32>> {
        let mut next_parent_id = 0;
        let mut create_paths = Vec::with_capacity(2);

        let mut found_path = String::with_capacity(path.len());
        let mut path = path.split('/').map(|v| v.trim());
        while let Some(name) = path.next() {
            if !found_path.is_empty() {
                found_path.push('/');
            }
            found_path.extend(name.chars().flat_map(char::to_lowercase));

            if let Some(item) = cache.mailbox_by_lowercase_path(&found_path) {
                next_parent_id = item.document_id + 1;
            } else {
                create_paths.push(name.to_string());
                create_paths.extend(path.map(|v| v.to_string()));
                break;
            }
        }

        // Create missing folders
        if !create_paths.is_empty() {
            if create_paths
                .iter()
                .any(|name| self.core.email.validate_mailbox_name(name).is_err())
            {
                return Ok(None);
            }

            let account = self.account(account_id).await.caused_by(trc::location!())?;
            if cache.mailboxes.items.len() + create_paths.len()
                > self.object_quota(account.object_quotas(), StorageQuota::MaxMailboxes) as usize
            {
                return Ok(None);
            }

            let mut batch = BatchBuilder::new();
            let slots = batch.reserve_document_ids(
                account_id,
                Collection::Mailbox,
                create_paths.len() as u32,
            );
            let mut parent_slot = None;

            for (name, slot) in create_paths.into_iter().zip(slots.iter()) {
                let mut mailbox = Mailbox::new(name);
                if parent_slot.is_none() {
                    mailbox.parent_id = next_parent_id;
                }
                let builder = ObjectIndexBuilder::<(), _>::new().with_changes(mailbox);

                batch
                    .with_account_id(account_id)
                    .with_collection(Collection::Mailbox)
                    .create_document(slot)
                    .custom(builder.with_pending_id_opt(parent_slot))
                    .caused_by(trc::location!())?;
                parent_slot = Some(slot);
            }

            let assigned_ids = self.commit_batch(batch).await.caused_by(trc::location!())?;

            return Ok(parent_slot.map(|slot| assigned_ids.slot(slot)));
        }

        Ok(Some(next_parent_id - 1))
    }
}
