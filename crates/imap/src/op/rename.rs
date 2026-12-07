/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::core::{AccountCaches, MailboxId, Session, SessionData};
use common::{network::SessionStream, sharing::EffectiveAcl, storage::index::ObjectIndexBuilder};
use compact_str::format_compact;
use email::{
    cache::{MessageCacheFetch, mailbox::MailboxCacheAccess},
    mailbox::INBOX_ID,
};
use imap_proto::{
    Command, ResponseCode, StatusResponse, protocol::rename::Arguments, receiver::Request,
};
use registry::schema::enums::{Permission, StorageQuota};
use std::{iter::successors, time::Instant};
use store::{
    ValueKey,
    write::{Archive, ArchiveBytes, BatchBuilder},
};
use tokio::sync::OwnedSemaphorePermit;
use trc::AddContext;
use types::{acl::Acl, collection::Collection};

use super::ImapContext;

impl<T: SessionStream> Session<T> {
    pub async fn handle_rename(
        &mut self,
        request: Request<Command>,
        _permit: Option<OwnedSemaphorePermit>,
    ) -> trc::Result<()> {
        // Validate access
        self.assert_has_permission(Permission::ImapRename)?;

        let op_start = Instant::now();
        let arguments = request.parse_rename(self.is_utf8)?;
        let data = self.state.session_data();
        let is_objectid = self.is_objectid;

        let response = data.rename_folder(arguments, is_objectid, op_start).await?;
        data.write_bytes(response.into_bytes()).await
    }
}

impl<T: SessionStream> SessionData<T> {
    pub async fn rename_folder(
        &self,
        arguments: Arguments,
        is_objectid: bool,
        op_start: Instant,
    ) -> trc::Result<StatusResponse> {
        // Refresh mailboxes
        self.expire_folders_of(&arguments.mailbox_name);
        self.expire_folders_of(&arguments.new_mailbox_name);
        match self
            .commit_rename(&arguments, is_objectid, op_start, AccountCaches::default())
            .await
        {
            Err(err) if err.is_assertion_failure() => {
                let account_id = self
                    .validate_mailbox_create(&arguments.new_mailbox_name, None)
                    .await
                    .add_context(|err| err.id(arguments.tag.clone()))?
                    .account_id;
                let cache = self
                    .server
                    .get_current_messages(account_id)
                    .await
                    .imap_ctx(&arguments.tag, trc::location!())?;
                self.expire_folders(account_id);
                self.commit_rename(
                    &arguments,
                    is_objectid,
                    op_start,
                    AccountCaches::with(account_id, cache),
                )
                .await
            }
            result => result,
        }
    }

    async fn commit_rename(
        &self,
        arguments: &Arguments,
        is_objectid: bool,
        op_start: Instant,
        caches: AccountCaches,
    ) -> trc::Result<StatusResponse> {
        let mut caches = self
            .synchronize_mailboxes_using(false, caches)
            .await
            .imap_ctx(&arguments.tag, trc::location!())?
            .caches;
        let mut params = self
            .validate_mailbox_create(&arguments.new_mailbox_name, None)
            .await
            .add_context(|err| err.id(arguments.tag.clone()))?;
        params.is_rename = true;

        // Validate source mailbox
        let mailbox_id = {
            let mut mailbox_id = None;
            for account in self.mailboxes.lock().iter() {
                if let Some(mailbox_id_) = account.id_by_name(&arguments.mailbox_name) {
                    if account.account_id == params.account_id {
                        mailbox_id = mailbox_id_.into();
                        break;
                    } else {
                        return Err(trc::ImapEvent::Error
                            .into_err()
                            .details("Cannot move mailboxes between accounts.")
                            .code(ResponseCode::Cannot)
                            .id(arguments.tag.clone()));
                    }
                }
            }
            if let Some(mailbox_id) = mailbox_id {
                mailbox_id
            } else {
                return Err(trc::ImapEvent::Error
                    .into_err()
                    .details(format_compact!(
                        "Mailbox '{}' not found.",
                        arguments.mailbox_name
                    ))
                    .code(ResponseCode::NonExistent)
                    .id(arguments.tag.clone()));
            }
        };

        if mailbox_id == INBOX_ID {
            return Err(trc::ImapEvent::Error
                .into_err()
                .details("INBOX cannot be renamed.")
                .code(ResponseCode::Cannot)
                .id(arguments.tag.clone()));
        }

        // Obtain mailbox
        let mailbox_ = self
            .server
            .store()
            .get_value::<Archive<ArchiveBytes>>(ValueKey::archive(
                params.account_id,
                Collection::Mailbox,
                mailbox_id,
            ))
            .await
            .imap_ctx(&arguments.tag, trc::location!())?
            .ok_or_else(|| {
                trc::ImapEvent::Error
                    .into_err()
                    .details(format_compact!(
                        "Mailbox '{}' not found.",
                        arguments.mailbox_name
                    ))
                    .caused_by(trc::location!())
                    .code(ResponseCode::NonExistent)
                    .id(arguments.tag.clone())
            })?;
        let mailbox = mailbox_
            .to_unarchived::<email::mailbox::Mailbox>()
            .imap_ctx(&arguments.tag, trc::location!())?;

        // Validate ACL
        let access_token = self
            .refresh_access_token()
            .await
            .imap_ctx(&arguments.tag, trc::location!())?;
        if access_token.is_shared(params.account_id)
            && !mailbox
                .inner
                .acls
                .effective_acl(&access_token)
                .contains(Acl::Modify)
        {
            return Err(trc::ImapEvent::Error
                .into_err()
                .details("You are not allowed to rename this mailbox.")
                .code(ResponseCode::NoPerm)
                .id(arguments.tag.clone()));
        }

        if let Some(parent_mailbox_id) = params.parent_mailbox_id {
            let cache = caches
                .fetch(&self.server, params.account_id)
                .await
                .imap_ctx(&arguments.tag, trc::location!())?;
            if successors(Some(parent_mailbox_id), |id| {
                cache
                    .mailbox_by_id(id)
                    .and_then(|mailbox| mailbox.parent_id())
            })
            .take(cache.mailboxes.items.len() + 1)
            .any(|ancestor_id| ancestor_id == mailbox_id)
            {
                return Err(trc::ImapEvent::Error
                    .into_err()
                    .details("Mailbox cannot be moved under itself.")
                    .code(ResponseCode::Cannot)
                    .id(arguments.tag.clone()));
            }
        }

        // Get new mailbox name from path
        let Some(new_mailbox_name) = params.path.pop() else {
            return Err(trc::ImapEvent::Error
                .into_err()
                .details("Invalid mailbox name.")
                .code(ResponseCode::Cannot)
                .id(arguments.tag.clone()));
        };

        // Validate quota
        if !params.path.is_empty() {
            let account = self
                .server
                .account(params.account_id)
                .await
                .imap_ctx(&arguments.tag, trc::location!())?;
            let mailbox_count = caches
                .fetch(&self.server, params.account_id)
                .await
                .imap_ctx(&arguments.tag, trc::location!())?
                .mailboxes
                .items
                .len();
            if mailbox_count + params.path.len()
                > self
                    .server
                    .object_quota(account.object_quotas(), StorageQuota::MaxMailboxes)
                    as usize
            {
                return Err(trc::ImapEvent::Error
                    .into_err()
                    .details(concat!(
                        "There are too many mailboxes, ",
                        "please delete some before adding a new one."
                    ))
                    .code(ResponseCode::OverQuota)
                    .id(arguments.tag.clone()));
            }
        }

        // Build batch
        let parent_id = params.parent_mailbox_id.map(|id| id + 1).unwrap_or(0);
        let mut batch = BatchBuilder::new();
        let slots = batch.reserve_document_ids(
            params.account_id,
            Collection::Mailbox,
            params.path.len() as u32,
        );
        let mut parent_slot = None;

        for (&path_item, slot) in params.path.iter().zip(slots.iter()) {
            let mut new_folder = email::mailbox::Mailbox::new(path_item);
            if parent_slot.is_none() {
                new_folder.parent_id = parent_id;
            }
            let builder = ObjectIndexBuilder::<(), _>::new().with_changes(new_folder);

            batch
                .with_account_id(params.account_id)
                .with_collection(Collection::Mailbox)
                .create_document(slot)
                .custom(builder.with_pending_id_opt(parent_slot))
                .imap_ctx(&arguments.tag, trc::location!())?
                .commit_point();

            parent_slot = Some(slot);
        }

        let mut new_mailbox = mailbox
            .deserialize::<email::mailbox::Mailbox>()
            .caused_by(trc::location!())?;
        new_mailbox.name = new_mailbox_name.into();
        new_mailbox.parent_id = parent_id;
        let builder = ObjectIndexBuilder::new()
            .with_current(mailbox)
            .with_changes(new_mailbox);
        batch
            .with_account_id(params.account_id)
            .with_collection(Collection::Mailbox)
            .with_document(mailbox_id)
            .custom(builder.with_pending_id_opt(parent_slot))
            .imap_ctx(&arguments.tag, trc::location!())?;
        self.server
            .commit_batch(batch)
            .await
            .imap_ctx(&arguments.tag, trc::location!())?;

        let account_id = params.account_id;
        self.expire_folders(account_id);

        let objectid = is_objectid.then(|| {
            self.mailbox_object_id(
                MailboxId {
                    account_id,
                    mailbox_id,
                },
                &arguments.new_mailbox_name,
            )
        });

        trc::event!(
            Imap(trc::ImapEvent::RenameMailbox),
            SpanId = self.session_id,
            AccountId = account_id,
            MailboxName = arguments.new_mailbox_name.clone(),
            MailboxId = mailbox_id,
            Elapsed = op_start.elapsed()
        );

        let response = StatusResponse::completed(Command::Rename).with_tag(arguments.tag.clone());
        Ok(match objectid {
            Some(objectid) => response.with_code(ResponseCode::ObjectId(objectid)),
            None => response,
        })
    }
}
