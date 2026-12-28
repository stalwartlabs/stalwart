/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::ImapContext;
use crate::core::{AccountCaches, MailboxId, Resolved, SelectedMailbox, Session, SessionData};
use common::{
    MessageStoreCache, MessageUid, ipc::PushNotification, network::SessionStream,
    storage::index::ObjectIndexBuilder,
};
use email::{
    cache::{MessageCacheFetch, email::MessageCacheAccess},
    mailbox::{JUNK_ID, TRASH_ID},
    message::{
        copy::{CopyMessageError, CopySources, EmailCopy},
        ingest::{EmailIngest, SpamSample, SpamSamples},
        ingest_metadata::IngestMetadata,
        messagedata::{MessageData, PendingMessageData},
    },
};
use imap_proto::{
    Command, ResponseCode, StatusResponse, protocol::copy_move::Arguments, receiver::Request,
};
use rand::RngExt;
use registry::schema::enums::Permission;
use std::{
    ops::RangeInclusive,
    sync::Arc,
    time::{Duration, Instant},
};
use store::{
    ValueKey,
    roaring::RoaringBitmap,
    write::{BatchBuilder, Slot, now},
};
use tokio::sync::OwnedSemaphorePermit;
use types::{
    acl::Acl,
    collection::{Collection, SyncCollection, VanishedCollection},
    keyword::Keyword,
    metadata::EncodedMetadata,
    type_state::{DataType, StateChange},
};

const TOO_MANY_MAILBOXES: &str = "Message belongs to too many mailboxes.";
const TOO_MANY_KEYWORDS: &str = "Message exceeds the keyword limits of the destination.";
const MAX_MOVE_RETRIES: u32 = 10;
const MOVE_RETRY_BACKOFF_MS: RangeInclusive<u64> = 1..=15;

impl<T: SessionStream> Session<T> {
    pub async fn handle_copy_move(
        &mut self,
        request: Request<Command>,
        is_move: bool,
        is_uid: bool,
        _permit: Option<OwnedSemaphorePermit>,
    ) -> trc::Result<()> {
        // Validate access
        self.assert_has_permission(if is_move {
            Permission::ImapMove
        } else {
            Permission::ImapCopy
        })?;

        let op_start = Instant::now();
        let arguments = request.parse_copy_move(self.is_utf8)?;
        let (data, src_mailbox) = self.state.mailbox_state();
        let use_vanished = self.is_qresync || self.is_uidonly;
        // RFC 9738 places COPY under SAVELIMIT but leaves MOVE under MESSAGELIMIT
        let message_limit = if is_move {
            self.server.core.imap.max_messages_per_command
        } else {
            self.server.core.imap.max_messages_per_save
        };

        // Refresh mailboxes
        data.use_messages_of(&arguments.mailbox_name);
        let caches = data
            .synchronize_mailboxes(false)
            .await
            .imap_ctx(&arguments.tag, trc::location!())?
            .caches;

        // Make sure the mailbox exists.
        let dest_mailbox = if let Some(mailbox) = data.get_mailbox_by_name(&arguments.mailbox_name)
        {
            mailbox
        } else {
            return Err(trc::ImapEvent::Error
                .into_err()
                .details("Destination mailbox does not exist.")
                .code(ResponseCode::TryCreate)
                .id(arguments.tag));
        };

        // Check that the destination mailbox is not the same as the source mailbox.
        if src_mailbox.id.account_id == dest_mailbox.account_id
            && src_mailbox.id.mailbox_id == dest_mailbox.mailbox_id
        {
            return Err(trc::ImapEvent::Error
                .into_err()
                .details("Source and destination mailboxes are the same.")
                .code(ResponseCode::Cannot)
                .id(arguments.tag));
        }

        data.copy_move(
            arguments,
            caches,
            src_mailbox,
            dest_mailbox,
            is_move,
            is_uid,
            use_vanished,
            message_limit,
            op_start,
        )
        .await
    }
}

impl<T: SessionStream> SessionData<T> {
    #[allow(clippy::too_many_arguments)]
    pub async fn copy_move(
        &self,
        arguments: Arguments,
        mut caches: AccountCaches,
        src_mailbox: Arc<SelectedMailbox>,
        dest_mailbox: MailboxId,
        is_move: bool,
        is_uid: bool,
        use_vanished: bool,
        message_limit: u32,
        op_start: Instant,
    ) -> trc::Result<()> {
        let mut cache = caches
            .fetch(&self.server, src_mailbox.id.account_id)
            .await
            .imap_ctx(&arguments.tag, trc::location!())?;
        self.sync_view(&src_mailbox, &cache, None)
            .await
            .imap_ctx(&arguments.tag, trc::location!())?;

        // Convert IMAP ids to JMAP ids.
        let mut ids = src_mailbox
            .resolve(&arguments.sequence_set, is_uid)
            .await
            .imap_ctx(&arguments.tag, trc::location!())?;

        if ids.is_empty() {
            trc::event!(
                Imap(if is_move {
                    trc::ImapEvent::Move
                } else {
                    trc::ImapEvent::Copy
                }),
                SpanId = self.session_id,
                Source = src_mailbox.id.account_id,
                Details = trc::Value::None,
                Uid = trc::Value::None,
                AccountId = dest_mailbox.account_id,
                MailboxId = dest_mailbox.mailbox_id,
                Elapsed = op_start.elapsed()
            );

            return self
                .write_bytes(
                    StatusResponse::ok(if is_move {
                        "No messages were moved."
                    } else {
                        "No messages were copied."
                    })
                    .with_tag(arguments.tag)
                    .into_bytes(),
                )
                .await;
        }

        // Verify that the user can delete messages from the source mailbox.
        if is_move
            && !self
                .check_mailbox_acl(
                    Some(&cache),
                    src_mailbox.id.account_id,
                    src_mailbox.id.mailbox_id,
                    Acl::RemoveItems,
                )
                .await
                .imap_ctx(&arguments.tag, trc::location!())?
        {
            return Err(trc::ImapEvent::Error
                .into_err()
                .details(concat!(
                    "You do not have the required permissions to ",
                    "remove messages from the source mailbox."
                ))
                .code(ResponseCode::NoPerm)
                .id(arguments.tag));
        }

        // Verify that the user can append messages to the destination mailbox.
        let dest_mailbox_id = dest_mailbox.mailbox_id;
        let dest_cache = if src_mailbox.id.account_id != dest_mailbox.account_id {
            Some(
                caches
                    .fetch(&self.server, dest_mailbox.account_id)
                    .await
                    .imap_ctx(&arguments.tag, trc::location!())?,
            )
        } else {
            None
        };
        let access_token = self
            .refresh_access_token()
            .await
            .imap_ctx(&arguments.tag, trc::location!())?;
        if !self
            .check_mailbox_acl_as(
                &access_token,
                Some(dest_cache.as_deref().unwrap_or(&cache)),
                dest_mailbox.account_id,
                dest_mailbox_id,
                Acl::AddItems,
            )
            .await
            .imap_ctx(&arguments.tag, trc::location!())?
        {
            return Err(trc::ImapEvent::Error
                .into_err()
                .details(concat!(
                    "You do not have the required permissions to ",
                    "add messages to the destination mailbox."
                ))
                .code(ResponseCode::NoPerm)
                .id(arguments.tag));
        }

        // RFC 9738 requires the highest UIDs to be processed first when truncating.
        // COPY is atomic, so it is refused outright rather than partially applied.
        let message_limit = message_limit as usize;
        let mut limited_uid = None;
        if ids.len() > message_limit {
            let cutoff = ids.len() - message_limit;
            let (_, lowest, _) = ids.select_nth_unstable_by_key(cutoff, |resolved| resolved.uid);
            let lowest_uid = lowest.uid;

            if !is_move {
                return self
                    .write_bytes(
                        StatusResponse::no("Too many messages to copy, try a smaller subset.")
                            .with_tag(arguments.tag)
                            .with_code(ResponseCode::MessageLimit {
                                limit: message_limit as u32,
                                uid: lowest_uid.into(),
                            })
                            .into_bytes(),
                    )
                    .await;
            }

            ids.drain(..cutoff);
            ids.sort_unstable_by_key(|resolved| resolved.uid);
            limited_uid = Some(lowest_uid);
        }

        let response = StatusResponse::completed(if is_move {
            Command::Move(is_uid)
        } else {
            Command::Copy(is_uid)
        });
        let mut error: Option<(ResponseCode, &'static str)> = None;
        let mut did_move = false;
        let mut copied_ids = Vec::with_capacity(ids.len());

        if src_mailbox.id.account_id == dest_mailbox.account_id {
            // Mailboxes are in the same account
            let account_id = src_mailbox.id.account_id;
            let dest_mailbox_id = MessageUid::new_unassigned(dest_mailbox_id);
            let mut written_ids = RoaringBitmap::new();
            let mut retries = 0;

            loop {
                let mut batch = BatchBuilder::new();
                let mut spam_samples = SpamSamples::default();
                let mut pending_copied_ids: Vec<(u32, Slot)> = Vec::with_capacity(ids.len());
                copied_ids.clear();
                did_move = false;
                error = None;

                for imap_id in &ids {
                    let id = imap_id.id;
                    // Obtain mailbox tags
                    let Some(data) = cache.message_data(id) else {
                        trc::event!(
                            Store(trc::StoreEvent::NotFound),
                            AccountId = account_id,
                            DocumentId = id,
                            Collection = Collection::Email,
                            Details = "Message data not found.",
                            CausedBy = trc::location!(),
                        );
                        continue;
                    };

                    // Make sure the message still belongs to this mailbox
                    if !data
                        .mailboxes
                        .iter()
                        .any(|mailbox| mailbox.mailbox_id == src_mailbox.id.mailbox_id)
                    {
                        // Moved by a chunk of a previous attempt
                        if written_ids.contains(id)
                            && let Some(uid) = data.message_uid(dest_mailbox_id.mailbox_id)
                        {
                            copied_ids.push((imap_id.uid, uid));
                            did_move = true;
                        }
                        continue;
                    }

                    // If the message is already in the destination mailbox, skip it.
                    if let Some(mailbox) = data
                        .mailboxes
                        .iter()
                        .find(|mailbox| mailbox.mailbox_id == dest_mailbox_id.mailbox_id)
                    {
                        copied_ids.push((imap_id.uid, mailbox.uid));

                        if is_move {
                            let mut new_data = data.clone();
                            new_data.remove_mailbox(src_mailbox.id.mailbox_id);
                            batch
                                .with_account_id(account_id)
                                .with_collection(Collection::Email)
                                .with_document(id)
                                .custom(
                                    ObjectIndexBuilder::new()
                                        .with_current(data)
                                        .with_changes(new_data),
                                )
                                .imap_ctx(&arguments.tag, trc::location!())?
                                .log_vanished_item(
                                    VanishedCollection::Email,
                                    (src_mailbox.id.mailbox_id, imap_id.uid),
                                )
                                .commit_point();
                            written_ids.insert(id);
                            did_move = true;
                        }

                        continue;
                    }

                    // Prepare changes
                    let mut new_data = data.clone();

                    // Add destination folder
                    new_data.add_mailbox(dest_mailbox_id);
                    if is_move {
                        new_data.remove_mailbox(src_mailbox.id.mailbox_id);
                    }
                    if self
                        .server
                        .core
                        .email
                        .limits
                        .validate_mailbox_change(data.mailboxes.len(), new_data.mailboxes.len())
                        .is_err()
                    {
                        error = Some((ResponseCode::Limit, TOO_MANY_MAILBOXES));
                        continue;
                    }

                    // Reserve IMAP UIDs
                    let uid_slots = batch.reserve_uids(
                        account_id,
                        new_data
                            .mailboxes
                            .iter()
                            .filter(|m| m.uid == 0)
                            .map(|m| m.mailbox_id),
                    );
                    pending_copied_ids.extend(uid_slots.iter().map(|slot| (imap_id.uid, slot)));

                    // Prepare write batch
                    batch
                        .with_account_id(account_id)
                        .with_collection(Collection::Email)
                        .with_document(id)
                        .custom(ObjectIndexBuilder::new().with_current(data).with_changes(
                            PendingMessageData {
                                data: new_data,
                                uid_slots,
                                thread_slot: None,
                                change_id: None,
                            },
                        ))
                        .imap_ctx(&arguments.tag, trc::location!())?;
                    written_ids.insert(id);
                    if is_move {
                        batch.log_vanished_item(
                            VanishedCollection::Email,
                            (src_mailbox.id.mailbox_id, imap_id.uid),
                        );
                    }

                    // Add message to training queue
                    if dest_mailbox_id.mailbox_id == JUNK_ID {
                        spam_samples.add(id, true);
                    } else if src_mailbox.id.mailbox_id == JUNK_ID
                        && dest_mailbox_id.mailbox_id != TRASH_ID
                    {
                        spam_samples.add(id, false);
                    }

                    batch.commit_point();

                    // Update changelog
                    if is_move {
                        did_move = true;
                    }
                }

                self.server
                    .add_account_spam_samples(&mut batch, account_id, spam_samples, self.session_id)
                    .await
                    .imap_ctx(&arguments.tag, trc::location!())?;

                // Write changes
                match self.server.commit_batch(batch).await {
                    Ok(assigned_ids) => {
                        copied_ids.extend(
                            pending_copied_ids
                                .into_iter()
                                .map(|(src_uid, slot)| (src_uid, assigned_ids.slot(slot))),
                        );
                        break;
                    }
                    Err(err) => {
                        retry_after_conflict(err, &mut retries, &arguments.tag, trc::location!())
                            .await?;
                        self.server
                            .inner
                            .mark_cache_stale(account_id, SyncCollection::Email);
                        cache = self
                            .server
                            .get_cached_messages(account_id)
                            .await
                            .imap_ctx(&arguments.tag, trc::location!())?;
                    }
                }
            }
        } else {
            // Obtain quota for target account
            let src_account_id = src_mailbox.id.account_id;
            let mut dest_change_id = None;
            let dest_account_id = dest_mailbox.account_id;
            let mut destroy_ids = RoaringBitmap::new();
            let train_spam = if dest_mailbox_id == JUNK_ID {
                Some(true)
            } else if src_mailbox.id.mailbox_id == JUNK_ID && dest_mailbox_id != TRASH_ID {
                Some(false)
            } else {
                None
            };
            let mut spam_samples = SpamSamples::default();
            let mut flagged_containers = None;
            let dest_account = self
                .server
                .account(dest_account_id)
                .await
                .imap_ctx(&arguments.tag, trc::location!())?;
            // SPDX-SnippetBegin
            // SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
            // SPDX-License-Identifier: LicenseRef-SEL
            #[cfg(feature = "enterprise")]
            let mut tenant_budget = self
                .server
                .tenant_quota_budget(&dest_account)
                .await
                .imap_ctx(&arguments.tag, trc::location!())?;
            // SPDX-SnippetEnd
            let mut sources = CopySources::new(
                src_account_id,
                ids.iter().map(|imap_id| imap_id.id).collect(),
            );
            'next_message: for imap_id in &ids {
                let id = imap_id.id;
                let email = cache.email_by_id(&id);
                let keywords = email
                    .map(|email| cache.expand_keywords(email).collect::<Vec<_>>())
                    .unwrap_or_default();
                let user_keywords = keywords
                    .iter()
                    .filter(|keyword| {
                        !matches!(keyword, Keyword::HasAttachment | Keyword::HasNoAttachment)
                    })
                    .count();
                if self
                    .server
                    .core
                    .email
                    .limits
                    .validate_keywords(
                        user_keywords,
                        keywords.iter().filter_map(|keyword| keyword.id().err()),
                    )
                    .is_err()
                {
                    error = Some((ResponseCode::Limit, TOO_MANY_KEYWORDS));
                    continue;
                }
                let shared = if email.is_some_and(|email| !cache.metadata_kinds(email).is_empty()) {
                    if flagged_containers.is_none() {
                        let may_set_metadata = self
                            .check_mailbox_acl_as(
                                &access_token,
                                dest_cache.as_deref(),
                                dest_account_id,
                                dest_mailbox_id,
                                Acl::ModifyMetadata,
                            )
                            .await
                            .imap_ctx(&arguments.tag, trc::location!())?;
                        flagged_containers = Some(if may_set_metadata {
                            self.flagged_containers(src_account_id, &cache, &ids)
                                .await
                                .imap_ctx(&arguments.tag, trc::location!())?
                        } else {
                            Vec::new()
                        });
                    }
                    flagged_containers
                        .as_mut()
                        .and_then(|containers| take_container(containers, id))
                } else {
                    None
                };
                let Some(source) = sources
                    .take(&self.server, id)
                    .await
                    .imap_ctx(&arguments.tag, trc::location!())?
                else {
                    continue;
                };
                let sample = match train_spam {
                    Some(is_spam) if self.server.core.spam.classifier.is_some() => Some(
                        SpamSample::from_metadata(source.metadata(), is_spam)
                            .imap_ctx(&arguments.tag, trc::location!())?,
                    ),
                    _ => None,
                };
                match self
                    .server
                    .copy_message(
                        source,
                        &dest_account,
                        // SPDX-SnippetBegin
                        // SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
                        // SPDX-License-Identifier: LicenseRef-SEL
                        #[cfg(feature = "enterprise")]
                        &mut tenant_budget,
                        // SPDX-SnippetEnd
                        vec![dest_mailbox_id],
                        keywords,
                        email.map(|email| email.received_at()).unwrap_or_else(now),
                        IngestMetadata::new(shared, None),
                        self.session_id,
                    )
                    .await
                    .imap_ctx(&arguments.tag, trc::location!())?
                {
                    Ok(email) => {
                        dest_change_id = email.change_id.into();
                        if let Some(assigned_uid) = email.imap_uids.first() {
                            debug_assert!(*assigned_uid > 0);
                            copied_ids.push((imap_id.uid, *assigned_uid));
                        }
                    }
                    Err(CopyMessageError::AlreadyExists(existing_id)) => {
                        if let Some(uid) = dest_cache
                            .as_ref()
                            .and_then(|cache| cache.email_by_id(&existing_id))
                            .and_then(|message| {
                                message
                                    .mailboxes()
                                    .iter()
                                    .find(|mailbox| mailbox.mailbox_id == dest_mailbox_id)
                            })
                            .map(|mailbox| mailbox.uid)
                        {
                            copied_ids.push((imap_id.uid, uid));
                        } else {
                            let mut retries = 0;

                            loop {
                                let Some(data) = self
                                    .get_message_data(dest_account_id, existing_id)
                                    .await
                                    .imap_ctx(&arguments.tag, trc::location!())?
                                else {
                                    continue 'next_message;
                                };

                                if let Some(uid) = data.message_uid(dest_mailbox_id) {
                                    copied_ids.push((imap_id.uid, uid));
                                    break;
                                }

                                let mut new_data = data.clone();
                                new_data.add_mailbox(MessageUid::new_unassigned(dest_mailbox_id));
                                if self
                                    .server
                                    .core
                                    .email
                                    .limits
                                    .validate_mailbox_change(
                                        data.mailboxes.len(),
                                        new_data.mailboxes.len(),
                                    )
                                    .is_err()
                                {
                                    error = Some((ResponseCode::Limit, TOO_MANY_MAILBOXES));
                                    continue 'next_message;
                                }

                                let mut batch = BatchBuilder::new();
                                let uid_slots = batch.reserve_uids(
                                    dest_account_id,
                                    new_data
                                        .mailboxes
                                        .iter()
                                        .filter(|m| m.uid == 0)
                                        .map(|m| m.mailbox_id),
                                );
                                let assigned_slot = uid_slots.iter().last();

                                batch
                                    .with_account_id(dest_account_id)
                                    .with_collection(Collection::Email)
                                    .with_document(existing_id)
                                    .custom(
                                        ObjectIndexBuilder::new().with_current(data).with_changes(
                                            PendingMessageData {
                                                data: new_data,
                                                uid_slots,
                                                thread_slot: None,
                                                change_id: None,
                                            },
                                        ),
                                    )
                                    .imap_ctx(&arguments.tag, trc::location!())?;

                                match self.server.commit_batch(batch).await {
                                    Ok(assigned_ids) => {
                                        dest_change_id = assigned_ids
                                            .last_change_id(dest_account_id, SyncCollection::Email)
                                            .into();
                                        copied_ids.push((
                                            imap_id.uid,
                                            assigned_slot.map_or(0, |slot| assigned_ids.slot(slot)),
                                        ));
                                        break;
                                    }
                                    Err(err) => {
                                        retry_after_conflict(
                                            err,
                                            &mut retries,
                                            &arguments.tag,
                                            trc::location!(),
                                        )
                                        .await?
                                    }
                                }
                            }
                        }
                    }
                    Err(CopyMessageError::OverQuota) => {
                        error = Some((ResponseCode::OverQuota, "Mailbox quota exceeded"));
                        continue;
                    }
                };

                if let Some(sample) = sample {
                    spam_samples.add_sample(sample);
                }

                if is_move {
                    destroy_ids.insert(id);
                }
            }

            if !spam_samples.is_empty() {
                let mut train_batch = BatchBuilder::new();
                self.server
                    .add_account_spam_samples(
                        &mut train_batch,
                        src_account_id,
                        spam_samples,
                        self.session_id,
                    )
                    .await
                    .imap_ctx(&arguments.tag, trc::location!())?;
                if !train_batch.is_empty() {
                    self.server
                        .commit_batch(train_batch)
                        .await
                        .imap_ctx(&arguments.tag, trc::location!())?;
                }
            }

            // Untag or delete emails
            if !destroy_ids.is_empty() {
                let mut retries = 0;

                loop {
                    let mut batch = BatchBuilder::new();
                    self.email_untag_or_delete(
                        src_account_id,
                        src_mailbox.id.mailbox_id,
                        &destroy_ids,
                        &cache,
                        &mut batch,
                    )
                    .await
                    .imap_ctx(&arguments.tag, trc::location!())?;

                    match self.server.commit_batch(batch).await {
                        Ok(_) => break,
                        Err(err) => {
                            retry_after_conflict(
                                err,
                                &mut retries,
                                &arguments.tag,
                                trc::location!(),
                            )
                            .await?;
                            self.server
                                .inner
                                .mark_cache_stale(src_account_id, SyncCollection::Email);
                            cache = self
                                .server
                                .get_cached_messages(src_account_id)
                                .await
                                .imap_ctx(&arguments.tag, trc::location!())?;
                        }
                    }
                }

                did_move = true;
            }

            // Broadcast changes on destination account
            if let Some(change_id) = dest_change_id {
                self.server
                    .broadcast_push_notification(PushNotification::StateChange(
                        StateChange::new(dest_account_id)
                            .with_change_id(change_id)
                            .with_change(DataType::Email)
                            .with_change(DataType::Thread)
                            .with_change(DataType::Mailbox),
                    ))
                    .await;
            }
        }

        // Map copied JMAP Ids to IMAP UIDs in the destination folder.
        if copied_ids.is_empty() {
            return if let Some((code, message)) = error {
                Err(trc::ImapEvent::Error
                    .into_err()
                    .details(message)
                    .ctx(trc::Key::Code, code)
                    .id(arguments.tag))
            } else {
                trc::event!(
                    Imap(if is_move {
                        trc::ImapEvent::Move
                    } else {
                        trc::ImapEvent::Copy
                    }),
                    SpanId = self.session_id,
                    Source = src_mailbox.id.account_id,
                    Details = trc::Value::None,
                    Uid = trc::Value::None,
                    AccountId = dest_mailbox.account_id,
                    MailboxId = dest_mailbox.mailbox_id,
                    Elapsed = op_start.elapsed()
                );

                self.write_bytes(
                    StatusResponse::ok(if is_move {
                        "No messages were moved."
                    } else {
                        "No messages were copied."
                    })
                    .with_tag(arguments.tag)
                    .into_bytes(),
                )
                .await
            };
        }

        // Prepare response
        let uid_validity = self.uid_validity(&dest_mailbox);

        let mut src_uids = Vec::with_capacity(copied_ids.len());
        let mut dest_uids = Vec::with_capacity(copied_ids.len());
        for (src_uid, dest_uid) in copied_ids {
            src_uids.push(src_uid);
            dest_uids.push(dest_uid);
        }
        src_uids.sort_unstable();
        dest_uids.sort_unstable();

        trc::event!(
            Imap(if is_move {
                trc::ImapEvent::Move
            } else {
                trc::ImapEvent::Copy
            }),
            SpanId = self.session_id,
            Source = src_mailbox.id.account_id,
            Details = src_uids
                .iter()
                .map(|r| trc::Value::from(*r))
                .collect::<Vec<_>>(),
            AccountId = dest_mailbox.account_id,
            MailboxId = dest_mailbox.mailbox_id,
            Uid = dest_uids
                .iter()
                .map(|r| trc::Value::from(*r))
                .collect::<Vec<_>>(),
            Elapsed = op_start.elapsed()
        );

        let response = if is_move {
            self.write_bytes(
                StatusResponse::ok("Copied UIDs")
                    .with_code(ResponseCode::CopyUid {
                        uid_validity,
                        src_uids,
                        dest_uids,
                    })
                    .into_bytes(),
            )
            .await?;

            if did_move {
                // Resynchronize source mailbox on a successful move
                let cache = self
                    .server
                    .get_cached_messages(src_mailbox.id.account_id)
                    .await
                    .imap_ctx(&arguments.tag, trc::location!())?;
                self.write_mailbox_changes(&src_mailbox, &cache, use_vanished)
                    .await
                    .imap_ctx(&arguments.tag, trc::location!())?;
            }

            let response = response.with_tag(arguments.tag);
            match limited_uid {
                Some(uid) => response.with_code(ResponseCode::MessageLimit {
                    limit: message_limit as u32,
                    uid: uid.into(),
                }),
                None => response,
            }
        } else {
            response
                .with_tag(arguments.tag)
                .with_code(ResponseCode::CopyUid {
                    uid_validity,
                    src_uids,
                    dest_uids,
                })
        };

        let mut buf = Vec::new();
        src_mailbox.announce_appended(&mut buf);
        self.write_bytes(response.serialize(buf)).await
    }

    pub async fn get_message_data(
        &self,
        account_id: u32,
        id: u32,
    ) -> trc::Result<Option<MessageData>> {
        if let Some(data) = self
            .server
            .store()
            .get_value::<MessageData>(ValueKey::archive(account_id, Collection::Email, id))
            .await?
        {
            Ok(Some(data))
        } else {
            trc::event!(
                Store(trc::StoreEvent::NotFound),
                AccountId = account_id,
                Collection = Collection::Email,
                DocumentId = id,
                SpanId = self.session_id,
                Details = "Message not found"
            );

            Ok(None)
        }
    }
}

impl<T: SessionStream> SessionData<T> {
    async fn flagged_containers(
        &self,
        account_id: u32,
        cache: &MessageStoreCache,
        ids: &[Resolved],
    ) -> trc::Result<Vec<(u32, Option<EncodedMetadata>)>> {
        let flagged = ids
            .iter()
            .filter(|resolved| {
                cache
                    .email_by_id(&resolved.id)
                    .is_some_and(|email| !cache.metadata_kinds(email).is_empty())
            })
            .map(|resolved| resolved.id)
            .collect::<RoaringBitmap>();
        let mut containers = Vec::with_capacity(flagged.len() as usize);
        self.server
            .metadata_containers(
                account_id,
                Collection::Email,
                &flagged,
                |document_id, view, _| {
                    containers.push((document_id, EncodedMetadata::from_view(&view)));
                    Ok(true)
                },
            )
            .await?;
        containers.sort_unstable_by_key(|(document_id, _)| *document_id);
        Ok(containers)
    }
}

fn take_container(
    containers: &mut [(u32, Option<EncodedMetadata>)],
    document_id: u32,
) -> Option<EncodedMetadata> {
    let position = containers
        .binary_search_by_key(&document_id, |(id, _)| *id)
        .ok()?;
    containers.get_mut(position)?.1.take()
}

async fn retry_after_conflict(
    err: trc::Error,
    retries: &mut u32,
    tag: &str,
    location: &'static str,
) -> trc::Result<()> {
    if !err.is_assertion_failure() {
        Err(err).imap_ctx(tag, location)
    } else if *retries < MAX_MOVE_RETRIES {
        *retries += 1;
        let backoff = rand::rng().random_range(MOVE_RETRY_BACKOFF_MS);
        tokio::time::sleep(Duration::from_millis(backoff)).await;
        Ok(())
    } else {
        Err(trc::ImapEvent::Error
            .into_err()
            .details("Some messages were modified by another process.")
            .id(tag.to_string()))
    }
}
