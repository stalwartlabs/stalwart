/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::{
    CONFLICT, EmailError, EmailFailure, EmailObject, INVALID_PROPERTY, writer::EmailWriter,
};
use crate::{
    api::{
        metadata::{MetadataAccess, MetadataPatches, MetadataTarget, PreparedMetadata},
        set::{CommitOutcome, RecordOutcome},
    },
    email::{
        patch::{EmailPatch, EmailPatchError, EmailPatchValue, InvalidEmailPatch},
        placement::MailboxAccess,
    },
};
use common::{MessageUid, storage::index::ObjectIndexBuilder};
use email::{
    cache::email::MessageCacheAccess,
    mailbox::{JUNK_ID, TRASH_ID},
    message::{
        ingest::{EmailIngest, SpamSamples},
        messagedata::{KeywordDiff, MessageData, PendingMessageData, merge_keywords},
    },
    presence::update_email_presence,
};
use jmap_proto::{
    error::set::SetError,
    method::set::{SetRequest, SetResponse},
    object::{
        IdValue,
        email::{Email, EmailProperty},
    },
    references::resolve::ResolveCreatedReference,
};
use jmap_tools::{Key, Value};
use store::{
    ahash::AHashMap,
    write::{BatchBuilder, PendingId, SlotRange},
};
use trc::AddContext;
use types::{
    collection::{Collection, SyncCollection, VanishedCollection},
    id::Id,
    keyword::Keyword,
};

struct EmailUpdates {
    batch: BatchBuilder,
    spam_samples: SpamSamples,
    touched: Vec<TouchedMailbox>,
    changed_mailboxes: AHashMap<u32, Vec<u32>>,
    written: Vec<Id>,
    has_shared: bool,
}

struct TouchedMailbox {
    mailbox_id: u32,
    vanished_uid: Option<u32>,
}

enum EmailUpdate {
    Written,
    Unchanged,
}

struct PatchedData<'x> {
    id: Id,
    current: &'x MessageData,
    new: MessageData,
    keywords: Option<PatchKind>,
    mailboxes: Option<PatchKind>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PatchKind {
    Replace,
    Patch,
}

impl EmailWriter<'_> {
    pub async fn update(
        &mut self,
        request: &mut SetRequest<'_, Email>,
        will_destroy: &[Id],
        session_id: u64,
        response: &mut SetResponse<Email>,
    ) -> trc::Result<()> {
        let cache = &self.cache;
        self.metadata
            .preload_updates(self.server, request.update.as_ref(), |document_id| {
                cache
                    .email_by_id(&document_id)
                    .map(|email| cache.metadata_kinds(email))
            })
            .await?;

        let mut updates = EmailUpdates {
            batch: BatchBuilder::new(),
            spam_samples: SpamSamples::default(),
            touched: Vec::new(),
            changed_mailboxes: AHashMap::new(),
            written: Vec::with_capacity(request.update.as_ref().map_or(0, |u| u.len())),
            has_shared: false,
        };
        for (id, object) in request.unwrap_update() {
            let Some(id) = response.accept_update(id, will_destroy) else {
                continue;
            };
            match self.update_email(id, object, &mut updates, response).await {
                Ok(EmailUpdate::Written) => updates.written.push(id),
                Ok(EmailUpdate::Unchanged) => response.updated.append(id, None),
                Err(err) => response.record_update(id, Err(err))?,
            }
        }
        self.commit_updates(updates, session_id, response).await
    }

    async fn update_email(
        &mut self,
        id: Id,
        mut object: EmailObject<'_>,
        updates: &mut EmailUpdates,
        response: &SetResponse<Email>,
    ) -> Result<EmailUpdate, EmailFailure> {
        let patches = self
            .metadata
            .extract(MetadataPatches::for_update(), &mut object)?;
        let document_id = id.document_id();
        let current = self
            .cache
            .email_by_jmap_id(id)
            .filter(|message| self.can_read.allows(*message))
            .and_then(|_| self.cache.message_data(document_id))
            .ok_or_else(SetError::not_found)?;
        let mut patched = PatchedData::new(id, &current);
        for (property, mut value) in object.into_expanded_object() {
            response.resolve_self_references(&mut value, 0, false)?;
            patched.apply(property, value)?;
        }
        let metadata = match patches {
            Some(patches) => self.prepare_metadata(patches, &patched).await?,
            None => None,
        };

        let current_kinds = current.metadata_kinds();
        let has_keyword_changes = patched.new.has_keyword_changes(&current);
        let has_mailbox_changes = patched.new.has_mailbox_changes(&current);
        let batch = &mut updates.batch;
        if has_keyword_changes || has_mailbox_changes {
            patched
                .new
                .validate_limits(&current, &self.server.core.email.limits)
                .map_err(SetError::from)?;
            updates.touched.clear();
            let mut train_spam = None;
            if has_keyword_changes {
                self.check_keywords(&patched)?;
                train_spam = patched.apply_keyword_changes(&mut updates.touched);
            }
            let mut uid_slots = SlotRange::default();
            if has_mailbox_changes {
                self.check_mailboxes(&patched)?;
                train_spam = patched
                    .apply_mailbox_changes(&mut updates.touched)
                    .or(train_spam);
                uid_slots = batch.reserve_uids(
                    self.account_id,
                    patched
                        .new
                        .mailboxes
                        .iter()
                        .filter(|mailbox| mailbox.uid == 0)
                        .map(|mailbox| mailbox.mailbox_id),
                );
            }

            batch
                .with_account_id(self.account_id)
                .with_collection(Collection::Email)
                .with_document(document_id);
            let PatchedData {
                mut new, keywords, ..
            } = patched;
            if has_mailbox_changes {
                if let Some(kinds) = metadata
                    .as_ref()
                    .and_then(|metadata| metadata.shared_kinds())
                {
                    new.set_metadata_kinds(kinds);
                }
                batch
                    .custom(
                        ObjectIndexBuilder::new()
                            .with_current(current)
                            .with_changes(PendingMessageData {
                                data: new,
                                uid_slots,
                                thread_slot: None,
                                change_id: None,
                            }),
                    )
                    .caused_by(trc::location!())?;
            } else {
                merge_keywords(
                    batch,
                    current.thread_id,
                    if keywords == Some(PatchKind::Replace) {
                        KeywordDiff::replace(new.keywords().collect())
                    } else {
                        new.keyword_diff(&current)
                    },
                );
            }

            if let Some(train_spam) = train_spam {
                updates.spam_samples.add(document_id, train_spam);
            }
            for touched in updates.touched.drain(..) {
                updates
                    .changed_mailboxes
                    .entry(touched.mailbox_id)
                    .or_default()
                    .extend(touched.vanished_uid);
            }
            updates.has_shared = true;
        } else if let Some(metadata) = &metadata {
            updates.has_shared |= !metadata.is_private_only();
        } else {
            return Ok(EmailUpdate::Unchanged);
        }

        if let Some(metadata) = metadata
            && let Some(presence) = self
                .metadata
                .write(metadata, document_id, batch)
                .caused_by(trc::location!())?
            && !has_mailbox_changes
        {
            update_email_presence(batch, self.account_id, document_id, current_kinds, presence);
        }
        batch.commit_point();
        Ok(EmailUpdate::Written)
    }

    async fn prepare_metadata(
        &mut self,
        patches: MetadataPatches,
        patched: &PatchedData<'_>,
    ) -> Result<Option<PreparedMetadata>, EmailFailure> {
        let can_set = self.can_set_metadata();
        let access = MetadataAccess {
            may_write_shared: patched
                .affected_mailboxes()
                .all(|mailbox_id| can_set.allows_mailbox(mailbox_id)),
            may_read: true,
        };
        Ok(self
            .metadata
            .prepare(
                self.server,
                Some(patches),
                access,
                MetadataTarget::UpdateInThread {
                    document_id: patched.id.document_id(),
                    thread_id: patched.current.thread_id,
                },
            )
            .await??
            .filter(|prepared| !prepared.is_empty()))
    }

    fn check_keywords(&self, patched: &PatchedData<'_>) -> Result<(), EmailError> {
        if !patched
            .affected_mailboxes()
            .all(|mailbox_id| self.can_modify.allows_mailbox(mailbox_id))
        {
            return Err(
                SetError::forbidden().with_description("You are not allowed to modify keywords.")
            );
        }
        if !patched
            .affected_mailboxes()
            .all(|mailbox_id| self.can_remove.allows_mailbox(mailbox_id))
            && patched
                .new
                .added_keywords(patched.current)
                .chain(patched.new.removed_keywords(patched.current))
                .any(|keyword| keyword == Keyword::Deleted)
        {
            return Err(SetError::forbidden()
                .with_description("You are not allowed to change the $deleted keyword."));
        }
        Ok(())
    }

    fn check_mailboxes(&self, patched: &PatchedData<'_>) -> Result<(), EmailError> {
        if patched.new.mailboxes.is_empty() {
            return Err(SetError::invalid_property(
                EmailProperty::MailboxIds,
                "Message has to belong to at least one mailbox.",
            ));
        }
        for mailbox in patched.new.added_mailboxes(patched.current) {
            self.cache.check_target(mailbox.mailbox_id, &self.can_add)?;
        }
        match patched
            .new
            .removed_mailboxes(patched.current)
            .find(|mailbox| !self.can_remove.allows_mailbox(mailbox.mailbox_id))
        {
            Some(mailbox) => Err(SetError::forbidden().with_description(format!(
                "You are not allowed to delete messages from mailbox {}.",
                Id::from(mailbox.mailbox_id)
            ))),
            None => Ok(()),
        }
    }

    async fn commit_updates(
        &mut self,
        updates: EmailUpdates,
        session_id: u64,
        response: &mut SetResponse<Email>,
    ) -> trc::Result<()> {
        let mut batch = updates.batch;
        self.server
            .add_account_spam_samples(
                &mut batch,
                self.account_id,
                updates.spam_samples,
                session_id,
            )
            .await
            .caused_by(trc::location!())?;
        if batch.is_empty() {
            return Ok(());
        }

        for (mailbox_id, vanished_uids) in updates.changed_mailboxes {
            batch.log_container_property_change(
                SyncCollection::Email,
                PendingId::Assigned(mailbox_id),
            );
            for uid in vanished_uids {
                batch.log_vanished_item(VanishedCollection::Email, (mailbox_id, uid));
            }
        }

        match CommitOutcome::new(self.metadata.commit(self.server, batch).await)
            .caused_by(trc::location!())?
        {
            CommitOutcome::Written(assigned_ids) => {
                if updates.has_shared {
                    self.last_change_id =
                        Some(assigned_ids.last_change_id(self.account_id, SyncCollection::Email));
                } else {
                    self.has_private_changes = true;
                }
                for id in updates.written {
                    response.updated.append(id, None);
                }
            }
            CommitOutcome::Conflict => {
                for id in updates.written {
                    response
                        .not_updated
                        .append(id, SetError::forbidden().with_description(CONFLICT));
                }
            }
        }
        Ok(())
    }
}

impl<'x> PatchedData<'x> {
    fn new(id: Id, current: &'x MessageData) -> Self {
        PatchedData {
            id,
            new: current.clone(),
            current,
            keywords: None,
            mailboxes: None,
        }
    }

    fn apply(
        &mut self,
        property: Key<'_, EmailProperty>,
        value: EmailObject<'_>,
    ) -> Result<(), EmailError> {
        match (property, value) {
            (Key::Property(EmailProperty::MailboxIds), ids @ Value::Object(_)) => {
                PatchKind::Replace.claim(&mut self.mailboxes, EmailProperty::MailboxIds)?;
                let current = self.current;
                self.new.set_mailboxes(
                    ids.into_mailbox_ids()
                        .map(|mailbox_id| {
                            MessageUid::new(
                                mailbox_id,
                                current.message_uid(mailbox_id).unwrap_or(0),
                            )
                        })
                        .collect(),
                );
            }
            (Key::Property(EmailProperty::Keywords), keywords @ Value::Object(_)) => {
                PatchKind::Replace.claim(&mut self.keywords, EmailProperty::Keywords)?;
                self.new.set_keywords(keywords.into_keywords()?);
            }
            (Key::Property(EmailProperty::Pointer(pointer)), value) => {
                match EmailPatch::parse(&pointer, value) {
                    Ok(patch) => self.patch(patch)?,
                    Err(InvalidEmailPatch::Path) => {
                        return Err(SetError::invalid_patch().with_pointer(pointer));
                    }
                    Err(InvalidEmailPatch::Value) => {
                        return Err(SetError::invalid_properties().with_pointer(pointer));
                    }
                }
            }
            (Key::Property(EmailProperty::Id), value) => {
                if !value.is_id(self.id) {
                    return Err(SetError::invalid_property(
                        EmailProperty::Id,
                        "The id property is immutable.",
                    ));
                }
            }
            (property, _) => {
                return Err(SetError::invalid_property(
                    property.into_owned(),
                    INVALID_PROPERTY,
                ));
            }
        }
        Ok(())
    }

    fn patch(&mut self, patch: EmailPatch) -> Result<(), EmailError> {
        match patch {
            EmailPatch::SetKeyword(keyword) => {
                PatchKind::Patch.claim(&mut self.keywords, EmailProperty::Keywords)?;
                self.new.add_keyword(keyword);
            }
            EmailPatch::RemoveKeyword(keyword) => {
                PatchKind::Patch.claim(&mut self.keywords, EmailProperty::Keywords)?;
                self.new.remove_keyword(&keyword);
            }
            EmailPatch::AddMailbox(mailbox_id) => {
                PatchKind::Patch.claim(&mut self.mailboxes, EmailProperty::MailboxIds)?;
                self.new.add_mailbox(MessageUid::new_unassigned(mailbox_id));
            }
            EmailPatch::RemoveMailbox(mailbox_id) => {
                PatchKind::Patch.claim(&mut self.mailboxes, EmailProperty::MailboxIds)?;
                self.new.remove_mailbox(mailbox_id);
            }
        }
        Ok(())
    }

    fn affected_mailboxes(&self) -> impl Iterator<Item = u32> {
        self.current
            .mailboxes
            .iter()
            .chain(self.new.added_mailboxes(self.current))
            .map(|mailbox| mailbox.mailbox_id)
    }

    fn apply_keyword_changes(&self, touched: &mut Vec<TouchedMailbox>) -> Option<bool> {
        let mut train_spam = None;
        let mut is_seen_changed = false;
        for keyword in self.new.added_keywords(self.current) {
            match keyword {
                Keyword::Seen => is_seen_changed = true,
                Keyword::Junk => train_spam = Some(true),
                Keyword::NotJunk => train_spam = Some(false),
                _ => {}
            }
        }
        for keyword in self.new.removed_keywords(self.current) {
            match keyword {
                Keyword::Seen => is_seen_changed = true,
                Keyword::Junk if train_spam.is_none() => train_spam = Some(false),
                _ => {}
            }
        }

        if is_seen_changed {
            touched.extend(
                self.new
                    .mailboxes
                    .iter()
                    .map(|mailbox| TouchedMailbox::new(mailbox.mailbox_id)),
            );
        }
        train_spam
    }

    fn apply_mailbox_changes(&self, touched: &mut Vec<TouchedMailbox>) -> Option<bool> {
        let mut train_spam = None;
        for mailbox in self.new.added_mailboxes(self.current) {
            if mailbox.mailbox_id == JUNK_ID {
                train_spam = Some(true);
            }
            touched.push(TouchedMailbox::new(mailbox.mailbox_id));
        }
        for mailbox in self.new.removed_mailboxes(self.current) {
            if mailbox.mailbox_id == JUNK_ID && !self.new.has_mailbox_id(TRASH_ID) {
                train_spam = Some(false);
            }
            touched.push(TouchedMailbox {
                mailbox_id: mailbox.mailbox_id,
                vanished_uid: Some(mailbox.uid),
            });
        }
        train_spam
    }
}

impl PatchKind {
    fn claim(self, claimed: &mut Option<Self>, property: EmailProperty) -> Result<(), EmailError> {
        if *claimed.get_or_insert(self) == self {
            Ok(())
        } else {
            Err(SetError::conflicting_patch(property))
        }
    }
}

impl TouchedMailbox {
    fn new(mailbox_id: u32) -> Self {
        TouchedMailbox {
            mailbox_id,
            vanished_uid: None,
        }
    }
}
