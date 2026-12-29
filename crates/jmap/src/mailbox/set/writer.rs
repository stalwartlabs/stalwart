/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::{
    patch::MailboxPatch,
    server_set::{CreatedValue, Omitted},
    validate::MailboxChanges,
};
use crate::api::{
    acl::JmapRights,
    metadata::{MetadataAccess, MetadataPatches, MetadataTarget, MetadataWriter, PreparedMetadata},
    set::{CommitOutcome, SetAttempt, SetFailure},
};
use common::{
    MessageStoreCache, Server,
    auth::AccessToken,
    sharing::EffectiveAcl,
    storage::{index::ObjectIndexBuilder, metadata::ContainerCleanup, parent_ref::ParentRef},
};
use email::{
    cache::email::MailboxCounters,
    mailbox::{
        Mailbox,
        destroy::{MailboxDestroy, MailboxDestroyError},
        merge_subscription,
    },
};
use jmap_proto::{
    error::set::{SetError, SetErrorType},
    method::set::SetResponse,
    object::{
        JmapObject,
        mailbox::{self, MailboxProperty, MailboxValue},
    },
};
use jmap_tools::{Map, Value};
use std::{mem, sync::Arc};
use store::{
    ValueKey,
    ahash::AHashMap,
    write::{Archive, ArchiveBytes, BatchBuilder, Slot, assert::AssertValue},
};
use trc::AddContext;
use types::{
    acl::Acl, collection::Collection, field::MailboxField, id::Id, special_use::SpecialUse,
};

type MailboxFailure = SetFailure<MailboxProperty>;
pub(super) type NameClaim = (ParentRef, String);

pub(super) struct MailboxWriter<'x> {
    pub server: &'x Server,
    pub access_token: &'x AccessToken,
    pub account_id: u32,
    pub is_shared: bool,
    pub cache: Arc<MessageStoreCache>,
    pub counters: AHashMap<u32, MailboxCounters>,
    pub will_destroy: &'x [Id],
    pub created_slots: AHashMap<String, Slot>,
    pub created_levels: AHashMap<Slot, usize>,
    pub moved: AHashMap<u32, Option<u32>>,
    pub claimed_names: AHashMap<NameClaim, Option<u32>>,
    pub claimed_roles: Vec<SpecialUse>,
    pub metadata: MetadataWriter,
    pub batch: BatchBuilder,
}

pub(super) struct Current {
    pub document_id: u32,
    pub mailbox: Archive<Mailbox>,
}

struct PreparedMailbox {
    patch: MailboxPatch,
    new_level: Option<usize>,
    new_role: Option<SpecialUse>,
    name_claim: Option<NameClaim>,
}

pub(super) struct CreatedMailbox {
    pub omitted: Omitted,
    pub my_rights: CreatedValue,
    pub adjusted_name: Option<CreatedValue>,
}

pub(super) enum MailboxUpdate {
    Unchanged,
    Written { adjusted_name: Option<CreatedValue> },
}

impl MailboxWriter<'_> {
    pub async fn create(
        &mut self,
        mut object: Value<'_, MailboxProperty, MailboxValue>,
        max_mailboxes: usize,
        response: &SetResponse<mailbox::Mailbox>,
    ) -> Result<(Slot, CreatedMailbox), MailboxFailure> {
        let patches = self
            .metadata
            .extract(MetadataPatches::for_create(), &mut object)?;
        let object = object.into_object().ok_or_else(SetError::not_an_object)?;
        if self.cache.mailboxes.index.len() + self.created_slots.len() >= max_mailboxes {
            return Err(SetError::new(SetErrorType::OverQuota)
                .with_description(concat!(
                    "There are too many mailboxes, ",
                    "please delete some before adding a new one."
                ))
                .into());
        }

        let omitted = Omitted::from_create(&object);
        let PreparedMailbox {
            patch:
                MailboxPatch {
                    mut mailbox,
                    parent,
                    adjusted_name,
                    ..
                },
            new_level,
            new_role,
            name_claim,
        } = self.prepare(object, None, response).await?;
        let my_rights = if self.is_shared {
            JmapRights::rights::<mailbox::Mailbox>(
                mailbox.acls.as_slice().effective_acl(self.access_token),
            )
        } else {
            JmapRights::all_rights::<mailbox::Mailbox>()
        };
        let access = MetadataAccess {
            may_write_shared: !self.is_shared,
            may_read: !self.is_shared,
        };
        let prepared = self
            .metadata
            .prepare(self.server, patches, access, MetadataTarget::Create)
            .await??;

        let slot = self
            .batch
            .reserve_document_id(self.account_id, Collection::Mailbox);
        self.metadata
            .write_into(prepared, slot, &mut mailbox, &mut self.batch)
            .caused_by(trc::location!())?;
        self.assert_parent(parent);
        self.batch
            .create_document(slot)
            .custom(
                ObjectIndexBuilder::<(), _>::new()
                    .with_changes(mailbox)
                    .with_pending_id_opt(parent.slot()),
            )
            .caused_by(trc::location!())?;
        self.batch.commit_point();
        self.created_levels
            .extend(new_level.map(|level| (slot, level)));
        self.claimed_roles.extend(new_role);
        self.claimed_names
            .extend(name_claim.map(|name_claim| (name_claim, None)));

        Ok((
            slot,
            CreatedMailbox {
                omitted,
                my_rights,
                adjusted_name,
            },
        ))
    }

    pub async fn update(
        &mut self,
        id: Id,
        mut object: Value<'_, MailboxProperty, MailboxValue>,
        response: &SetResponse<mailbox::Mailbox>,
    ) -> Result<MailboxUpdate, MailboxFailure> {
        let patches = self
            .metadata
            .extract(MetadataPatches::for_update(), &mut object)?;
        let object = object.into_object().ok_or_else(SetError::not_an_object)?;
        let document_id = id.document_id();
        let archive = self
            .server
            .store()
            .get_value::<Archive<ArchiveBytes>>(ValueKey::archive(
                self.account_id,
                Collection::Mailbox,
                document_id,
            ))
            .await?
            .ok_or_else(SetError::not_found)?;
        let current = Current {
            document_id,
            mailbox: archive
                .into_deserialized::<Mailbox>()
                .caused_by(trc::location!())?,
        };

        let acl = self
            .is_shared
            .then(|| current.mailbox.inner.acls.effective_acl(self.access_token));
        let subscription_only = object.is_subscription_only();
        if let Some(acl) = acl {
            object.check_rights(acl, patches.is_some())?;
        }
        let access = MetadataAccess {
            may_write_shared: acl.is_none_or(|acl| acl.contains(Acl::ModifyMetadata)),
            may_read: acl.is_none_or(|acl| acl.contains(Acl::Read)),
        };
        let prepared = self
            .metadata
            .prepare(
                self.server,
                patches,
                access,
                MetadataTarget::Update { document_id },
            )
            .await??
            .filter(|prepared| !prepared.is_empty());

        if mailbox::Mailbox::is_empty_update(&object, id) {
            let Some(prepared) = prepared else {
                return Ok(MailboxUpdate::Unchanged);
            };
            self.write_metadata(prepared, &archive, document_id)?;
            self.batch.commit_point();
            return Ok(MailboxUpdate::Written {
                adjusted_name: None,
            });
        }

        let PreparedMailbox {
            patch:
                MailboxPatch {
                    mut mailbox,
                    parent,
                    adjusted_name,
                    ..
                },
            new_level,
            new_role,
            name_claim,
        } = self.prepare(object, Some(&current), response).await?;
        if subscription_only {
            let subscriber = self.access_token.account_id();
            let subscribe = mailbox.is_subscribed(subscriber);
            let has_changed = current.mailbox.inner.is_subscribed(subscriber) != subscribe;
            if !has_changed && prepared.is_none() {
                return Ok(MailboxUpdate::Unchanged);
            }
            if let Some(prepared) = prepared {
                self.write_metadata(prepared, &archive, document_id)?;
            }
            if has_changed {
                self.batch
                    .with_account_id(self.account_id)
                    .with_collection(Collection::Mailbox)
                    .with_document(document_id);
                merge_subscription(&mut self.batch, subscriber, subscribe);
            }
        } else {
            self.metadata
                .write_into(prepared, document_id, &mut mailbox, &mut self.batch)
                .caused_by(trc::location!())?;
            self.assert_parent(parent);
            self.batch
                .with_document(document_id)
                .custom(
                    ObjectIndexBuilder::new()
                        .with_changes(mailbox)
                        .with_current(current.mailbox),
                )
                .caused_by(trc::location!())?;
        }
        self.batch.commit_point();
        self.moved
            .extend(new_level.map(|_| (document_id, parent.document_id())));
        self.claimed_roles.extend(new_role);
        self.claimed_names
            .extend(name_claim.map(|name_claim| (name_claim, Some(document_id))));

        Ok(MailboxUpdate::Written { adjusted_name })
    }

    pub async fn destroy(
        &self,
        id: Id,
        remove_emails: bool,
        containers: &ContainerCleanup,
    ) -> Result<Option<u64>, MailboxFailure> {
        self.server
            .mailbox_destroy(
                self.account_id,
                id.document_id(),
                self.access_token,
                remove_emails,
                Some(containers),
            )
            .await?
            .map_err(|err| {
                match err {
                    MailboxDestroyError::CannotDestroy => SetError::forbidden().with_description(
                        "You are not allowed to delete Inbox, Junk or Trash folders.",
                    ),
                    MailboxDestroyError::Forbidden => SetError::forbidden()
                        .with_description("You are not allowed to delete this mailbox."),
                    MailboxDestroyError::HasChildren => {
                        SetError::new(SetErrorType::MailboxHasChild)
                            .with_description("Mailbox has at least one children.")
                    }
                    MailboxDestroyError::HasEmails => SetError::new(SetErrorType::MailboxHasEmail)
                        .with_description("Mailbox is not empty."),
                    MailboxDestroyError::NotFound => SetError::not_found(),
                    MailboxDestroyError::AssertionFailed => {
                        SetError::forbidden().with_description(concat!(
                            "Another process modified a message in this mailbox ",
                            "while deleting it, please try again."
                        ))
                    }
                }
                .into()
            })
    }

    async fn prepare(
        &self,
        object: Map<'_, MailboxProperty, MailboxValue>,
        current: Option<&Current>,
        response: &SetResponse<mailbox::Mailbox>,
    ) -> Result<PreparedMailbox, SetError<MailboxProperty>> {
        let patch = self.parse(object, current, response)?;
        let new_level = self.check_parent(patch.parent, current)?;
        let new_role = self.check_role(&patch, current)?;
        let name_claim = self.claim_name(&patch, current)?;
        self.check_sharing(&patch, current).await?;

        Ok(PreparedMailbox {
            patch,
            new_level,
            new_role,
            name_claim,
        })
    }

    fn assert_parent(&mut self, parent: ParentRef) {
        self.batch
            .with_account_id(self.account_id)
            .with_collection(Collection::Mailbox);
        if let Some(parent_id) = parent.document_id() {
            self.batch
                .with_document(parent_id)
                .assert_value(MailboxField::Archive, AssertValue::Some);
        }
    }

    fn write_metadata(
        &mut self,
        prepared: PreparedMetadata,
        archive: &Archive<ArchiveBytes>,
        document_id: u32,
    ) -> trc::Result<()> {
        let current = archive
            .to_unarchived::<Mailbox>()
            .caused_by(trc::location!())?;
        self.metadata
            .write_beside::<Mailbox>(prepared, &current, document_id, &mut self.batch)
            .caused_by(trc::location!())
    }

    pub async fn commit(
        &mut self,
        attempt: SetAttempt,
        is_first_write: bool,
    ) -> trc::Result<CommitOutcome> {
        let batch = mem::take(&mut self.batch);
        let is_atomic = is_first_write && !batch.has_commit_points();
        attempt
            .outcome(self.metadata.commit(self.server, batch).await, is_atomic)
            .caused_by(trc::location!())
    }
}
