/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{
    api::{
        acl::{JmapAcl, JmapRights},
        attempt::SetAttempt,
        metadata::{
            MetadataAccess, MetadataPatches, MetadataTarget, MetadataType, MetadataWriter,
            ObjectMetadata, is_empty_update,
        },
        parent_ref::{CreateResolver, ParentRef},
    },
    changes::state::JmapCacheState,
};
use common::{
    Server,
    auth::AccessToken,
    sharing::{EffectiveAcl, grants::ShareUpdate},
    storage::index::{ObjectIndexBuilder, PresenceFlags, RewritePresence},
};
use email::{
    cache::{
        MessageCacheFetch,
        email::{MailboxCounters, MessageCacheAccess},
        mailbox::MailboxCacheAccess,
    },
    mailbox::{
        Mailbox,
        destroy::{MailboxDestroy, MailboxDestroyError},
        index::FoldedName,
        merge_subscription,
        role::RoleChange,
    },
};
use jmap_proto::{
    error::set::{SetError, SetErrorType},
    method::set::{SetRequest, SetResponse},
    object::{
        AnyId,
        mailbox::{self, MailboxProperty, MailboxValue},
    },
    references::resolve::ResolveCreatedReference,
    request::{MaybeInvalid, capability::CapabilityIds},
    types::state::State,
};
use jmap_tools::{JsonPointerItem, Key, Map, Value};
use registry::schema::enums::StorageQuota;
use std::future::Future;
use store::{
    ValueKey,
    ahash::AHashMap,
    roaring::RoaringBitmap,
    write::{Archive, ArchiveBytes, BatchBuilder, Slot, assert::AssertValue},
};
use trc::AddContext;
use types::{
    acl::{Acl, AclGrant},
    collection::{Collection, SyncCollection},
    field::MailboxField,
    id::Id,
    special_use::SpecialUse,
};

const SERVER_SET_MISMATCH: &str = "Server-set property does not match the current value.";

pub struct SetContext<'x> {
    account_id: u32,
    access_token: &'x AccessToken,
    is_shared: bool,
    response: SetResponse<mailbox::Mailbox>,
    mailbox_ids: RoaringBitmap,
    will_destroy: Vec<Id>,
    counters: AHashMap<u32, MailboxCounters>,
    claimed_names: AHashMap<NameClaim, Option<u32>>,
}

type NameClaim = (ParentRef, String);

pub struct PreparedMailbox {
    builder: ObjectIndexBuilder<Archive<Mailbox>, Mailbox>,
    parent: ParentRef,
    name_claim: Option<NameClaim>,
    adjusted_name: Option<CreatedValue>,
}

#[derive(Clone, Copy)]
struct Omitted {
    parent_id: bool,
    role: bool,
    sort_order: bool,
    is_subscribed: bool,
}

type CreatedValue = Value<'static, MailboxProperty, MailboxValue>;

impl Omitted {
    fn from_create(object: &Map<'_, MailboxProperty, MailboxValue>) -> Self {
        let mut omitted = Omitted {
            parent_id: true,
            role: true,
            sort_order: true,
            is_subscribed: true,
        };
        for key in object.keys() {
            match key {
                Key::Property(MailboxProperty::ParentId) => omitted.parent_id = false,
                Key::Property(MailboxProperty::Role) => omitted.role = false,
                Key::Property(MailboxProperty::SortOrder) => omitted.sort_order = false,
                Key::Property(MailboxProperty::IsSubscribed) => omitted.is_subscribed = false,
                _ => {}
            }
        }
        omitted
    }

    fn server_set(
        self,
        my_rights: CreatedValue,
    ) -> impl Iterator<Item = (MailboxProperty, CreatedValue)> {
        [
            (MailboxProperty::TotalEmails, Value::Number(0u64.into())),
            (MailboxProperty::UnreadEmails, Value::Number(0u64.into())),
            (MailboxProperty::TotalThreads, Value::Number(0u64.into())),
            (MailboxProperty::UnreadThreads, Value::Number(0u64.into())),
            (MailboxProperty::MyRights, my_rights),
        ]
        .into_iter()
        .chain(
            [
                (self.parent_id, MailboxProperty::ParentId, Value::Null),
                (self.role, MailboxProperty::Role, Value::Null),
                (
                    self.sort_order,
                    MailboxProperty::SortOrder,
                    Value::Number(0u64.into()),
                ),
                (
                    self.is_subscribed,
                    MailboxProperty::IsSubscribed,
                    Value::Bool(false),
                ),
            ]
            .into_iter()
            .filter_map(|(is_omitted, property, value)| is_omitted.then_some((property, value))),
        )
    }
}

pub trait MailboxSet: Sync + Send {
    fn mailbox_set(
        &self,
        request: SetRequest<'_, mailbox::Mailbox>,
        access_token: &AccessToken,
        using: CapabilityIds,
    ) -> impl Future<Output = trc::Result<SetResponse<mailbox::Mailbox>>> + Send;

    fn apply_mailbox_set(
        &self,
        request: SetRequest<'_, mailbox::Mailbox>,
        access_token: &AccessToken,
        using: CapabilityIds,
        attempt: SetAttempt,
    ) -> impl Future<Output = trc::Result<SetResponse<mailbox::Mailbox>>> + Send;

    fn mailbox_set_item(
        &self,
        changes_: Map<'_, MailboxProperty, MailboxValue>,
        update: Option<(u32, Archive<Mailbox>)>,
        ctx: &SetContext,
        resolver: Option<&CreateResolver<'_>>,
    ) -> impl Future<Output = trc::Result<Result<PreparedMailbox, SetError<MailboxProperty>>>> + Send;
}

impl ResolveCreatedReference<MailboxProperty, MailboxValue> for CreateResolver<'_> {
    fn get_created_id(&self, id_ref: &str) -> Option<AnyId> {
        self.created_id(id_ref)
    }
}

impl MailboxSet for Server {
    async fn mailbox_set(
        &self,
        request: SetRequest<'_, mailbox::Mailbox>,
        access_token: &AccessToken,
        using: CapabilityIds,
    ) -> trc::Result<SetResponse<mailbox::Mailbox>> {
        let changes_names = request
            .create
            .as_ref()
            .is_some_and(|create| !create.is_empty())
            || request
                .update
                .iter()
                .flat_map(|update| update.iter())
                .any(|(_, object)| {
                    object.as_object().is_some_and(|object| {
                        object.keys().any(|key| {
                            matches!(
                                key,
                                Key::Property(MailboxProperty::Name | MailboxProperty::ParentId)
                            )
                        })
                    })
                });
        if !changes_names {
            return self
                .apply_mailbox_set(request, access_token, using, SetAttempt::Single)
                .await;
        }

        let retry = request.clone();
        match self
            .apply_mailbox_set(request, access_token, using, SetAttempt::First)
            .await
        {
            Err(err) if err.is_assertion_failure() => {
                self.apply_mailbox_set(retry, access_token, using, SetAttempt::Retry)
                    .await
            }
            result => result,
        }
    }

    #[allow(clippy::blocks_in_conditions)]
    async fn apply_mailbox_set(
        &self,
        mut request: SetRequest<'_, mailbox::Mailbox>,
        access_token: &AccessToken,
        using: CapabilityIds,
        attempt: SetAttempt,
    ) -> trc::Result<SetResponse<mailbox::Mailbox>> {
        // Prepare response
        let account_id = request.account_id.document_id();
        let on_destroy_remove_emails = request.arguments.on_destroy_remove_emails.unwrap_or(false);
        let object_metadata = ObjectMetadata::new(self, access_token, using, MetadataType::Mailbox);
        let sampled = object_metadata.viewer_change_id(self, account_id).await?;
        let cache = if attempt.reads_current() {
            self.get_current_messages(account_id).await?
        } else {
            self.get_cached_messages(account_id).await?
        };
        let shared_state = cache.get_state(true);
        let mut response = SetResponse::from_request(&request, self.core.jmap.set_max_objects)?
            .with_state(sampled.assert_state(shared_state.clone(), &request.if_in_state)?);
        let account_info = self.account(account_id).await?;
        let mut metadata_writer =
            MetadataWriter::new(object_metadata, account_id).with_owner(account_info.clone());
        metadata_writer
            .preload_updates(self, request.update.as_ref(), |document_id| {
                cache
                    .mailbox_by_id(&document_id)
                    .map(|mailbox| mailbox.metadata_kinds)
            })
            .await?;
        let will_destroy = response.collect_will_destroy(request.unwrap_destroy());
        let mut count_threads = false;
        let mut counter_ids = Vec::new();
        for (id, object) in request.update.iter().flat_map(|update| update.iter()) {
            if let (MaybeInvalid::Value(id), Value::Object(object)) = (id, object) {
                let mut has_counters = false;
                for key in object.keys() {
                    match key {
                        Key::Property(
                            MailboxProperty::TotalEmails | MailboxProperty::UnreadEmails,
                        ) => {
                            has_counters = true;
                        }
                        Key::Property(
                            MailboxProperty::TotalThreads | MailboxProperty::UnreadThreads,
                        ) => {
                            has_counters = true;
                            count_threads = true;
                        }
                        _ => {}
                    }
                }
                if has_counters {
                    counter_ids.push(id.document_id());
                }
            }
        }
        let counters = cache.mailbox_counters(counter_ids, count_threads);
        let mut ctx = SetContext {
            account_id,
            is_shared: access_token.is_shared(account_id),
            access_token,
            response,
            mailbox_ids: RoaringBitmap::from_iter(cache.mailboxes.index.keys()),
            will_destroy,
            counters,
            claimed_names: AHashMap::new(),
        };
        let mut change_id = None;

        // Process creates
        let mut batch = BatchBuilder::new();
        let mut pending_creates: AHashMap<String, Slot> = AHashMap::new();
        let mut created = Vec::new();
        'create: for (id, mut object) in request.unwrap_create() {
            let metadata_patches =
                match object_metadata.extract(MetadataPatches::for_create(), &mut object) {
                    Ok(patches) => patches,
                    Err(err) => {
                        ctx.response.not_created.append(id, err);
                        continue 'create;
                    }
                };
            let Some(object) = object.into_object() else {
                continue;
            };

            // Validate quota
            if ctx.mailbox_ids.len() + pending_creates.len() as u64
                >= self.object_quota(account_info.object_quotas(), StorageQuota::MaxMailboxes)
                    as u64
            {
                ctx.response.not_created.append(
                    id,
                    SetError::new(SetErrorType::OverQuota).with_description(concat!(
                        "There are too many mailboxes, ",
                        "please delete some before adding a new one."
                    )),
                );
                continue 'create;
            }

            let omitted = Omitted::from_create(&object);
            match self
                .mailbox_set_item(
                    object,
                    None,
                    &ctx,
                    Some(&CreateResolver::new(&pending_creates)),
                )
                .await?
            {
                Ok(PreparedMailbox {
                    mut builder,
                    parent,
                    name_claim,
                    adjusted_name,
                }) => {
                    let my_rights = if ctx.is_shared {
                        JmapRights::rights::<mailbox::Mailbox>(
                            builder
                                .changes()
                                .map(|mailbox| {
                                    mailbox.acls.as_slice().effective_acl(ctx.access_token)
                                })
                                .unwrap_or_default(),
                        )
                    } else {
                        JmapRights::all_rights::<mailbox::Mailbox>()
                    };
                    let metadata_writes = if let Some(metadata_patches) = metadata_patches {
                        let access = if ctx.is_shared {
                            MetadataAccess {
                                may_write_shared: false,
                                may_read: false,
                            }
                        } else {
                            MetadataAccess::FULL
                        };
                        match metadata_writer
                            .prepare_for(self, metadata_patches, access, MetadataTarget::Create)
                            .await?
                        {
                            Ok(prepared) => {
                                if let Some((kinds, mailbox)) =
                                    prepared.shared_kinds().zip(builder.changes_mut())
                                {
                                    mailbox.set_metadata_kinds(kinds);
                                }
                                Some(prepared)
                            }
                            Err(err) => {
                                ctx.response.not_created.append(id, err);
                                continue 'create;
                            }
                        }
                    } else {
                        None
                    };

                    batch
                        .with_account_id(account_id)
                        .with_collection(Collection::Mailbox);

                    if let Some(parent_document_id) = parent.document_id() {
                        batch
                            .with_document(parent_document_id)
                            .assert_value(MailboxField::Archive, AssertValue::Some);
                    }

                    let slot = batch.reserve_document_id(account_id, Collection::Mailbox);
                    batch
                        .create_document(slot)
                        .custom(builder.with_pending_id_opt(parent.slot()))
                        .caused_by(trc::location!())?;
                    if let Some(prepared) = metadata_writes {
                        metadata_writer
                            .write(prepared, slot, &mut batch)
                            .caused_by(trc::location!())?;
                    }
                    batch.commit_point();

                    pending_creates.insert(id.clone(), slot);
                    if let Some(name_claim) = name_claim {
                        ctx.claimed_names.insert(name_claim, None);
                    }
                    created.push((id, slot, omitted, my_rights, adjusted_name));
                }
                Err(err) => {
                    ctx.response.not_created.append(id, err);
                    continue 'create;
                }
            }
        }

        let assigned_ids = if batch.is_empty() {
            None
        } else {
            let atomic = !batch.has_commit_points();
            match metadata_writer.commit(self, batch).await {
                Ok(assigned_ids) => Some(assigned_ids),
                Err(err) if attempt.propagates(&err, atomic) => return Err(err),
                Err(err) if err.is_assertion_failure() => {
                    for (id, ..) in created.drain(..) {
                        ctx.response.not_created.append(
                            id,
                            SetError::forbidden().with_description(
                                "Another process modified this mailbox, please try again.",
                            ),
                        );
                    }
                    None
                }
                Err(err) => return Err(err.caused_by(trc::location!())),
            }
        };
        if let Some(assigned_ids) = assigned_ids {
            change_id = assigned_ids
                .last_change_id(account_id, SyncCollection::Email)
                .into();

            for (id, slot, omitted, my_rights, adjusted_name) in created {
                let document_id = assigned_ids.slot(slot);
                ctx.mailbox_ids.insert(document_id);
                ctx.response.created_with_properties(
                    id,
                    document_id,
                    omitted
                        .server_set(my_rights)
                        .chain(adjusted_name.map(|name| (MailboxProperty::Name, name))),
                );
            }
        }

        ctx.claimed_names.clear();

        // Process updates
        let mut will_update = Vec::with_capacity(request.update.as_ref().map_or(0, |u| u.len()));
        let mut batch = BatchBuilder::new();
        'update: for (id, mut object) in request.unwrap_update() {
            let id = match id {
                MaybeInvalid::Value(id) => id,
                invalid => {
                    ctx.response
                        .not_updated
                        .append(invalid, SetError::not_found());
                    continue 'update;
                }
            };
            // Make sure id won't be destroyed
            if ctx.will_destroy.contains(&id) {
                ctx.response
                    .not_updated
                    .append(id, SetError::will_destroy());
                continue 'update;
            }
            let metadata_patches =
                match object_metadata.extract(MetadataPatches::for_update(), &mut object) {
                    Ok(patches) => patches,
                    Err(err) => {
                        ctx.response.not_updated.append(id, err);
                        continue 'update;
                    }
                };
            let Some(object) = object.into_object() else {
                continue 'update;
            };

            // Obtain mailbox
            let document_id = id.document_id();
            if let Some(mailbox_archive) = self
                .store()
                .get_value::<Archive<ArchiveBytes>>(ValueKey::archive(
                    account_id,
                    Collection::Mailbox,
                    document_id,
                ))
                .await?
            {
                // Validate ACL
                let mailbox = mailbox_archive
                    .into_deserialized::<email::mailbox::Mailbox>()
                    .caused_by(trc::location!())?;
                let subscription_only = object.keys().all(|key| {
                    matches!(
                        key,
                        Key::Property(
                            MailboxProperty::IsSubscribed
                                | MailboxProperty::Id
                                | MailboxProperty::MyRights
                                | MailboxProperty::TotalEmails
                                | MailboxProperty::UnreadEmails
                                | MailboxProperty::TotalThreads
                                | MailboxProperty::UnreadThreads
                        )
                    )
                });
                let acl = ctx
                    .is_shared
                    .then(|| mailbox.inner.acls.effective_acl(access_token));
                if let Some(acl) = acl {
                    if metadata_patches.is_some() && !acl.contains(Acl::Read) {
                        ctx.response.not_updated.append(id, SetError::not_found());
                        continue 'update;
                    } else if subscription_only {
                        if !acl.contains(Acl::Read) {
                            ctx.response.not_updated.append(
                                id,
                                SetError::forbidden().with_description(
                                    "You are not allowed to access this mailbox.",
                                ),
                            );
                            continue 'update;
                        }
                    } else if !acl.contains(Acl::Modify) {
                        ctx.response.not_updated.append(
                            id,
                            SetError::forbidden()
                                .with_description("You are not allowed to modify this mailbox."),
                        );
                        continue 'update;
                    } else if !acl.contains(Acl::Share)
                        && object.keys().any(|key| match key {
                            Key::Property(MailboxProperty::ShareWith) => true,
                            Key::Property(MailboxProperty::Pointer(pointer)) => matches!(
                                pointer.first(),
                                Some(JsonPointerItem::Key(Key::Property(
                                    MailboxProperty::ShareWith
                                )))
                            ),
                            _ => false,
                        })
                    {
                        ctx.response.not_updated.append(
                            id,
                            SetError::forbidden().with_description(
                                "You are not allowed to change the permissions of this mailbox.",
                            ),
                        );
                        continue 'update;
                    }
                }

                let metadata_writes = if let Some(metadata_patches) = metadata_patches {
                    let access = MetadataAccess {
                        may_write_shared: acl.is_none_or(|acl| acl.contains(Acl::ModifyMetadata)),
                        may_read: acl.is_none_or(|acl| acl.contains(Acl::Read)),
                    };
                    match metadata_writer
                        .prepare_for(
                            self,
                            metadata_patches,
                            access,
                            MetadataTarget::Update { document_id },
                        )
                        .await?
                    {
                        Ok(prepared) => (!prepared.is_empty()).then_some(prepared),
                        Err(err) => {
                            ctx.response.not_updated.append(id, err);
                            continue 'update;
                        }
                    }
                } else {
                    None
                };

                if is_empty_update::<mailbox::Mailbox>(&object, id) {
                    match metadata_writes {
                        Some(prepared) => {
                            if let Some(presence) = metadata_writer
                                .write(prepared, document_id, &mut batch)
                                .caused_by(trc::location!())?
                            {
                                Mailbox::rewrite_presence(
                                    &mailbox_archive
                                        .to_unarchived::<Mailbox>()
                                        .caused_by(trc::location!())?,
                                    presence.after,
                                    account_id,
                                    document_id,
                                    &mut batch,
                                )
                                .caused_by(trc::location!())?;
                            }
                            batch.commit_point();
                            will_update.push((id, None));
                        }
                        None => {
                            ctx.response.updated.append(id, None);
                        }
                    }
                    continue 'update;
                }

                match self
                    .mailbox_set_item(object, (document_id, mailbox).into(), &ctx, None)
                    .await?
                {
                    Ok(PreparedMailbox {
                        mut builder,
                        parent,
                        name_claim,
                        adjusted_name,
                    }) => {
                        batch
                            .with_account_id(account_id)
                            .with_collection(Collection::Mailbox);

                        if subscription_only {
                            let subscriber = access_token.account_id();
                            let subscribe = builder.changes().unwrap().is_subscribed(subscriber);
                            let subscription_changed = builder.current().is_some_and(|current| {
                                current.inner.is_subscribed(subscriber) != subscribe
                            });

                            if !subscription_changed && metadata_writes.is_none() {
                                ctx.response.updated.append(id, None);
                                continue 'update;
                            }

                            if let Some(prepared) = metadata_writes
                                && let Some(presence) = metadata_writer
                                    .write(prepared, document_id, &mut batch)
                                    .caused_by(trc::location!())?
                            {
                                Mailbox::rewrite_presence(
                                    &mailbox_archive
                                        .to_unarchived::<Mailbox>()
                                        .caused_by(trc::location!())?,
                                    presence.after,
                                    account_id,
                                    document_id,
                                    &mut batch,
                                )
                                .caused_by(trc::location!())?;
                            }
                            if subscription_changed {
                                batch
                                    .with_account_id(account_id)
                                    .with_collection(Collection::Mailbox)
                                    .with_document(document_id);
                                merge_subscription(&mut batch, subscriber, subscribe);
                            }
                            batch.commit_point();
                        } else {
                            if let Some(kinds) = metadata_writes
                                .as_ref()
                                .and_then(|prepared| prepared.shared_kinds())
                                && let Some(mailbox) = builder.changes_mut()
                            {
                                mailbox.set_metadata_kinds(kinds);
                            }
                            if let Some(parent_document_id) = parent.document_id() {
                                batch
                                    .with_document(parent_document_id)
                                    .assert_value(MailboxField::Archive, AssertValue::Some);
                            }

                            batch
                                .with_document(document_id)
                                .custom(builder)
                                .caused_by(trc::location!())?;
                            if let Some(prepared) = metadata_writes {
                                metadata_writer
                                    .write(prepared, document_id, &mut batch)
                                    .caused_by(trc::location!())?;
                            }
                            batch.commit_point();
                        }
                        if let Some(name_claim) = name_claim {
                            ctx.claimed_names.insert(name_claim, Some(document_id));
                        }
                        will_update.push((id, adjusted_name));
                    }
                    Err(err) => {
                        ctx.response.not_updated.append(id, err);
                        continue 'update;
                    }
                }
            } else {
                ctx.response.not_updated.append(id, SetError::not_found());
            }
        }

        if !batch.is_empty() {
            let atomic = change_id.is_none() && !batch.has_commit_points();
            match metadata_writer.commit(self, batch).await {
                Ok(assigned_ids) => {
                    change_id =
                        Some(assigned_ids.last_change_id(account_id, SyncCollection::Email));
                    for (id, adjusted_name) in will_update {
                        ctx.response.updated.append(
                            id,
                            adjusted_name.map(|name| {
                                Value::Object(Map::from(vec![(
                                    Key::Property(MailboxProperty::Name),
                                    name,
                                )]))
                            }),
                        );
                    }
                }
                Err(err) if attempt.propagates(&err, atomic) => return Err(err),
                Err(err) if err.is_assertion_failure() => {
                    for (id, _) in will_update {
                        ctx.response.not_updated.append(
                            id,
                            SetError::forbidden().with_description(
                                "Another process modified this mailbox, please try again.",
                            ),
                        );
                    }
                }
                Err(err) => {
                    return Err(err.caused_by(trc::location!()));
                }
            }
        }

        // Process deletions
        let destroy_containers = self
            .preload_container_cleanup(
                access_token.changed_by(),
                account_id,
                Collection::Mailbox,
                &ctx.will_destroy
                    .iter()
                    .map(|id| id.document_id())
                    .filter(|document_id| {
                        cache
                            .mailbox_by_id(document_id)
                            .is_some_and(|mailbox| !mailbox.metadata_kinds.is_empty())
                    })
                    .collect(),
            )
            .await
            .caused_by(trc::location!())?;
        for id in ctx.will_destroy {
            match self
                .mailbox_destroy(
                    account_id,
                    id.document_id(),
                    ctx.access_token,
                    on_destroy_remove_emails,
                    Some(&destroy_containers),
                )
                .await?
            {
                Ok(change_id_) => {
                    if change_id_.is_some() {
                        change_id = change_id_;
                    }
                    ctx.response.destroyed.push(id);
                }
                Err(err) => {
                    ctx.response.not_destroyed.append(
                        id,
                        match err {
                            MailboxDestroyError::CannotDestroy => SetError::forbidden()
                                .with_description(
                                    "You are not allowed to delete Inbox, Junk or Trash folders.",
                                ),
                            MailboxDestroyError::Forbidden => SetError::forbidden()
                                .with_description("You are not allowed to delete this mailbox."),
                            MailboxDestroyError::HasChildren => {
                                SetError::new(SetErrorType::MailboxHasChild)
                                    .with_description("Mailbox has at least one children.")
                            }
                            MailboxDestroyError::HasEmails => {
                                SetError::new(SetErrorType::MailboxHasEmail)
                                    .with_description("Mailbox is not empty.")
                            }
                            MailboxDestroyError::NotFound => SetError::not_found(),
                            MailboxDestroyError::AssertionFailed => SetError::forbidden()
                                .with_description(concat!(
                                    "Another process modified a message in this mailbox ",
                                    "while deleting it, please try again."
                                )),
                        },
                    );
                }
            }
        }

        // Write changes
        if change_id.is_some() {
            ctx.response.new_state = object_metadata
                .viewer_change_id(self, account_id)
                .await?
                .state(change_id.map_or(shared_state, State::Exact))
                .into();
        }

        Ok(ctx.response)
    }

    #[allow(clippy::blocks_in_conditions)]
    async fn mailbox_set_item(
        &self,
        changes_: Map<'_, MailboxProperty, MailboxValue>,
        update: Option<(u32, Archive<Mailbox>)>,
        ctx: &SetContext<'_>,
        resolver: Option<&CreateResolver<'_>>,
    ) -> trc::Result<Result<PreparedMailbox, SetError<MailboxProperty>>> {
        // Parse properties
        let mut changes = update
            .as_ref()
            .map(|(_, obj)| obj.inner.clone())
            .unwrap_or_else(|| Mailbox::new(String::new()));
        let mut parent = ParentRef::from_stored(changes.parent_id);
        let mut has_acl_changes = false;
        let mut adjusted_name = None;
        for (property, mut value) in changes_.into_vec() {
            if let Err(err) = match resolver {
                Some(resolver) => resolver.resolve_self_references(&mut value, 0, false),
                None => ctx.response.resolve_self_references(&mut value, 0, false),
            } {
                return Ok(Err(err));
            };
            match (&property, value) {
                (Key::Property(MailboxProperty::Name), Value::Str(value)) => {
                    let name = value.trim();
                    let result = if name.is_empty() {
                        Err("Mailbox name cannot be empty.")
                    } else {
                        self.core
                            .email
                            .validate_mailbox_name(name)
                            .map_err(|err| err.description())
                    };
                    match result {
                        Ok(()) => {
                            if name.len() != value.len() {
                                adjusted_name = Some(Value::Str(name.to_string().into()));
                            }
                            changes.name = name.into();
                        }
                        Err(description) => {
                            return Ok(Err(SetError::invalid_properties()
                                .with_property(MailboxProperty::Name)
                                .with_description(description)));
                        }
                    }
                }
                (
                    Key::Property(MailboxProperty::ParentId),
                    Value::Element(MailboxValue::Id(value)),
                ) => {
                    let Some(parent_ref) = ParentRef::from_client_id(value, resolver) else {
                        return Ok(Err(SetError::invalid_properties()
                            .with_description("Parent ID does not exist.")));
                    };
                    if let Some(parent_id) = parent_ref.document_id() {
                        if ctx.will_destroy.contains(&value) {
                            return Ok(Err(SetError::will_destroy()
                                .with_description("Parent ID will be destroyed.")));
                        } else if !ctx.mailbox_ids.contains(parent_id) {
                            return Ok(Err(SetError::invalid_properties()
                                .with_description("Parent ID does not exist.")));
                        }
                    }
                    parent = parent_ref;
                }
                (Key::Property(MailboxProperty::ParentId), Value::Null) => {
                    parent = ParentRef::ROOT;
                }
                (Key::Property(MailboxProperty::IsSubscribed), Value::Bool(subscribe)) => {
                    let account_id = ctx
                        .access_token
                        .personal_id(ctx.account_id, Collection::Mailbox);
                    if subscribe {
                        if !changes.subscribers.contains(&account_id) {
                            changes.subscribers.push(account_id);
                        }
                    } else {
                        changes.subscribers.retain(|id| *id != account_id);
                    }
                }
                (
                    Key::Property(MailboxProperty::Role),
                    Value::Element(MailboxValue::Role(role)),
                ) => {
                    changes.set_role(role);
                }
                (Key::Property(MailboxProperty::Role), Value::Null) => {
                    changes.set_role(SpecialUse::None);
                }
                (Key::Property(MailboxProperty::SortOrder), Value::Number(value))
                    if let Some(sort_order) = value
                        .as_u64()
                        .and_then(|sort_order| u32::try_from(sort_order).ok())
                        .filter(|sort_order| *sort_order < 1 << 31) =>
                {
                    changes.sort_order = Some(sort_order);
                }
                (Key::Property(MailboxProperty::ShareWith), value) => {
                    match JmapRights::acl_set::<mailbox::Mailbox>(value) {
                        Ok(acls) => {
                            has_acl_changes = true;
                            changes.acls = acls;
                            continue;
                        }
                        Err(err) => {
                            return Ok(Err(err));
                        }
                    }
                }
                (Key::Property(MailboxProperty::Pointer(pointer)), value)
                    if matches!(
                        pointer.first(),
                        Some(JsonPointerItem::Key(Key::Property(
                            MailboxProperty::ShareWith
                        )))
                    ) =>
                {
                    let mut pointer = pointer.iter();
                    pointer.next();

                    match JmapRights::acl_patch::<mailbox::Mailbox>(changes.acls, pointer, value) {
                        Ok(acls) => {
                            has_acl_changes = true;
                            changes.acls = acls;
                            continue;
                        }
                        Err(err) => {
                            return Ok(Err(err));
                        }
                    }
                }

                (Key::Property(MailboxProperty::Id), value) => {
                    if update
                        .as_ref()
                        .map(|(document_id, _)| Id::from(*document_id))
                        .is_none_or(|expected| !crate::matches_id(&value, expected))
                    {
                        return Ok(Err(SetError::invalid_properties()
                            .with_property(MailboxProperty::Id)
                            .with_description("The id property is immutable.".to_string())));
                    }
                }
                (Key::Property(MailboxProperty::MyRights), value)
                    if let Some((_, current)) = &update =>
                {
                    let rights = if ctx.is_shared {
                        JmapRights::rights::<mailbox::Mailbox>(
                            current.inner.acls.effective_acl(ctx.access_token),
                        )
                    } else {
                        JmapRights::all_rights::<mailbox::Mailbox>()
                    };
                    let is_current = match (&value, &rights) {
                        (Value::Object(requested), Value::Object(rights)) => {
                            requested.len() == rights.len()
                                && requested
                                    .iter()
                                    .all(|(right, value)| rights.get(right) == Some(value))
                        }
                        _ => false,
                    };
                    if !is_current {
                        return Ok(Err(SetError::invalid_properties()
                            .with_property(MailboxProperty::MyRights)
                            .with_description(SERVER_SET_MISMATCH)));
                    }
                }
                (
                    Key::Property(
                        counter @ (MailboxProperty::TotalEmails
                        | MailboxProperty::UnreadEmails
                        | MailboxProperty::TotalThreads
                        | MailboxProperty::UnreadThreads),
                    ),
                    Value::Number(value),
                ) if let Some((document_id, _)) = &update => {
                    let counters = ctx.counters.get(document_id);
                    let current = match counter {
                        MailboxProperty::TotalEmails => counters.map_or(0, |c| c.total),
                        MailboxProperty::UnreadEmails => counters.map_or(0, |c| c.unread),
                        MailboxProperty::TotalThreads => counters.map_or(0, |c| c.threads.len()),
                        _ => counters.map_or(0, |c| c.unread_threads.len()),
                    };
                    if value.as_u64() != u64::try_from(current).ok() {
                        return Ok(Err(SetError::invalid_properties()
                            .with_property(counter.clone())
                            .with_description(SERVER_SET_MISMATCH)));
                    }
                }
                _ => {
                    return Ok(Err(SetError::invalid_properties()
                        .with_property(property.into_owned())
                        .with_description("Invalid property or value.".to_string())));
                }
            }
        }

        changes.parent_id = parent.as_stored();
        let cached_mailboxes = self.get_cached_messages(ctx.account_id).await?;

        // Validate depth and circular parent-child relationship. A parent created within
        // this request has no ancestors in storage yet, so there is nothing to walk.
        if !parent.is_pending()
            && update
                .as_ref()
                .is_none_or(|(_, m)| m.inner.parent_id != changes.parent_id)
        {
            let mut mailbox_parent_id = changes.parent_id;
            let current_mailbox_id = update
                .as_ref()
                .map_or(u32::MAX, |(mailbox_id, _)| *mailbox_id + 1);
            let mut success = false;
            for depth in 0..self.core.email.mailbox_max_depth {
                if mailbox_parent_id == current_mailbox_id {
                    return Ok(Err(SetError::invalid_properties()
                        .with_property(MailboxProperty::ParentId)
                        .with_description("Mailbox cannot be a parent of itself.")));
                } else if mailbox_parent_id == 0 {
                    if depth == 0 && ctx.is_shared {
                        return Ok(Err(SetError::forbidden()
                            .with_description("You are not allowed to create root folders.")));
                    }
                    success = true;
                    break;
                }
                let parent_document_id = mailbox_parent_id - 1;

                if let Some(mailbox) = cached_mailboxes.mailbox_by_id(&parent_document_id) {
                    if depth == 0
                        && ctx.is_shared
                        && !mailbox
                            .acls
                            .as_slice()
                            .effective_acl(ctx.access_token)
                            .contains(Acl::CreateChild)
                    {
                        return Ok(Err(SetError::forbidden().with_description(
                            "You are not allowed to create sub mailboxes under this mailbox.",
                        )));
                    }

                    mailbox_parent_id = mailbox.parent_id().map_or(0, |parent_id| parent_id + 1);
                } else if ctx.mailbox_ids.contains(parent_document_id) {
                    // Parent mailbox is probably created within the same request
                    success = true;
                    break;
                } else {
                    return Ok(Err(SetError::invalid_properties()
                        .with_property(MailboxProperty::ParentId)
                        .with_description("Mailbox parent does not exist.")));
                }
            }

            if !success {
                return Ok(Err(SetError::invalid_properties()
                    .with_property(MailboxProperty::ParentId)
                    .with_description(
                        "Mailbox parent-child relationship is too deep.",
                    )));
            }
        }

        let role_change = match &update {
            Some((document_id, current)) => RoleChange::Update {
                document_id: *document_id,
                current: current.inner.role(),
                role: changes.role(),
            },
            None => RoleChange::Create {
                role: changes.role(),
            },
        };
        if let Err(err) = role_change.validate(&cached_mailboxes) {
            return Ok(Err(SetError::invalid_properties()
                .with_property(MailboxProperty::Role)
                .with_description(err.to_string())));
        }

        // Verify that the mailbox name is unique.
        let mut name_claim = None;
        if !changes.name.is_empty() {
            if update.as_ref().is_none_or(|(_, m)| {
                m.inner.name != changes.name || m.inner.parent_id != changes.parent_id
            }) {
                let lower_name = FoldedName::new(&changes.name);
                let current_id = update.as_ref().map(|(document_id, _)| *document_id);
                if let Some(parent_cache_id) = parent.cache_id()
                    && let Some(existing) = cached_mailboxes.mailboxes.items.iter().find(|m| {
                        Some(m.document_id) != current_id
                            && m.parent_id() == parent_cache_id
                            && lower_name.matches(&m.name)
                    })
                {
                    return Ok(Err(SetError::already_exists()
                        .with_existing_id(Id::from(existing.document_id))
                        .with_description(format!(
                            "A mailbox with name '{}' already exists.",
                            changes.name
                        ))));
                }
                let claim = (parent, lower_name.into_string());
                if let Some(holder) = ctx.claimed_names.get(&claim) {
                    let err = match holder {
                        Some(document_id) => {
                            SetError::already_exists().with_existing_id(Id::from(*document_id))
                        }
                        None => SetError::invalid_properties().with_property(MailboxProperty::Name),
                    };
                    return Ok(Err(err.with_description(format!(
                        "A mailbox with name '{}' already exists.",
                        changes.name
                    ))));
                }
                name_claim = Some(claim);
            }
        } else {
            return Ok(Err(SetError::invalid_properties()
                .with_property(MailboxProperty::Name)
                .with_description("Mailbox name cannot be empty.")));
        }

        // Validate ACLs
        let current = update.map(|(_, current)| current);
        if has_acl_changes && !changes.acls.is_empty() {
            let current_acls = current
                .as_ref()
                .map_or(&[] as &[AclGrant], |current| current.inner.acls.as_slice());
            let actor = ctx.is_shared.then(|| {
                if current.is_some() {
                    current_acls.effective_acl(ctx.access_token)
                } else {
                    parent
                        .document_id()
                        .and_then(|parent_id| cached_mailboxes.mailbox_by_id(&parent_id))
                        .map(|parent| parent.acls.as_slice().effective_acl(ctx.access_token))
                        .unwrap_or_default()
                }
            });
            if let Err(err) = JmapRights::validate_shares::<mailbox::Mailbox, _>(
                ShareUpdate {
                    collection: Collection::Mailbox,
                    owner_id: ctx.account_id,
                    actor,
                    current: current_acls,
                    max_shares: self.core.groupware.max_shares_per_item,
                },
                &changes.acls,
            ) {
                return Ok(Err(err));
            }
            if let Err(err) = self
                .acl_validate(
                    ctx.access_token,
                    ctx.account_id,
                    &changes.acls,
                    current_acls,
                )
                .await
            {
                return Ok(Err(err.into()));
            }
        }

        // Validate
        Ok(Ok(PreparedMailbox {
            builder: ObjectIndexBuilder::new()
                .with_changes(changes)
                .with_current_opt(current),
            parent,
            name_claim,
            adjusted_name,
        }))
    }
}
