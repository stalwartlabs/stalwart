/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use self::{
    server_set::MailboxSetRequest,
    writer::{CreatedMailbox, MailboxUpdate, MailboxWriter},
};
use crate::{
    api::{
        metadata::{MetadataType, MetadataWriter, ObjectMetadata},
        set::{CommitOutcome, PendingCreates, RecordOutcome, SetAttempt},
    },
    changes::state::JmapCacheState,
};
use common::{Server, auth::AccessToken};
use email::cache::{MessageCacheFetch, email::MessageCacheAccess, mailbox::MailboxCacheAccess};
use jmap_proto::{
    error::set::SetError,
    method::set::{SetRequest, SetResponse},
    object::mailbox::{self, MailboxProperty},
    request::capability::CapabilityIds,
    types::state::State,
};
use jmap_tools::{Map, Value};
use registry::schema::enums::StorageQuota;
use std::future::Future;
use store::{ahash::AHashMap, write::BatchBuilder};
use trc::AddContext;
use types::collection::{Collection, SyncCollection};

mod patch;
mod server_set;
mod validate;
mod writer;

const CONFLICT: &str = "Another process modified this mailbox, please try again.";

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
}

impl MailboxSet for Server {
    async fn mailbox_set(
        &self,
        request: SetRequest<'_, mailbox::Mailbox>,
        access_token: &AccessToken,
        using: CapabilityIds,
    ) -> trc::Result<SetResponse<mailbox::Mailbox>> {
        SetAttempt::run(request.changes_names(), request, |request, attempt| {
            self.apply_mailbox_set(request, access_token, using, attempt)
        })
        .await
    }

    async fn apply_mailbox_set(
        &self,
        mut request: SetRequest<'_, mailbox::Mailbox>,
        access_token: &AccessToken,
        using: CapabilityIds,
        attempt: SetAttempt,
    ) -> trc::Result<SetResponse<mailbox::Mailbox>> {
        let account_id = request.account_id.document_id();
        let object_metadata = ObjectMetadata::new(self, access_token, using, MetadataType::Mailbox);
        let sampled = object_metadata.viewer_change_id(self, account_id).await?;
        let cache = if attempt.reads_current() {
            self.get_current_messages(account_id).await?
        } else {
            self.get_cached_messages(account_id).await?
        };
        let mut response = SetResponse::from_request(&request, self.core.jmap.set_max_objects)?
            .with_state(sampled.assert_state(cache.get_state(true), &request.if_in_state)?);
        let account = self.account(account_id).await?;
        let max_mailboxes =
            self.object_quota(account.object_quotas(), StorageQuota::MaxMailboxes) as usize;
        let mut metadata = MetadataWriter::new(object_metadata, account_id).with_owner(account);
        metadata
            .preload_updates(self, request.update.as_ref(), |document_id| {
                cache
                    .mailbox_by_id(&document_id)
                    .map(|mailbox| mailbox.metadata_kinds)
            })
            .await?;
        let will_destroy = response.collect_will_destroy(request.unwrap_destroy());
        let counters = request.requested_counters();
        let mut writer = MailboxWriter {
            server: self,
            access_token,
            account_id,
            is_shared: access_token.is_shared(account_id),
            counters: cache.mailbox_counters(counters.mailbox_ids, counters.threads),
            cache,
            will_destroy: &will_destroy,
            created_slots: AHashMap::new(),
            created_levels: AHashMap::new(),
            moved: AHashMap::new(),
            claimed_names: AHashMap::new(),
            claimed_roles: Vec::new(),
            metadata,
            batch: BatchBuilder::new(),
        };
        let mut change_id = None;

        let mut created = PendingCreates::new();
        for (id, object) in request.unwrap_create() {
            let result = writer.create(object, max_mailboxes, &response).await;
            if let Some((id, (slot, mailbox))) = response.record_create(id, result)? {
                writer.created_slots.insert(id.clone(), slot);
                created.push(id, slot, mailbox);
            }
        }
        if !writer.batch.is_empty() {
            let outcome = writer.commit(attempt, true).await?;
            if let Some(assigned_ids) = created.settle(&mut response, outcome, CONFLICT) {
                change_id = Some(assigned_ids.last_change_id(account_id, SyncCollection::Email));
                for create in created {
                    let CreatedMailbox {
                        omitted,
                        my_rights,
                        adjusted_name,
                    } = create.values;
                    response.created_with_properties(
                        create.id,
                        assigned_ids.slot(create.slot),
                        omitted
                            .server_set(my_rights)
                            .chain(adjusted_name.map(|name| (MailboxProperty::Name, name))),
                    );
                }
            }
            if request.has_updates() {
                writer.cache = self.get_cached_messages(account_id).await?;
            }
        }
        writer.claimed_names.clear();
        writer.claimed_roles.clear();

        let mut written = Vec::with_capacity(request.update.as_ref().map_or(0, |u| u.len()));
        for (id, object) in request.unwrap_update() {
            let Some(id) = response.accept_update(id, &will_destroy) else {
                continue;
            };
            match writer.update(id, object, &response).await {
                Ok(MailboxUpdate::Written { adjusted_name }) => written.push((id, adjusted_name)),
                Ok(MailboxUpdate::Unchanged) => response.updated.append(id, None),
                Err(err) => response.record_update(id, Err(err))?,
            }
        }
        if !writer.batch.is_empty() {
            match writer.commit(attempt, change_id.is_none()).await? {
                CommitOutcome::Written(assigned_ids) => {
                    change_id =
                        Some(assigned_ids.last_change_id(account_id, SyncCollection::Email));
                    for (id, adjusted_name) in written {
                        response.updated.append(
                            id,
                            adjusted_name.map(|name| {
                                Value::Object(
                                    Map::with_capacity(1)
                                        .with_key_value(MailboxProperty::Name, name),
                                )
                            }),
                        );
                    }
                }
                CommitOutcome::Conflict => {
                    for (id, _) in written {
                        response
                            .not_updated
                            .append(id, SetError::forbidden().with_description(CONFLICT));
                    }
                }
            }
        }

        let containers = self
            .preload_container_cleanup(
                access_token.changed_by(),
                account_id,
                Collection::Mailbox,
                &will_destroy
                    .iter()
                    .map(|id| id.document_id())
                    .filter(|document_id| {
                        writer
                            .cache
                            .mailbox_by_id(document_id)
                            .is_some_and(|mailbox| !mailbox.metadata_kinds.is_empty())
                    })
                    .collect(),
            )
            .await
            .caused_by(trc::location!())?;
        let remove_emails = request.arguments.on_destroy_remove_emails.unwrap_or(false);
        for &id in &will_destroy {
            let result = writer
                .destroy(id, remove_emails, &containers)
                .await
                .map(|destroyed| change_id = destroyed.or(change_id));
            response.record_destroy(id, result)?;
        }

        if let Some(change_id) = change_id {
            response.new_state = object_metadata
                .viewer_change_id(self, account_id)
                .await?
                .state(State::Exact(change_id))
                .into();
        }

        Ok(response)
    }
}
