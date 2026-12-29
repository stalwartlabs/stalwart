/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::{
    ingest::{EmailIngestAccount, IntoEmailValue},
    placement::{MailboxAccess, Placement},
};
use crate::{
    api::{
        copy::CopyContext,
        metadata::{
            MetadataAccess, MetadataPatches, MetadataPreload, MetadataType, MetadataWriter,
            NewMetadata, ObjectMetadata,
        },
        set::{PartialFailure, SetFailure},
    },
    changes::state::JmapCacheState,
};
use common::{
    MessageStoreCache, Server,
    auth::{AccessToken, AccountCache},
    sharing::EffectiveAcl,
};
use email::{
    cache::{
        MessageCacheFetch,
        email::{MessageAccess, MessageCacheAccess},
        mailbox::MailboxCacheAccess,
    },
    mailbox::JUNK_ID,
    message::{
        copy::{CopyMessageError, CopySources, EmailCopy},
        ingest::{EmailIngest, IngestedEmail, SpamSample, SpamSamples},
    },
};
use http_proto::HttpSessionData;
use jmap_proto::{
    error::set::SetError,
    method::copy::{CopyRequest, CopyResponse, CopySourceId},
    object::email::{Email, EmailProperty, EmailValue},
    request::{
        Call, RequestMethod, SetRequestMethod, capability::CapabilityIds, method::MethodObject,
    },
};
use jmap_tools::{Key, Value};
use std::{future::Future, mem, sync::Arc};
use store::write::BatchBuilder;
use trc::AddContext;
use types::{acl::Acl, id::Id};
use utils::map::vec_map::VecMap;

// SPDX-SnippetBegin
// SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
// SPDX-License-Identifier: LicenseRef-SEL
#[cfg(feature = "enterprise")]
use common::storage::quota::DiskQuotaBudget;
// SPDX-SnippetEnd

type CopyFailure = SetFailure<EmailProperty>;

struct EmailCopier<'x> {
    server: &'x Server,
    access_token: &'x AccessToken,
    account: Arc<AccountCache>,
    is_shared: bool,
    cache: Arc<MessageStoreCache>,
    can_add: MessageAccess,
    from_cache: Arc<MessageStoreCache>,
    from_access: MessageAccess,
    sources: CopySources,
    metadata: MetadataWriter,
    // SPDX-SnippetBegin
    // SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
    // SPDX-License-Identifier: LicenseRef-SEL
    #[cfg(feature = "enterprise")]
    tenant_budget: DiskQuotaBudget,
    // SPDX-SnippetEnd
    session_id: u64,
    spam_samples: SpamSamples,
    last_change_id: Option<u64>,
}

pub trait JmapEmailCopy: Sync + Send {
    fn email_copy<'x>(
        &self,
        request: CopyRequest<'x, Email>,
        access_token: &AccessToken,
        next_call: &mut Option<Call<RequestMethod<'x>>>,
        session: &HttpSessionData,
        using: CapabilityIds,
    ) -> impl Future<Output = trc::Result<CopyResponse<Email>>> + Send;
}

impl JmapEmailCopy for Server {
    async fn email_copy<'x>(
        &self,
        mut request: CopyRequest<'x, Email>,
        access_token: &AccessToken,
        next_call: &mut Option<Call<RequestMethod<'x>>>,
        session: &HttpSessionData,
        using: CapabilityIds,
    ) -> trc::Result<CopyResponse<Email>> {
        let account_id = request.account_id.document_id();
        let from_account_id = request.from_account_id.document_id();

        request.assert_accounts_differ()?;
        let metadata = ObjectMetadata::new(self, access_token, using, MetadataType::Email);
        let sampled = metadata.viewer_change_id(self, account_id).await?;
        let cache = self.get_cached_messages(account_id).await?;
        let old_state = sampled.assert_state(cache.get_state(false), &request.if_in_state)?;
        let mut copy = CopyContext::new(&mut request, old_state);

        let from_sampled = metadata.viewer_change_id(self, from_account_id).await?;
        let from_cache = self
            .get_cached_messages(from_account_id)
            .await
            .caused_by(trc::location!())?;
        from_sampled.assert_state(from_cache.get_state(false), &request.if_from_in_state)?;
        let from_access = from_cache.message_access(access_token, from_account_id, Acl::ReadItems);
        let viewer = metadata.viewer();

        let mut metadata_writer = MetadataWriter::new(metadata, account_id);
        let mut preload = MetadataPreload::default();
        let mut source_ids = Vec::with_capacity(request.create.len());
        for source_id in request
            .create
            .values()
            .filter_map(|create| create.source_id(EmailProperty::Id))
        {
            let document_id = source_id.document_id();
            source_ids.push(document_id);
            let Some(email) = from_cache
                .email_by_jmap_id(source_id)
                .filter(|email| from_access.allows(*email))
            else {
                continue;
            };
            let kinds = from_cache.metadata_kinds(email);
            if viewer.is_some() || !kinds.is_empty() {
                preload.insert_source(document_id, kinds);
            }
        }
        metadata_writer
            .preload(self, from_account_id, preload)
            .await?;
        let account = self.account(account_id).await.caused_by(trc::location!())?;
        let mut copier = EmailCopier {
            server: self,
            access_token,
            is_shared: access_token.is_shared(account_id),
            can_add: cache.message_access(access_token, account_id, Acl::AddItems),
            cache,
            from_cache,
            from_access,
            sources: CopySources::new(from_account_id, source_ids),
            metadata: metadata_writer,
            // SPDX-SnippetBegin
            // SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
            // SPDX-License-Identifier: LicenseRef-SEL
            #[cfg(feature = "enterprise")]
            tenant_budget: self
                .tenant_quota_budget(&account)
                .await
                .caused_by(trc::location!())?,
            // SPDX-SnippetEnd
            account,
            session_id: session.session_id,
            spam_samples: SpamSamples::default(),
            last_change_id: None,
        };

        let mut result = copier.copy_all(request.create, &mut copy).await;
        if result.is_ok() {
            result = copier.train_spam(from_account_id).await;
        }
        if let Some(change_id) = copier.last_change_id {
            self.broadcast_email_change(account_id, change_id).await;
        }
        result.or_partial_failure(copier.last_change_id.is_some(), session.session_id)?;

        if copier.last_change_id.is_some() {
            let sampled = metadata.viewer_change_id(self, account_id).await?;
            copy.response.new_state =
                sampled.state(self.get_cached_messages(account_id).await?.get_state(false));
        }

        let (response, destroy_originals) =
            copy.finish(MethodObject::Email, SetRequestMethod::Email);
        *next_call = destroy_originals;
        Ok(response)
    }
}

impl EmailCopier<'_> {
    async fn copy_all(
        &mut self,
        emails: VecMap<String, Value<'_, EmailProperty, EmailValue>>,
        copy: &mut CopyContext<Email>,
    ) -> trc::Result<()> {
        for (id, mut email) in emails {
            let source_id = match email.take_source_id(EmailProperty::Id) {
                Ok(source_id) => source_id,
                Err(err) => {
                    copy.reject(id, err);
                    continue;
                }
            };
            match self.copy(source_id, email).await {
                Ok(Some((email, access))) => {
                    self.last_change_id = Some(email.change_id);
                    let mut created = email.into_value();
                    if let Some((property, value)) =
                        self.metadata.metadata().omitted_from_copy(access)
                        && let Value::Object(created) = &mut created
                    {
                        created.insert_unchecked(Key::Property(property), value);
                    }
                    copy.response.created.append(id, created);
                    copy.copied(source_id);
                }
                Ok(None) => copy.reject_missing_source(id, source_id),
                Err(SetFailure::Rejected(err)) => copy.reject(id, err),
                Err(SetFailure::Internal(err)) => return Err(err),
            }
        }
        Ok(())
    }

    async fn copy(
        &mut self,
        source_id: Id,
        mut email: Value<'_, EmailProperty, EmailValue>,
    ) -> Result<Option<(IngestedEmail, MetadataAccess)>, CopyFailure> {
        let patches = self
            .metadata
            .extract(MetadataPatches::for_create(), &mut email)?;
        let mut placement = Placement::default();
        for (property, value) in email.into_expanded_object() {
            let unhandled = match property {
                Key::Property(property) => placement
                    .apply(property, value)?
                    .map(|(property, _)| Key::Property(property)),
                property => Some(property.into_owned()),
            };
            if let Some(property) = unhandled {
                return Err(
                    SetError::invalid_property(property, "Invalid property or value.").into(),
                );
            }
        }

        let document_id = source_id.document_id();
        let Some(received_at) = self
            .from_cache
            .email_by_jmap_id(source_id)
            .filter(|email| self.from_access.allows(*email))
            .map(|email| email.received_at())
        else {
            return Ok(None);
        };
        placement.check(self.server, &self.cache, &self.can_add)?;

        let access = if self.is_shared {
            MetadataAccess::from_container_acls(placement.mailbox_ids.iter().map(|mailbox_id| {
                self.cache
                    .mailbox_by_id(mailbox_id)
                    .map(|mailbox| mailbox.acls.as_slice().effective_acl(self.access_token))
                    .unwrap_or_default()
            }))
        } else {
            MetadataAccess::FULL
        };
        let metadata = self
            .metadata
            .prepare_ingest(
                self.server,
                NewMetadata::Copy {
                    patches,
                    source_id: document_id,
                },
                access,
            )
            .await??;

        let source = self
            .sources
            .take(self.server, document_id)
            .await
            .caused_by(trc::location!())?
            .ok_or_else(|| {
                SetError::not_found().with_description("Message not found in account.")
            })?;
        let sample = if placement.mailbox_ids.contains(&JUNK_ID)
            && self.server.core.spam.classifier.is_some()
        {
            Some(SpamSample::from_metadata(source.metadata(), true).caused_by(trc::location!())?)
        } else {
            None
        };
        match self
            .server
            .copy_message(
                source,
                &self.account,
                // SPDX-SnippetBegin
                // SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
                // SPDX-License-Identifier: LicenseRef-SEL
                #[cfg(feature = "enterprise")]
                &mut self.tenant_budget,
                // SPDX-SnippetEnd
                placement.mailbox_ids,
                placement.keywords,
                placement.received_at.unwrap_or(received_at),
                metadata,
                self.session_id,
            )
            .await?
        {
            Ok(email) => {
                if let Some(sample) = sample {
                    self.spam_samples.add_sample(sample);
                }
                Ok(Some((email, access)))
            }
            Err(CopyMessageError::OverQuota) => Err(SetError::over_quota().into()),
            Err(CopyMessageError::AlreadyExists(existing)) => {
                let existing_id = self
                    .server
                    .get_cached_messages(self.account.id)
                    .await?
                    .email_by_id(&existing)
                    .map_or_else(
                        || Id::from(existing),
                        |email| Id::from_parts(email.thread_id(), existing),
                    );
                Err(SetError::already_exists()
                    .with_existing_id(existing_id)
                    .into())
            }
        }
    }

    async fn train_spam(&mut self, from_account_id: u32) -> trc::Result<()> {
        let samples = mem::take(&mut self.spam_samples);
        if samples.is_empty() {
            return Ok(());
        }
        let mut batch = BatchBuilder::new();
        self.server
            .add_account_spam_samples(&mut batch, from_account_id, samples, self.session_id)
            .await
            .caused_by(trc::location!())?;
        if !batch.is_empty() {
            self.server
                .commit_batch(batch)
                .await
                .caused_by(trc::location!())?;
        }
        Ok(())
    }
}
