/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::{
    ingest::{EmailIngestAccount, IngestRun, QueuedEmail},
    patch::EmailPatchError,
    placement::{MailboxAccess, Placement, ReceivedAt},
};
use crate::{
    api::{
        metadata::{MetadataType, ObjectMetadata},
        set::{PartialFailure, SetFailure},
    },
    blob::download::BlobDownload,
    changes::state::JmapCacheState,
};
use common::{MessageStoreCache, Server, auth::AccessToken, storage::blob::FetchedBlob};
use email::{
    cache::{MessageCacheFetch, email::MessageAccess},
    mailbox::JUNK_ID,
    message::crlf::CrlfConversion,
};
use http_proto::HttpSessionData;
use jmap_proto::{
    error::set::{SetError, SetErrorType},
    method::import::{ImportEmail, ImportEmailRequest, ImportEmailResponse},
    object::email::EmailProperty,
    request::{capability::CapabilityIds, reference::MaybeIdReference},
    types::state::State,
};
use std::{future::Future, sync::Arc};
use types::{acl::Acl, keyword::Keyword};
use utils::map::vec_map::VecMap;

type ImportFailure = SetFailure<EmailProperty>;

struct ImportSource<'x> {
    server: &'x Server,
    access_token: &'x AccessToken,
    cache: Arc<MessageStoreCache>,
    can_add: MessageAccess,
}

pub trait EmailImport: Sync + Send {
    fn email_import(
        &self,
        request: ImportEmailRequest,
        access_token: &AccessToken,
        session: &HttpSessionData,
        using: CapabilityIds,
    ) -> impl Future<Output = trc::Result<ImportEmailResponse>> + Send;
}

impl EmailImport for Server {
    async fn email_import(
        &self,
        request: ImportEmailRequest,
        access_token: &AccessToken,
        session: &HttpSessionData,
        using: CapabilityIds,
    ) -> trc::Result<ImportEmailResponse> {
        // Validate state
        let account_id = request.account_id.document_id();
        let metadata = ObjectMetadata::new(self, access_token, using, MetadataType::Email);
        let sampled = metadata.viewer_change_id(self, account_id).await?;
        let cache = self.get_cached_messages(account_id).await?;
        let old_state: State =
            sampled.assert_state(cache.get_state(false), &request.if_in_state)?;
        let mut response = ImportEmailResponse {
            account_id: request.account_id,
            new_state: old_state.clone(),
            old_state: old_state.into(),
            created: VecMap::with_capacity(request.emails.len()),
            not_created: VecMap::new(),
        };
        let source = ImportSource {
            server: self,
            access_token,
            can_add: cache.message_access(access_token, account_id, Acl::AddItems),
            cache,
        };

        let ingest_token = self.ingest_token(access_token, account_id).await?;
        let mut run = IngestRun::new(
            self,
            ingest_token.as_ref().unwrap_or(access_token),
            account_id,
            session.session_id,
            request.emails.len(),
        );
        let result = source.import(request.emails, &mut run, &mut response).await;
        run.finish().await;
        if let Some(change_id) = run.last_change_id {
            self.broadcast_email_change(account_id, change_id).await;
        }
        result.or_partial_failure(run.last_change_id.is_some(), session.session_id)?;

        if let Some(change_id) = run.last_change_id {
            response.new_state = metadata
                .viewer_change_id(self, account_id)
                .await?
                .state(State::Exact(change_id));
        }

        Ok(response)
    }
}

impl ImportSource<'_> {
    async fn import(
        &self,
        emails: VecMap<String, ImportEmail>,
        run: &mut IngestRun<'_, FetchedBlob>,
        response: &mut ImportEmailResponse,
    ) -> trc::Result<()> {
        for (id, email) in emails {
            match self.prepare(email).await {
                Ok((email, raw_message)) => {
                    run.ingest(id, email, raw_message, None, response).await?;
                }
                Err(SetFailure::Rejected(err)) => response.not_created.append(id, err),
                Err(SetFailure::Internal(err)) => return Err(err),
            }
        }
        run.flush(response).await
    }

    async fn prepare(
        &self,
        email: ImportEmail,
    ) -> Result<(QueuedEmail, FetchedBlob), ImportFailure> {
        let placement = Placement {
            mailbox_ids: email
                .mailbox_ids
                .unwrap()
                .into_iter()
                .filter_map(|id| id.try_unwrap().map(|id| id.document_id()))
                .collect(),
            keywords: email.keywords,
            received_at: email.received_at.map(|date| date.received_at()),
        };
        if !placement.keywords.iter().all(Keyword::is_jmap_valid) {
            return Err(SetError::invalid_keywords().into());
        }
        placement.check(self.server, &self.cache, &self.can_add)?;

        let MaybeIdReference::Id(blob_id) = email.blob_id else {
            return Err(
                SetError::invalid_property(EmailProperty::BlobId, "Invalid blob id.").into(),
            );
        };
        let blob = self
            .server
            .blob_download_with_extra(&blob_id, self.access_token)
            .await?
            .ok_or_else(|| {
                SetError::new(SetErrorType::BlobNotFound)
                    .with_description(format!("BlobId {blob_id} not found."))
            })?;
        let mut is_stored = blob.stored_len(&blob_id) == Some(blob.bytes.len());
        let mut raw_message = blob.bytes;
        if let Some(conversion) = CrlfConversion::required_for(&raw_message) {
            raw_message.try_replace_with(conversion.converted_len(), |bytes| {
                conversion.convert(bytes)
            })?;
            is_stored = false;
        }

        Ok((
            QueuedEmail {
                blob_hash: is_stored.then_some(blob_id.hash),
                train_classifier: placement.mailbox_ids.contains(&JUNK_ID)
                    || placement
                        .keywords
                        .iter()
                        .any(|keyword| matches!(keyword, Keyword::Junk | Keyword::NotJunk)),
                placement,
            },
            raw_message,
        ))
    }
}
