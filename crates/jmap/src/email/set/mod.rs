/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use self::writer::EmailWriter;
use crate::{
    api::{
        metadata::{MetadataType, ObjectMetadata},
        set::{PartialFailure, SetFailure},
    },
    changes::state::JmapCacheState,
    email::ingest::{EmailIngestAccount, IngestRun},
};
use common::{Server, auth::AccessToken};
use email::cache::MessageCacheFetch;
use http_proto::HttpSessionData;
use jmap_proto::{
    error::set::SetError,
    method::set::{SetRequest, SetResponse},
    object::email::{Email, EmailProperty, EmailValue},
    request::capability::CapabilityIds,
    types::state::State,
};
use jmap_tools::Value;
use std::future::Future;

mod body;
mod content;
mod create;
mod destroy;
mod part;
mod update;
mod writer;

type EmailError = SetError<EmailProperty>;
type EmailFailure = SetFailure<EmailProperty>;
type EmailObject<'x> = Value<'x, EmailProperty, EmailValue>;

const CONFLICT: &str = "Another process modified this message, please try again.";
const INVALID_PROPERTY: &str = "Invalid property or value.";
const INVALID_HEADER: &str = "Invalid header field name or form.";

pub trait EmailSet: Sync + Send {
    fn email_set(
        &self,
        request: SetRequest<'_, Email>,
        access_token: &AccessToken,
        session: &HttpSessionData,
        using: CapabilityIds,
    ) -> impl Future<Output = trc::Result<SetResponse<Email>>> + Send;
}

impl EmailSet for Server {
    async fn email_set(
        &self,
        mut request: SetRequest<'_, Email>,
        access_token: &AccessToken,
        session: &HttpSessionData,
        using: CapabilityIds,
    ) -> trc::Result<SetResponse<Email>> {
        let account_id = request.account_id.document_id();
        let metadata = ObjectMetadata::new(self, access_token, using, MetadataType::Email);
        let sampled = metadata.viewer_change_id(self, account_id).await?;
        let cache = self.get_cached_messages(account_id).await?;
        let mut response = SetResponse::from_request(&request, self.core.jmap.set_max_objects)?
            .with_state(sampled.assert_state(cache.get_state(false), &request.if_in_state)?);
        let will_destroy = response.collect_will_destroy(request.unwrap_destroy());
        let mut writer = EmailWriter::new(self, access_token, account_id, cache, metadata);

        let ingest_token = self.ingest_token(access_token, account_id).await?;
        let creates = request.unwrap_create();
        let mut run = IngestRun::new(
            self,
            ingest_token.as_ref().unwrap_or(access_token),
            account_id,
            session.session_id,
            creates.len(),
        );
        let mut result = writer.create(creates, &mut run, &mut response).await;
        run.finish().await;

        if result.is_ok() {
            result = writer
                .update(
                    &mut request,
                    &will_destroy,
                    session.session_id,
                    &mut response,
                )
                .await;
        }
        if result.is_ok() {
            result = writer.destroy(will_destroy, &mut response).await;
        }

        if writer.last_change_id.is_none()
            && let Some(change_id) = run.last_change_id
        {
            self.broadcast_email_change(account_id, change_id).await;
        }
        let last_change_id = writer.last_change_id.or(run.last_change_id);
        let has_changes = last_change_id.is_some() || writer.has_private_changes;
        result.or_partial_failure(has_changes, session.session_id)?;

        if has_changes {
            response.new_state = metadata
                .viewer_change_id(self, account_id)
                .await?
                .state(last_change_id.map_or_else(|| writer.cache.get_state(false), State::Exact))
                .into();
        }

        Ok(response)
    }
}
