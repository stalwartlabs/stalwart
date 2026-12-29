/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::placement::Placement;
use common::{Server, auth::AccessToken, ipc::PushNotification};
use email::message::{
    ingest::{
        EmailIngest, IngestEmail, IngestSource, IngestedEmail,
        group::{IngestGroup, ThreadKey},
        recheck::ThreadRecheck,
    },
    ingest_metadata::IngestMetadata,
};
use jmap_proto::{
    error::set::{SetError, SetErrorType},
    method::{import::ImportEmailResponse, set::SetResponse},
    object::email::{Email, EmailProperty, EmailValue},
};
use jmap_tools::{Map, Value};
use mail_parser::{Message, MessageParser};
use std::{future::Future, mem};
use types::{
    blob_hash::BlobHash,
    id::Id,
    type_state::{DataType, StateChange},
};

pub(super) struct IngestRun<'x, R> {
    server: &'x Server,
    access_token: &'x AccessToken,
    account_id: u32,
    session_id: u64,
    is_grouping: bool,
    group: GroupedIngest<'x, R>,
    recheck: ThreadRecheck,
    pub last_change_id: Option<u64>,
}

pub(super) trait IngestResponse {
    fn created(&mut self, id: String, email: Value<'static, EmailProperty, EmailValue>);

    fn rejected(&mut self, id: String, err: SetError<EmailProperty>);
}

pub(super) trait IntoEmailValue {
    fn into_value(self) -> Value<'static, EmailProperty, EmailValue>;
}

pub(super) trait EmailIngestAccount: Sync + Send {
    fn ingest_token(
        &self,
        access_token: &AccessToken,
        account_id: u32,
    ) -> impl Future<Output = trc::Result<Option<AccessToken>>> + Send;

    fn broadcast_email_change(
        &self,
        account_id: u32,
        change_id: u64,
    ) -> impl Future<Output = ()> + Send;
}

pub(super) struct QueuedEmail {
    pub blob_hash: Option<BlobHash>,
    pub placement: Placement,
    pub train_classifier: bool,
}

struct GroupedIngest<'a, R> {
    access_token: &'a AccessToken,
    session_id: u64,
    group: IngestGroup,
    queued: Vec<(String, QueuedEmail, R)>,
    results: Vec<(String, trc::Result<IngestedEmail>)>,
}

impl<'x, R: AsRef<[u8]>> IngestRun<'x, R> {
    pub fn new(
        server: &'x Server,
        access_token: &'x AccessToken,
        account_id: u32,
        session_id: u64,
        num_emails: usize,
    ) -> Self {
        IngestRun {
            server,
            access_token,
            account_id,
            session_id,
            is_grouping: num_emails > 1,
            group: GroupedIngest::new(access_token, session_id),
            recheck: ThreadRecheck::default(),
            last_change_id: None,
        }
    }

    pub fn has_queued(&self) -> bool {
        !self.group.is_empty()
    }

    pub async fn ingest(
        &mut self,
        id: String,
        email: QueuedEmail,
        raw_message: R,
        metadata: Option<Box<IngestMetadata>>,
        response: &mut impl IngestResponse,
    ) -> trc::Result<()> {
        let bytes = raw_message.as_ref();
        let Some(message) = MessageParser::new()
            .parse(bytes)
            .filter(|message| message.headers().has_known())
        else {
            response.rejected(
                id,
                SetError::new(SetErrorType::InvalidEmail)
                    .with_description("Blob does not contain a valid RFC 5322 message."),
            );
            return Ok(());
        };
        if let Err(err) = self
            .server
            .core
            .email
            .limits
            .validate_header_section(&message)
        {
            response.rejected(id, err.into());
            return Ok(());
        }

        if let Some(metadata) = metadata {
            self.flush(response).await?;
            let result = Box::pin(self.server.email_ingest(IngestEmail {
                metadata: Some(metadata),
                ..email.params(bytes, Some(&message), self.access_token, self.session_id)
            }))
            .await;
            self.group.results.push((id, result));
        } else {
            let key = if self.is_grouping {
                ThreadKey::new(&message)
            } else {
                ThreadKey::default()
            };
            if self.group.must_flush_before(bytes.len()) {
                self.flush(response).await?;
            }
            let result = self
                .group
                .ingest(self.server, &email, bytes, Some(&message), key)
                .await;
            self.group.queue(id, email, raw_message, result);
        }
        self.record(response)
    }

    pub async fn flush(&mut self, response: &mut impl IngestResponse) -> trc::Result<()> {
        self.group.flush(self.server).await?;
        self.record(response)
    }

    pub async fn finish(&mut self) {
        mem::take(&mut self.recheck)
            .finish(self.server, self.session_id)
            .await;
    }

    fn record(&mut self, response: &mut impl IngestResponse) -> trc::Result<()> {
        let mut failure = None;
        for (id, result) in self.group.results.drain(..) {
            match result {
                Ok(mut email) => {
                    self.recheck.push(self.account_id, &mut email);
                    self.last_change_id = Some(email.change_id);
                    response.created(id, email.into_value());
                }
                Err(mut err) => match err.as_ref() {
                    trc::EventType::Limit(trc::LimitEvent::Quota) => {
                        response.rejected(
                            id,
                            SetError::new(SetErrorType::OverQuota)
                                .with_description("You have exceeded your account quota."),
                        );
                    }
                    // SPDX-SnippetBegin
                    // SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
                    // SPDX-License-Identifier: LicenseRef-SEL
                    #[cfg(feature = "enterprise")]
                    trc::EventType::Limit(trc::LimitEvent::TenantQuota) => {
                        response.rejected(
                            id,
                            SetError::over_quota()
                                .with_description("The tenant disk quota has been exceeded."),
                        );
                    }
                    // SPDX-SnippetEnd
                    trc::EventType::MessageIngest(trc::MessageIngestEvent::Error) => {
                        response.rejected(
                            id,
                            SetError::new(SetErrorType::InvalidEmail).with_description(
                                err.take_value(trc::Key::Reason)
                                    .and_then(|reason| reason.into_string())
                                    .unwrap_or_default(),
                            ),
                        );
                    }
                    _ => {
                        failure.get_or_insert(err);
                    }
                },
            }
        }
        failure.map_or(Ok(()), Err)
    }
}

impl QueuedEmail {
    fn params<'x>(
        &'x self,
        raw_message: &'x [u8],
        message: Option<&'x Message<'x>>,
        access_token: &'x AccessToken,
        session_id: u64,
    ) -> IngestEmail<'x> {
        IngestEmail {
            raw_message,
            message,
            blob_hash: self.blob_hash.as_ref(),
            access_token,
            source: IngestSource::Jmap {
                train_classifier: self.train_classifier,
            },
            mailbox_ids: self.placement.mailbox_ids.clone(),
            keywords: self.placement.keywords.clone(),
            received_at: self.placement.received_at,
            metadata: None,
            session_id,
        }
    }
}

impl<'a, R: AsRef<[u8]>> GroupedIngest<'a, R> {
    fn new(access_token: &'a AccessToken, session_id: u64) -> Self {
        GroupedIngest {
            access_token,
            session_id,
            group: IngestGroup::default(),
            queued: Vec::new(),
            results: Vec::new(),
        }
    }

    fn is_empty(&self) -> bool {
        self.queued.is_empty()
    }

    fn must_flush_before(&self, size: usize) -> bool {
        self.group.must_flush_before(size)
    }

    fn ingest<'x>(
        &'x mut self,
        server: &'x Server,
        email: &'x QueuedEmail,
        raw_message: &'x [u8],
        message: Option<&'x Message<'x>>,
        key: ThreadKey,
    ) -> impl Future<Output = trc::Result<()>> + 'x {
        self.group.ingest(
            server,
            email.params(raw_message, message, self.access_token, self.session_id),
            key,
        )
    }

    fn queue(&mut self, id: String, email: QueuedEmail, raw_message: R, result: trc::Result<()>) {
        match result {
            Ok(()) => self.queued.push((id, email, raw_message)),
            Err(err) => self.results.push((id, Err(err))),
        }
    }

    async fn flush(&mut self, server: &Server) -> trc::Result<()> {
        match self.group.flush(server).await {
            Ok(emails) => {
                self.results.extend(
                    self.queued
                        .drain(..)
                        .map(|(id, _, _)| id)
                        .zip(emails.into_iter().map(Ok)),
                );
                Ok(())
            }
            Err(err) if err.matches(trc::EventType::Limit(trc::LimitEvent::Quota)) => {
                if self.queued.len() == 1 {
                    if let Some((id, _, _)) = self.queued.pop() {
                        self.results.push((id, Err(err)));
                    }
                } else {
                    for (id, email, raw_message) in self.queued.drain(..) {
                        let raw_message = raw_message.as_ref();
                        let message = MessageParser::new().parse(raw_message);
                        let result = Box::pin(server.email_ingest(email.params(
                            raw_message,
                            message.as_ref(),
                            self.access_token,
                            self.session_id,
                        )))
                        .await;
                        self.results.push((id, result));
                    }
                }
                Ok(())
            }
            Err(err) => {
                self.queued.clear();
                Err(err)
            }
        }
    }
}

impl IngestResponse for SetResponse<Email> {
    fn created(&mut self, id: String, email: Value<'static, EmailProperty, EmailValue>) {
        self.created.insert(id, email);
    }

    fn rejected(&mut self, id: String, err: SetError<EmailProperty>) {
        self.not_created.append(id, err);
    }
}

impl IngestResponse for ImportEmailResponse {
    fn created(&mut self, id: String, email: Value<'static, EmailProperty, EmailValue>) {
        self.created.append(id, email);
    }

    fn rejected(&mut self, id: String, err: SetError<EmailProperty>) {
        self.not_created.append(id, err);
    }
}

impl EmailIngestAccount for Server {
    async fn ingest_token(
        &self,
        access_token: &AccessToken,
        account_id: u32,
    ) -> trc::Result<Option<AccessToken>> {
        if account_id == access_token.account_id() {
            return Ok(None);
        }

        #[cfg(stalwart_tests)]
        {
            Ok(Some(AccessToken::from_id_maybe_invalid(account_id)))
        }

        #[cfg(not(stalwart_tests))]
        {
            use common::auth::BuildAccessToken;
            use trc::AddContext;
            Ok(Some(
                self.access_token(account_id)
                    .await
                    .caused_by(trc::location!())?
                    .build(),
            ))
        }
    }

    async fn broadcast_email_change(&self, account_id: u32, change_id: u64) {
        self.broadcast_push_notification(PushNotification::StateChange(
            StateChange::new(account_id)
                .with_change_id(change_id)
                .with_change(DataType::Email)
                .with_change(DataType::Mailbox)
                .with_change(DataType::Thread),
        ))
        .await;
    }
}

impl IntoEmailValue for IngestedEmail {
    fn into_value(self) -> Value<'static, EmailProperty, EmailValue> {
        Value::Object(
            Map::with_capacity(4)
                .with_key_value(
                    EmailProperty::Id,
                    Id::from_parts(self.thread_id, self.document_id),
                )
                .with_key_value(EmailProperty::ThreadId, Id::from(self.thread_id))
                .with_key_value(EmailProperty::BlobId, self.blob_id)
                .with_key_value(EmailProperty::Size, self.size),
        )
    }
}
