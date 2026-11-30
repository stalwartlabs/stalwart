/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::{MAX_CONCURRENT_OPS, SelectedAccess, SelectedMailbox, Session, SessionData, State};
use crate::op::ImapContext;
use common::network::{SessionResult, SessionStream};
use imap_proto::{
    Command, ResponseCode, ResponseType, StatusResponse,
    receiver::{self, Request},
};
use std::{iter::Peekable, sync::Arc, vec::IntoIter};
use tokio::sync::OwnedSemaphorePermit;
use trc::SecurityEvent;

const UNAUTHENTICATED_LITERAL_BYE: &[u8] =
    b"* BYE [TOOBIG] Literal exceeds the maximum size allowed before authentication.\r\n";

impl<T: SessionStream> Session<T> {
    pub async fn ingest(&mut self, bytes: &[u8]) -> SessionResult {
        trc::event!(
            Imap(trc::ImapEvent::RawInput),
            SpanId = self.session_id,
            Size = bytes.len(),
            Contents = trc::Value::from_maybe_string(bytes),
        );

        let mut bytes = bytes.iter();
        let mut requests = Vec::with_capacity(2);
        let mut needs_literal = None;

        loop {
            match self.receiver.parse(&mut bytes) {
                Ok(request) => {
                    if let Some(failure) = self.state.take_sasl_failure() {
                        if !self.write_error(failure).await {
                            return SessionResult::Close;
                        }
                    } else {
                        requests.push(request);
                    }
                }
                Err(receiver::Error::NeedsMoreData) => {
                    break;
                }
                Err(receiver::Error::NeedsLiteral { size }) => {
                    needs_literal = size.into();
                    break;
                }
                Err(receiver::Error::Error { response }) => {
                    let is_discarding = self.receiver.is_discarding();
                    if is_discarding && matches!(self.state, State::NotAuthenticated { .. }) {
                        trc::error!(response.span_id(self.session_id));
                        self.write_bytes(UNAUTHENTICATED_LITERAL_BYE).await.ok();
                        return SessionResult::Close;
                    }

                    if let Some(failure) = self.state.take_sasl_failure() {
                        if !self.write_error(failure).await {
                            return SessionResult::Close;
                        }
                        break;
                    }

                    // Check for port scanners
                    if matches!(
                        (&self.state, response.key(trc::Key::Code)),
                        (
                            State::NotAuthenticated { .. },
                            Some(trc::Value::String(v))
                        ) if v == "PARSE"
                    ) {
                        match self.server.is_scanner_fail2banned(self.remote_addr).await {
                            Ok(true) => {
                                trc::event!(
                                    Security(SecurityEvent::ScanBan),
                                    SpanId = self.session_id,
                                    RemoteIp = self.remote_addr,
                                    Reason = "Invalid IMAP command",
                                );

                                return SessionResult::Close;
                            }
                            Ok(false) => {}
                            Err(err) => {
                                trc::error!(
                                    err.span_id(self.session_id)
                                        .details("Failed to check for fail2ban")
                                );
                            }
                        }
                    }

                    if !self.write_error(response).await {
                        return SessionResult::Close;
                    }
                    if !is_discarding {
                        break;
                    }
                }
            }
        }

        let mut requests = requests.into_iter().peekable();
        while let Some(request) = requests.next() {
            let request = match self.is_allowed(request).await {
                Ok(request) => request,
                Err(err) => {
                    if !self.write_error(err).await {
                        return SessionResult::Close;
                    }
                    continue;
                }
            };
            if let Err(err) = self.assert_selected_readable(&request).await {
                if !self.write_error(err).await {
                    return SessionResult::Close;
                }
                continue;
            }

            let result = match request.command {
                Command::List | Command::Lsub => self
                    .handle_list(request, self.acquire_read_permit().await)
                    .await
                    .map(|_| SessionResult::Continue),
                Command::Select | Command::Examine => self
                    .handle_select(request, self.acquire_write_permit().await)
                    .await
                    .map(|_| SessionResult::Continue),
                Command::Create => self
                    .handle_create(
                        group_requests(&mut requests, vec![request]),
                        self.acquire_write_permit().await,
                    )
                    .await
                    .map(|_| SessionResult::Continue),
                Command::Delete => self
                    .handle_delete(
                        group_requests(&mut requests, vec![request]),
                        self.acquire_write_permit().await,
                    )
                    .await
                    .map(|_| SessionResult::Continue),
                Command::Rename => self
                    .handle_rename(request, self.acquire_write_permit().await)
                    .await
                    .map(|_| SessionResult::Continue),
                Command::Status => self
                    .handle_status(
                        group_requests(&mut requests, vec![request]),
                        self.acquire_read_permit().await,
                    )
                    .await
                    .map(|_| SessionResult::Continue),
                Command::Append => self
                    .handle_append(request, self.acquire_write_permit().await)
                    .await
                    .map(|_| SessionResult::Continue),
                Command::Close => self
                    .handle_close(request, self.acquire_write_permit().await)
                    .await
                    .map(|_| SessionResult::Continue),
                Command::Unselect => self
                    .handle_unselect(request, self.acquire_write_permit().await)
                    .await
                    .map(|_| SessionResult::Continue),
                Command::Expunge(is_uid) => self
                    .handle_expunge(request, is_uid, self.acquire_write_permit().await)
                    .await
                    .map(|_| SessionResult::Continue),
                Command::Search(is_uid) => self
                    .handle_search(request, false, is_uid, self.acquire_read_permit().await)
                    .await
                    .map(|_| SessionResult::Continue),
                Command::Fetch(_) => self
                    .handle_fetch(group_requests(&mut requests, vec![request]))
                    .await
                    .map(|_| SessionResult::Continue),
                Command::Store(is_uid) => self
                    .handle_store(request, is_uid, self.acquire_write_permit().await)
                    .await
                    .map(|_| SessionResult::Continue),
                Command::Copy(is_uid) => self
                    .handle_copy_move(request, false, is_uid, self.acquire_write_permit().await)
                    .await
                    .map(|_| SessionResult::Continue),
                Command::Move(is_uid) => self
                    .handle_copy_move(request, true, is_uid, self.acquire_write_permit().await)
                    .await
                    .map(|_| SessionResult::Continue),
                Command::Sort(is_uid) => self
                    .handle_search(request, true, is_uid, self.acquire_read_permit().await)
                    .await
                    .map(|_| SessionResult::Continue),
                Command::Thread(is_uid) => self
                    .handle_thread(request, is_uid, self.acquire_read_permit().await)
                    .await
                    .map(|_| SessionResult::Continue),
                Command::Idle => self
                    .handle_idle(request, self.acquire_write_permit().await)
                    .await
                    .map(|_| SessionResult::Continue),
                Command::Subscribe => self
                    .handle_subscribe(request, true, self.acquire_write_permit().await)
                    .await
                    .map(|_| SessionResult::Continue),
                Command::Unsubscribe => self
                    .handle_subscribe(request, false, self.acquire_write_permit().await)
                    .await
                    .map(|_| SessionResult::Continue),
                Command::Namespace => self
                    .handle_namespace(request)
                    .await
                    .map(|_| SessionResult::Continue),
                Command::Authenticate => self
                    .handle_authenticate(request)
                    .await
                    .map(|_| SessionResult::Continue),
                Command::Login => self
                    .handle_login(request)
                    .await
                    .map(|_| SessionResult::Continue),
                Command::Capability => self
                    .handle_capability(request)
                    .await
                    .map(|_| SessionResult::Continue),
                Command::Enable => self
                    .handle_enable(request)
                    .await
                    .map(|_| SessionResult::Continue),
                Command::Compress => {
                    let is_last_request = requests.peek().is_none();
                    self.handle_compress(request, is_last_request)
                        .await
                        .map(|_| SessionResult::Continue)
                }
                Command::StartTls => self
                    .write_bytes(
                        StatusResponse::ok("Begin TLS negotiation now")
                            .with_tag(request.tag)
                            .into_bytes(),
                    )
                    .await
                    .map(|_| SessionResult::UpgradeTls),
                Command::Noop => self
                    .handle_noop(request, self.acquire_write_permit().await)
                    .await
                    .map(|_| SessionResult::Continue),
                Command::Check => self
                    .handle_noop(request, self.acquire_write_permit().await)
                    .await
                    .map(|_| SessionResult::Continue),
                Command::Logout => self
                    .handle_logout(request)
                    .await
                    .map(|_| SessionResult::Close),
                Command::SetAcl => self
                    .handle_set_acl(request, self.acquire_write_permit().await)
                    .await
                    .map(|_| SessionResult::Continue),
                Command::DeleteAcl => self
                    .handle_set_acl(request, self.acquire_write_permit().await)
                    .await
                    .map(|_| SessionResult::Continue),
                Command::GetAcl => self
                    .handle_get_acl(request, self.acquire_read_permit().await)
                    .await
                    .map(|_| SessionResult::Continue),
                Command::ListRights => self
                    .handle_list_rights(request)
                    .await
                    .map(|_| SessionResult::Continue),
                Command::MyRights => self
                    .handle_my_rights(request, self.acquire_read_permit().await)
                    .await
                    .map(|_| SessionResult::Continue),
                Command::GetQuota => self
                    .handle_get_quota(request, self.acquire_read_permit().await)
                    .await
                    .map(|_| SessionResult::Continue),
                Command::GetQuotaRoot => self
                    .handle_get_quota_root(request, self.acquire_read_permit().await)
                    .await
                    .map(|_| SessionResult::Continue),
                Command::Unauthenticate => {
                    let is_last_request = requests.peek().is_none();
                    self.handle_unauthenticate(
                        request,
                        is_last_request,
                        self.acquire_write_permit().await,
                    )
                    .await
                }
                Command::Id => self
                    .handle_id(request)
                    .await
                    .map(|_| SessionResult::Continue),
                Command::GetJmapAccess => self
                    .handle_jmap_access(request)
                    .await
                    .map(|_| SessionResult::Continue),
                Command::UidBatches => self
                    .handle_uidbatches(request)
                    .await
                    .map(|_| SessionResult::Continue),
                Command::GetMetadata => self
                    .handle_get_metadata(request, self.acquire_read_permit().await)
                    .await
                    .map(|_| SessionResult::Continue),
                Command::SetMetadata => self
                    .handle_set_metadata(request, self.acquire_write_permit().await)
                    .await
                    .map(|_| SessionResult::Continue),
            };

            match result {
                Ok(SessionResult::Continue) => (),
                Ok(result) => return result,
                Err(err) => {
                    if !self.write_error(err).await {
                        return SessionResult::Close;
                    }
                }
            }
        }

        if let Some(needs_literal) = needs_literal
            && let Err(err) = self
                .write_bytes(format!("+ Ready for {} bytes.\r\n", needs_literal).into_bytes())
                .await
        {
            self.write_error(err).await;
            return SessionResult::Close;
        }

        SessionResult::Continue
    }

    pub async fn acquire_read_permit(&self) -> Option<OwnedSemaphorePermit> {
        self.op_semaphore.clone().acquire_owned().await.ok()
    }

    pub async fn acquire_write_permit(&self) -> Option<OwnedSemaphorePermit> {
        self.op_semaphore
            .clone()
            .acquire_many_owned(MAX_CONCURRENT_OPS)
            .await
            .ok()
    }
}

pub fn group_requests(
    requests: &mut Peekable<IntoIter<Request<Command>>>,
    mut grouped_requests: Vec<Request<Command>>,
) -> Vec<Request<Command>> {
    let last_command = grouped_requests.last().unwrap().command;
    loop {
        match requests.peek() {
            Some(request) if request.command == last_command => {
                grouped_requests.push(requests.next().unwrap());
            }
            _ => break,
        }
    }
    grouped_requests
}

impl<T: SessionStream> Session<T> {
    async fn is_allowed(&mut self, request: Request<Command>) -> trc::Result<Request<Command>> {
        if let State::Authenticated { data } | State::Selected { data, .. } = &mut self.state {
            match data.assert_session_access(&data.access_token).await {
                Ok(Some(renewed)) => {
                    if let Some(data) = Arc::get_mut(data) {
                        data.access_token = renewed;
                    }
                }
                Ok(None) => {}
                Err(err) => return Err(err.id(request.tag)),
            }
            if let Err(err) = self
                .server
                .is_imap_request_allowed(&data.access_token)
                .await
            {
                return Err(err.id(request.tag));
            }
        }

        let state = &self.state;
        match &request.command {
            Command::Capability | Command::Noop | Command::Logout | Command::Id => Ok(request),
            Command::StartTls => {
                if self.stream_rx.is_active() {
                    Err(trc::ImapEvent::Error
                        .into_err()
                        .details("STARTTLS is not allowed after COMPRESS.")
                        .ctx(trc::Key::Type, ResponseType::Bad)
                        .id(request.tag))
                } else if !matches!(state, State::NotAuthenticated { .. }) {
                    Err(trc::ImapEvent::Error
                        .into_err()
                        .details("STARTTLS is only valid in the Not Authenticated state.")
                        .ctx(trc::Key::Type, ResponseType::Bad)
                        .id(request.tag))
                } else if !self.is_tls {
                    if self.instance.acceptor.is_tls() {
                        Ok(request)
                    } else {
                        Err(trc::ImapEvent::Error
                            .into_err()
                            .details("TLS is not available.")
                            .id(request.tag))
                    }
                } else {
                    Err(trc::ImapEvent::Error
                        .into_err()
                        .details("Already in TLS mode.")
                        .id(request.tag))
                }
            }
            Command::Authenticate => {
                if let State::NotAuthenticated { .. } = state {
                    if self.is_tls || self.server.core.imap.allow_plain_auth {
                        Ok(request)
                    } else {
                        Err(trc::ImapEvent::Error
                            .into_err()
                            .details("Cannot authenticate over plain-text.")
                            .code(ResponseCode::PrivacyRequired)
                            .id(request.tag))
                    }
                } else {
                    Err(trc::ImapEvent::Error
                        .into_err()
                        .details("Already authenticated.")
                        .id(request.tag))
                }
            }
            Command::Login => {
                if let State::NotAuthenticated { .. } = state {
                    if self.is_tls || self.server.core.imap.allow_plain_auth {
                        Ok(request)
                    } else {
                        Err(trc::ImapEvent::Error
                            .into_err()
                            .details("LOGIN is disabled on the clear-text port.")
                            .id(request.tag))
                    }
                } else {
                    Err(trc::ImapEvent::Error
                        .into_err()
                        .details("Already authenticated.")
                        .id(request.tag))
                }
            }
            Command::Enable
            | Command::Select
            | Command::Examine
            | Command::Create
            | Command::Delete
            | Command::Rename
            | Command::Subscribe
            | Command::Unsubscribe
            | Command::List
            | Command::Lsub
            | Command::Namespace
            | Command::Status
            | Command::Append
            | Command::Idle
            | Command::Compress
            | Command::SetAcl
            | Command::DeleteAcl
            | Command::GetAcl
            | Command::ListRights
            | Command::MyRights
            | Command::Unauthenticate
            | Command::GetQuota
            | Command::GetQuotaRoot
            | Command::GetJmapAccess
            | Command::GetMetadata
            | Command::SetMetadata => {
                if let State::Authenticated { .. } | State::Selected { .. } = state {
                    Ok(request)
                } else {
                    Err(trc::ImapEvent::Error
                        .into_err()
                        .details("Not authenticated.")
                        .id(request.tag))
                }
            }
            Command::Close
            | Command::Unselect
            | Command::Expunge(_)
            | Command::Search(_)
            | Command::Fetch(_)
            | Command::Store(_)
            | Command::Copy(_)
            | Command::Move(_)
            | Command::Check
            | Command::Sort(_)
            | Command::Thread(_)
            | Command::UidBatches => match state {
                State::Selected { mailbox, .. } => {
                    // RFC 9586 forbids message numbers once UIDONLY is enabled
                    if self.is_uidonly && request.command.requires_uid() {
                        Err(trc::ImapEvent::Error
                            .into_err()
                            .details("Message numbers are not allowed once UIDONLY is enabled.")
                            .code(ResponseCode::UidRequired)
                            .ctx(trc::Key::Type, ResponseType::Bad)
                            .id(request.tag))
                    } else if mailbox.is_select
                        || !matches!(
                            request.command,
                            Command::Store(_) | Command::Expunge(_) | Command::Move(_),
                        )
                    {
                        Ok(request)
                    } else {
                        Err(trc::ImapEvent::Error
                            .into_err()
                            .details("Not permitted in EXAMINE state.")
                            .id(request.tag))
                    }
                }
                State::Authenticated { .. } => Err(trc::ImapEvent::Error
                    .into_err()
                    .details("No mailbox is selected.")
                    .ctx(trc::Key::Type, ResponseType::Bad)
                    .id(request.tag)),
                State::NotAuthenticated { .. } => Err(trc::ImapEvent::Error
                    .into_err()
                    .details("Not authenticated.")
                    .id(request.tag)),
            },
        }
    }

    async fn assert_selected_readable(&self, request: &Request<Command>) -> trc::Result<()> {
        let State::Selected { data, mailbox } = &self.state else {
            return Ok(());
        };
        let touches_selected = matches!(
            request.command,
            Command::Expunge(_)
                | Command::Search(_)
                | Command::Fetch(_)
                | Command::Store(_)
                | Command::Copy(_)
                | Command::Move(_)
                | Command::Sort(_)
                | Command::Thread(_)
                | Command::UidBatches
                | Command::Check
                | Command::Noop
                | Command::Idle
        );
        if !touches_selected || !data.is_acl_shared(mailbox.id.account_id) {
            return Ok(());
        }
        match data
            .selected_access(&mailbox.id)
            .await
            .imap_ctx(&request.tag, trc::location!())?
        {
            SelectedAccess::Readable { .. } => Ok(()),
            SelectedAccess::Revoked => Err(data.close_revoked().await.id(request.tag.clone())),
        }
    }
}

impl<T: SessionStream> State<T> {
    pub fn take_sasl_failure(&mut self) -> Option<trc::Error> {
        match self {
            State::NotAuthenticated { sasl_failure, .. } => sasl_failure.take(),
            _ => None,
        }
    }

    pub fn auth_failures(&self) -> u32 {
        match self {
            State::NotAuthenticated { auth_failures, .. } => *auth_failures,
            _ => unreachable!(),
        }
    }

    pub fn session_data(&self) -> Arc<SessionData<T>> {
        match self {
            State::Authenticated { data } => data.clone(),
            State::Selected { data, .. } => data.clone(),
            _ => unreachable!(),
        }
    }

    pub fn mailbox_state(&self) -> (Arc<SessionData<T>>, Arc<SelectedMailbox>) {
        match self {
            State::Selected { data, mailbox, .. } => (data.clone(), mailbox.clone()),
            _ => unreachable!(),
        }
    }

    pub fn session_mailbox_state(&self) -> (Arc<SessionData<T>>, Option<Arc<SelectedMailbox>>) {
        match self {
            State::Authenticated { data } => (data.clone(), None),
            State::Selected { data, mailbox, .. } => (data.clone(), mailbox.clone().into()),
            _ => unreachable!(),
        }
    }

    pub fn select_data(&self) -> (Arc<SessionData<T>>, Arc<SelectedMailbox>) {
        match self {
            State::Selected { data, mailbox } => (data.clone(), mailbox.clone()),
            _ => unreachable!(),
        }
    }

    pub fn spawn_task<F, R, P>(&self, params: P, fnc: F) -> trc::Result<()>
    where
        F: FnOnce(P, &super::SessionData<T>) -> R + Send + 'static,
        P: Send + Sync + 'static,
        R: std::future::Future<Output = trc::Result<()>> + Send + 'static,
    {
        let data = self.session_data();

        tokio::spawn(async move {
            if let Err(err) = fnc(params, &data).await {
                let _ = data.write_error(err).await;
            }
        });

        Ok(())
    }

    pub fn is_authenticated(&self) -> bool {
        matches!(self, State::Authenticated { .. } | State::Selected { .. })
    }

    pub fn close_mailbox(&self) -> bool {
        matches!(self, State::Selected { .. })
    }
}
