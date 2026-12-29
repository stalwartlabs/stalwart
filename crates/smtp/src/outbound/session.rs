/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::client::SmtpClient;
use crate::outbound::DeliveryResult;
use crate::outbound::client::{BoxResponse, from_error_status, from_mail_send_error};
use crate::outbound::error::ClientError;
use crate::queue::{
    Error, MessageWrapper, RCPT_NOTIFY_IMPLIED, RCPT_REWRITTEN, Recipient, RecipientBlob, Status,
};
use crate::queue::{ErrorDetails, HostResponse, UnexpectedResponse};
use common::Server;
use common::config::smtp::oauth::RelayAuth;
use common::config::smtp::queue::ConnectionStrategy;
use compact_str::CompactString;
use directory::Credentials;
use smtp_proto::{
    EXT_8BIT_MIME, EXT_CHUNKING, EXT_DSN, EXT_PIPELINING, EXT_REQUIRE_TLS, EXT_SIZE, EXT_SMTP_UTF8,
    EhloResponse, MAIL_BODY_8BITMIME, MAIL_REQUIRETLS, MAIL_RET_FULL, MAIL_RET_HDRS, MAIL_SMTPUTF8,
    RCPT_NOTIFY_DELAY, RCPT_NOTIFY_FAILURE, RCPT_NOTIFY_NEVER, RCPT_NOTIFY_SUCCESS, Severity,
    address::EnvelopeAddress,
    xtext::{Utf8AddrXText, XText},
};
use std::{
    fmt::{self, Display, Write},
    ops::Range,
    time::Instant,
};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    sync::OnceCell,
};
use trc::DeliveryEvent;

const MAX_PIPELINED_RCPTS: usize = 100;
const MAX_PIPELINED_BYTES: usize = 8192;

pub struct SessionParams<'x> {
    pub server: &'x Server,
    pub hostname: &'x str,
    pub credentials: Option<&'x Credentials>,
    pub relay_auth: Option<&'x RelayAuth>,
    pub capabilities: Option<EhloResponse<String>>,
    pub is_smtp: bool,
    pub local_hostname: &'x str,
    pub conn_strategy: &'x ConnectionStrategy,
    pub session_id: u64,
    pub message_blob: &'x OnceCell<Vec<u8>>,
    pub recipient_blob: Option<&'x RecipientBlob>,
}

const MAX_ORCPT_LENGTH: usize = 500;

struct OriginalRecipient<'x>(&'x str);

impl Display for OriginalRecipient<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.0.is_ascii() {
            write!(f, "rfc822;{}", XText(self.0))
        } else {
            write!(f, "utf-8;{}", Utf8AddrXText(self.0))
        }
    }
}

impl MessageWrapper {
    pub(super) async fn deliver<T: AsyncRead + AsyncWrite + Unpin>(
        &self,
        mut smtp_client: SmtpClient<T>,
        rcpt_idxs: Vec<usize>,
        rcpt_headers: Option<&[u8]>,
        statuses: &mut Vec<DeliveryResult>,
        mut params: SessionParams<'_>,
    ) {
        // Obtain capabilities
        let time = Instant::now();
        let capabilities = if let Some(capabilities) = params.capabilities.take() {
            capabilities
        } else {
            match smtp_client.say_helo(&params).await {
                Ok(capabilities) => {
                    trc::event!(
                        Delivery(DeliveryEvent::Ehlo),
                        SpanId = params.session_id,
                        Hostname = CompactString::from(params.hostname),
                        Details = capabilities.capabilities(),
                        Elapsed = time.elapsed(),
                    );

                    capabilities
                }
                Err(status) => {
                    trc::event!(
                        Delivery(DeliveryEvent::EhloRejected),
                        SpanId = params.session_id,
                        Hostname = CompactString::from(params.hostname),
                        CausedBy = from_error_status(&status),
                        Elapsed = time.elapsed(),
                    );
                    smtp_client.quit().await;
                    statuses.push(DeliveryResult::domain(status, rcpt_idxs));
                    return;
                }
            }
        };

        // Authenticate
        if let Some(credentials) = params.credentials {
            let time = Instant::now();
            if let Err(err) = smtp_client.authenticate(credentials, &capabilities).await {
                if let (ClientError::AuthenticationFailed(_), Some(relay_auth)) =
                    (&err, params.relay_auth)
                {
                    relay_auth.invalidate(credentials);
                }
                trc::event!(
                    Delivery(DeliveryEvent::AuthFailed),
                    SpanId = params.session_id,
                    Hostname = CompactString::from(params.hostname),
                    CausedBy = from_mail_send_error(&err),
                    Elapsed = time.elapsed(),
                );

                smtp_client.quit().await;
                statuses.push(DeliveryResult::domain(
                    Status::from_smtp_error(params.hostname, "AUTH ...", err),
                    rcpt_idxs,
                ));
                return;
            }

            trc::event!(
                Delivery(DeliveryEvent::Auth),
                SpanId = params.session_id,
                Hostname = CompactString::from(params.hostname),
                Elapsed = time.elapsed(),
            );
        }

        // MAIL FROM
        let time = Instant::now();
        smtp_client.timeout = params.conn_strategy.timeout_mail;
        let mut commands = self.build_mail_from(&capabilities, params.recipient_blob);
        let mail_from_len = commands.len();
        let max_batch = if capabilities.has_capability(EXT_PIPELINING) {
            MAX_PIPELINED_RCPTS
        } else {
            1
        };
        let mut pending_rcpts = rcpt_idxs.iter().copied().filter(|rcpt_idx| {
            !matches!(
                &self.message.recipients[*rcpt_idx].status,
                Status::Completed(_) | Status::PermanentFailure(_)
            )
        });
        let mut batch = Vec::new();
        if max_batch > 1 {
            self.write_rcpt_batch(
                &mut pending_rcpts,
                max_batch,
                &capabilities,
                &mut commands,
                &mut batch,
            );
        }
        match smtp_client.cmd(commands.as_bytes()).await.and_then(|r| {
            if r.is_positive_completion() {
                Ok(r)
            } else {
                Err(ClientError::UnexpectedReply(Box::new(r)))
            }
        }) {
            Ok(response) => {
                trc::event!(
                    Delivery(DeliveryEvent::MailFrom),
                    SpanId = params.session_id,
                    Hostname = CompactString::from(params.hostname),
                    From = CompactString::from(&*self.message.return_path),
                    Code = response.code,
                    Details = CompactString::from(response.message),
                    Elapsed = time.elapsed(),
                );
            }
            Err(err) => {
                trc::event!(
                    Delivery(DeliveryEvent::MailFromRejected),
                    SpanId = params.session_id,
                    Hostname = CompactString::from(params.hostname),
                    CausedBy = from_mail_send_error(&err),
                    Elapsed = time.elapsed(),
                );

                if matches!(err, ClientError::UnexpectedReply(_)) {
                    smtp_client.timeout = params.conn_strategy.timeout_rcpt;
                    for _ in batch.drain(..) {
                        if smtp_client.read_pipelined().await.is_err() {
                            break;
                        }
                    }
                }
                smtp_client.quit().await;
                statuses.push(DeliveryResult::domain(
                    Status::from_smtp_error(
                        params.hostname,
                        commands.get(..mail_from_len).unwrap_or_default(),
                        err,
                    ),
                    rcpt_idxs,
                ));
                return;
            }
        }

        // RCPT TO
        let mut accepted_rcpts = Vec::new();
        let mut needs_write = false;
        smtp_client.timeout = params.conn_strategy.timeout_rcpt;
        loop {
            if batch.is_empty() {
                commands.clear();
                self.write_rcpt_batch(
                    &mut pending_rcpts,
                    max_batch,
                    &capabilities,
                    &mut commands,
                    &mut batch,
                );
                if batch.is_empty() {
                    break;
                }
                needs_write = true;
            }

            for (rcpt_idx, rcpt, cmd_range) in batch.drain(..) {
                let time = Instant::now();
                let result = if needs_write {
                    needs_write = false;
                    smtp_client.cmd(commands.as_bytes()).await
                } else {
                    smtp_client.read_pipelined().await
                };
                let cmd = commands.get(cmd_range).unwrap_or_default();

                match result {
                    Ok(response) => match response.severity() {
                        Severity::PositiveCompletion => {
                            trc::event!(
                                Delivery(DeliveryEvent::RcptTo),
                                SpanId = params.session_id,
                                Hostname = CompactString::from(params.hostname),
                                To = CompactString::from(rcpt.address()),
                                Code = response.code,
                                Details = CompactString::from(&response.message),
                                Elapsed = time.elapsed(),
                            );

                            accepted_rcpts.push((
                                rcpt,
                                rcpt_idx,
                                Status::Completed(Box::new(HostResponse {
                                    hostname: params.hostname.into(),
                                    response: response.into_box(),
                                })),
                            ));
                        }
                        severity => {
                            trc::event!(
                                Delivery(DeliveryEvent::RcptToRejected),
                                SpanId = params.session_id,
                                Hostname = CompactString::from(params.hostname),
                                To = CompactString::from(rcpt.address()),
                                Code = response.code,
                                Details = CompactString::from(&response.message),
                                Elapsed = time.elapsed(),
                            );

                            let response = ErrorDetails {
                                entity: params.hostname.into(),
                                details: Error::UnexpectedResponse(Box::new(UnexpectedResponse {
                                    command: cmd.trim().into(),
                                    response: response.into_box(),
                                })),
                            };
                            statuses.push(DeliveryResult::account(
                                if severity == Severity::PermanentNegativeCompletion {
                                    Status::PermanentFailure(Box::new(response))
                                } else {
                                    Status::TemporaryFailure(Box::new(response))
                                },
                                rcpt_idx,
                            ));
                        }
                    },
                    Err(err) => {
                        trc::event!(
                            Delivery(DeliveryEvent::RcptToFailed),
                            SpanId = params.session_id,
                            Hostname = CompactString::from(params.hostname),
                            To = CompactString::from(rcpt.address()),
                            CausedBy = from_mail_send_error(&err),
                            Elapsed = time.elapsed(),
                        );

                        // Something went wrong, abort.
                        smtp_client.quit().await;
                        statuses.push(DeliveryResult::domain(
                            Status::from_smtp_error(params.hostname, "", err),
                            rcpt_idxs,
                        ));
                        return;
                    }
                }
            }
        }

        // Send message
        if !accepted_rcpts.is_empty() {
            let time = Instant::now();
            let mut bdat_cmd = capabilities.has_capability(EXT_CHUNKING).then(String::new);

            if let Err(status) = smtp_client
                .send_message(self, rcpt_headers, &mut bdat_cmd, &params)
                .await
            {
                trc::event!(
                    Delivery(DeliveryEvent::MessageRejected),
                    SpanId = params.session_id,
                    Hostname = CompactString::from(params.hostname),
                    CausedBy = from_error_status(&status),
                    Elapsed = time.elapsed(),
                );

                smtp_client.quit().await;
                statuses.push(DeliveryResult::domain(status, rcpt_idxs));
                return;
            }

            smtp_client.timeout = params.conn_strategy.timeout_data;
            if params.is_smtp {
                // Handle SMTP response
                match smtp_client
                    .read_smtp_data_response(params.hostname, &bdat_cmd)
                    .await
                {
                    Ok(response) => {
                        // Mark recipients as delivered
                        if response.is_positive_completion() {
                            for (rcpt, rcpt_idx, status) in accepted_rcpts {
                                trc::event!(
                                    Delivery(DeliveryEvent::Delivered),
                                    SpanId = params.session_id,
                                    Hostname = CompactString::from(params.hostname),
                                    To = CompactString::from(rcpt.address()),
                                    Code = response.code,
                                    Details = CompactString::from(&response.message),
                                    Elapsed = time.elapsed(),
                                );

                                statuses.push(DeliveryResult::account(status, rcpt_idx));
                            }
                        } else {
                            trc::event!(
                                Delivery(DeliveryEvent::MessageRejected),
                                SpanId = params.session_id,
                                Hostname = CompactString::from(params.hostname),
                                Code = response.code,
                                Details = CompactString::from(&response.message),
                                Elapsed = time.elapsed(),
                            );

                            smtp_client.quit().await;
                            statuses.push(DeliveryResult::domain(
                                Status::from_smtp_error(
                                    params.hostname,
                                    bdat_cmd.as_deref().unwrap_or("DATA"),
                                    ClientError::UnexpectedReply(Box::new(response)),
                                ),
                                rcpt_idxs,
                            ));
                            return;
                        }
                    }
                    Err(status) => {
                        trc::event!(
                            Delivery(DeliveryEvent::MessageRejected),
                            SpanId = params.session_id,
                            Hostname = CompactString::from(params.hostname),
                            CausedBy = from_error_status(&status),
                            Elapsed = time.elapsed(),
                        );

                        smtp_client.quit().await;
                        statuses.push(DeliveryResult::domain(status, rcpt_idxs));
                        return;
                    }
                }
            } else {
                // Handle LMTP responses
                match smtp_client
                    .read_lmtp_data_response(params.hostname, accepted_rcpts.len())
                    .await
                {
                    Ok(responses) => {
                        for ((rcpt, rcpt_idx, _), response) in
                            accepted_rcpts.into_iter().zip(responses)
                        {
                            let status: Status<HostResponse<Box<str>>, ErrorDetails> =
                                match response.severity() {
                                    Severity::PositiveCompletion => {
                                        trc::event!(
                                            Delivery(DeliveryEvent::Delivered),
                                            SpanId = params.session_id,
                                            Hostname = CompactString::from(params.hostname),
                                            To = CompactString::from(rcpt.address()),
                                            Code = response.code,
                                            Details = CompactString::from(&*response.message),
                                            Elapsed = time.elapsed(),
                                        );

                                        Status::Completed(Box::new(HostResponse {
                                            hostname: params.hostname.into(),
                                            response,
                                        }))
                                    }
                                    severity => {
                                        trc::event!(
                                            Delivery(DeliveryEvent::RcptToRejected),
                                            SpanId = params.session_id,
                                            Hostname = CompactString::from(params.hostname),
                                            To = CompactString::from(rcpt.address()),
                                            Code = response.code,
                                            Details = CompactString::from(&*response.message),
                                            Elapsed = time.elapsed(),
                                        );

                                        let response = ErrorDetails {
                                            entity: params.hostname.into(),
                                            details: Error::UnexpectedResponse(Box::new(
                                                UnexpectedResponse {
                                                    command: bdat_cmd
                                                        .as_deref()
                                                        .unwrap_or("DATA")
                                                        .into(),
                                                    response,
                                                },
                                            )),
                                        };
                                        if severity == Severity::PermanentNegativeCompletion {
                                            Status::PermanentFailure(Box::new(response))
                                        } else {
                                            Status::TemporaryFailure(Box::new(response))
                                        }
                                    }
                                };

                            statuses.push(DeliveryResult::account(status, rcpt_idx));
                        }
                    }
                    Err(status) => {
                        trc::event!(
                            Delivery(DeliveryEvent::MessageRejected),
                            SpanId = params.session_id,
                            Hostname = CompactString::from(params.hostname),
                            CausedBy = from_error_status(&status),
                            Elapsed = time.elapsed(),
                        );

                        smtp_client.quit().await;
                        statuses.push(DeliveryResult::domain(status, rcpt_idxs));
                        return;
                    }
                }
            }
        }

        smtp_client.quit().await;
    }

    fn build_mail_from(
        &self,
        capabilities: &EhloResponse<String>,
        blob: Option<&RecipientBlob>,
    ) -> String {
        let mut mail_from = String::with_capacity(self.message.return_path.len() + 80);
        let _ = write!(
            mail_from,
            "MAIL FROM:<{}>",
            EnvelopeAddress::new(&self.message.return_path)
        );
        if capabilities.has_capability(EXT_SIZE) {
            let size = blob.map_or(self.message.size, |blob| blob.size);
            let _ = write!(mail_from, " SIZE={size}");
        }
        if self.has_flag(MAIL_BODY_8BITMIME) & capabilities.has_capability(EXT_8BIT_MIME) {
            mail_from.push_str(" BODY=8BITMIME");
        }
        if self.has_flag(MAIL_REQUIRETLS) & capabilities.has_capability(EXT_REQUIRE_TLS) {
            mail_from.push_str(" REQUIRETLS");
        }
        if self.has_flag(MAIL_SMTPUTF8) & capabilities.has_capability(EXT_SMTP_UTF8) {
            mail_from.push_str(" SMTPUTF8");
        }
        if capabilities.has_capability(EXT_DSN) {
            if self.has_flag(MAIL_RET_FULL) {
                mail_from.push_str(" RET=FULL");
            } else if self.has_flag(MAIL_RET_HDRS) {
                mail_from.push_str(" RET=HDRS");
            }
            if let Some(env_id) = &self.message.env_id {
                let _ = write!(mail_from, " ENVID={}", XText(env_id));
            }
        }

        mail_from.push_str("\r\n");
        mail_from
    }

    fn write_rcpt_batch<'x>(
        &'x self,
        pending_rcpts: &mut impl Iterator<Item = usize>,
        max_batch: usize,
        capabilities: &EhloResponse<String>,
        commands: &mut String,
        batch: &mut Vec<(usize, &'x Recipient, Range<usize>)>,
    ) {
        while batch.len() < max_batch
            && (batch.is_empty() || commands.len() < MAX_PIPELINED_BYTES)
            && let Some(rcpt_idx) = pending_rcpts.next()
        {
            let rcpt = &self.message.recipients[rcpt_idx];
            let start = commands.len();
            self.write_rcpt_to(rcpt, capabilities, commands);
            batch.push((rcpt_idx, rcpt, start..commands.len()));
        }
    }

    fn write_rcpt_to(
        &self,
        rcpt: &Recipient,
        capabilities: &EhloResponse<String>,
        rcpt_to: &mut String,
    ) {
        let has_dsn = capabilities.has_capability(EXT_DSN);
        let orcpt = if has_dsn && !rcpt.has_flag(RCPT_REWRITTEN) {
            rcpt.original_recipient()
        } else {
            None
        };
        rcpt_to.reserve(rcpt.address().len() + orcpt.map_or(0, str::len) + 80);
        let _ = write!(
            rcpt_to,
            "RCPT TO:<{}>",
            EnvelopeAddress::new(rcpt.address())
        );
        if has_dsn {
            if !rcpt.has_flag(RCPT_NOTIFY_IMPLIED) {
                rcpt.write_notify(rcpt_to);
            }
            if let Some(orcpt) = orcpt {
                let start = rcpt_to.len();
                let _ = write!(rcpt_to, " ORCPT={}", OriginalRecipient(orcpt));
                if rcpt_to.len() - start > " ".len() + MAX_ORCPT_LENGTH {
                    rcpt_to.truncate(start);
                }
            }
        }
        rcpt_to.push_str("\r\n");
    }

    #[inline(always)]
    pub fn has_flag(&self, flag: u64) -> bool {
        (self.message.flags & flag) != 0
    }
}

impl Recipient {
    #[inline(always)]
    pub fn has_flag(&self, flag: u64) -> bool {
        (self.flags & flag) != 0
    }

    fn write_notify(&self, rcpt_to: &mut String) {
        if self.has_flag(RCPT_NOTIFY_NEVER) {
            rcpt_to.push_str(" NOTIFY=NEVER");
            return;
        }
        let mut separator = " NOTIFY=";
        for (flag, value) in [
            (RCPT_NOTIFY_SUCCESS, "SUCCESS"),
            (RCPT_NOTIFY_DELAY, "DELAY"),
            (RCPT_NOTIFY_FAILURE, "FAILURE"),
        ] {
            if self.has_flag(flag) {
                rcpt_to.push_str(separator);
                rcpt_to.push_str(value);
                separator = ",";
            }
        }
    }
}
