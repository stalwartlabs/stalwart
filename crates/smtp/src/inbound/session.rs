/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::{FilterResponse, auth::SaslToken, data::MessageOrigin};
use crate::core::{DataFailure, Session, State};
use common::{
    config::server::ServerProtocol,
    expr::{Bump, Variable, functions::ResolveVariable},
    network::{
        SessionStream,
        memory::{MEMORY_STEP, MemoryClass},
        ready_or_timeout,
    },
};
use compact_str::{CompactString, ToCompactString, format_compact};
use registry::schema::enums::ExpressionVariable;
use smtp_proto::{
    request::receiver::{
        BdatReceiver, DataReceiver, DummyDataReceiver, DummyLineReceiver, LineReceiver,
        MAX_LINE_LENGTH,
    },
    *,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use trc::{LimitEvent, NetworkEvent, SecurityEvent, SmtpEvent};

const MAX_BATCHED_RESPONSE: usize = 4096;
const MIN_DATA_BUFFER: usize = 1024;
pub(crate) const INSUFFICIENT_STORAGE: &[u8] =
    b"452 4.3.1 Insufficient system storage, try again later.\r\n";
const MESSAGE_TOO_BIG: &[u8] = b"552 5.3.4 Message too big for system.\r\n";
const INVALID_CHUNK: &[u8] = b"501 5.5.2 Syntax error, expected: BDAT chunk-size [LAST]\r\n";

impl<T: SessionStream> Session<T> {
    pub async fn ingest(&mut self, bytes: &[u8]) -> Result<bool, ()> {
        let mut iter = bytes.iter();
        let mut state = std::mem::replace(&mut self.state, State::None);

        'outer: loop {
            match &mut state {
                State::Request(receiver) => loop {
                    match receiver.ingest(&mut iter) {
                        Ok(request) => match request {
                            Request::Rcpt { to } => {
                                self.handle_rcpt_to(to).await?;
                            }
                            Request::Mail { from } => {
                                if self.server.is_memory_available(MemoryClass::SmtpInbound) {
                                    self.handle_mail_from(from).await?;
                                } else {
                                    trc::event!(
                                        Limit(LimitEvent::MemoryBudget),
                                        SpanId = self.data.session_id,
                                        Size = from.size,
                                        Limit = self.server.core.network.max_buffered_memory,
                                    );
                                    self.write(INSUFFICIENT_STORAGE).await?;
                                }
                            }
                            Request::Ehlo { host } => {
                                if self.instance.protocol == ServerProtocol::Smtp {
                                    self.handle_ehlo(host, true).await?;
                                } else {
                                    trc::event!(
                                        Smtp(SmtpEvent::LhloExpected),
                                        SpanId = self.data.session_id,
                                    );

                                    self.write(b"500 5.5.1 Invalid command.\r\n").await?;
                                }
                            }
                            Request::Data => {
                                self.assert_session_access().await?;
                                if let Some(response) = self.can_send_data().await {
                                    self.write(response).await?;
                                } else if let Some(response) = self.bdat_required() {
                                    trc::event!(
                                        Smtp(SmtpEvent::InvalidCommand),
                                        SpanId = self.data.session_id,
                                        Details = "DATA used in a BDAT or BINARYMIME transaction",
                                    );

                                    self.write(response).await?;
                                } else {
                                    self.write(b"354 Start mail input; end with <CRLF>.<CRLF>\r\n")
                                        .await?;
                                    self.data.message = Vec::new();
                                    self.data.message_memory = Some(
                                        self.server.memory_reservation(MemoryClass::SmtpInbound),
                                    );
                                    state = State::Data(DataReceiver::new());
                                    continue 'outer;
                                }
                            }
                            Request::Bdat {
                                chunk_size,
                                is_last,
                            } => {
                                self.assert_session_access().await?;
                                state = if let Some(response) = self.can_send_data().await {
                                    State::SkipData(
                                        DummyDataReceiver::new_bdat(chunk_size),
                                        response,
                                        DataFailure::Chunk { is_last },
                                    )
                                } else if !self.has_chunks() && !self.is_chunking_enabled().await {
                                    trc::event!(
                                        Smtp(SmtpEvent::CommandNotImplemented),
                                        SpanId = self.data.session_id,
                                        Details = "CHUNKING extension is disabled",
                                    );

                                    State::SkipData(
                                        DummyDataReceiver::new_bdat(chunk_size),
                                        b"501 5.5.4 CHUNKING extension has been disabled.\r\n",
                                        DataFailure::Chunk { is_last },
                                    )
                                } else if chunk_size.saturating_add(self.data.message.len())
                                    <= self.params.max_message_size
                                {
                                    if self.data.message_memory.is_none() {
                                        self.data.message_memory = Some(
                                            self.server
                                                .memory_reservation(MemoryClass::SmtpInbound),
                                        );
                                    }
                                    State::Bdat {
                                        receiver: BdatReceiver::new(chunk_size, is_last),
                                        bytes_left: chunk_size,
                                    }
                                } else {
                                    trc::event!(
                                        Smtp(SmtpEvent::MessageTooLarge),
                                        SpanId = self.data.session_id,
                                        Size = chunk_size.saturating_add(self.data.message.len()),
                                        Limit = self.params.max_message_size,
                                    );
                                    self.fail_chunk();

                                    State::SkipData(
                                        DummyDataReceiver::new_bdat(chunk_size),
                                        MESSAGE_TOO_BIG,
                                        DataFailure::Chunk { is_last },
                                    )
                                };
                                continue 'outer;
                            }
                            Request::Auth {
                                mechanism,
                                initial_response,
                            } => {
                                let auth = self.sasl_mechanisms().await;
                                if auth == 0 {
                                    trc::event!(
                                        Smtp(SmtpEvent::AuthNotAllowed),
                                        SpanId = self.data.session_id,
                                    );

                                    self.write(b"503 5.5.1 AUTH not allowed.\r\n").await?;
                                } else if let Some(authenticated_as) = self.authenticated_as() {
                                    trc::event!(
                                        Smtp(SmtpEvent::AlreadyAuthenticated),
                                        SpanId = self.data.session_id,
                                        AccountName = CompactString::from(authenticated_as),
                                    );

                                    self.write(b"503 5.5.1 Already authenticated.\r\n").await?;
                                } else if self.data.mail_from.is_some() {
                                    trc::event!(
                                        Smtp(SmtpEvent::AuthNotAllowed),
                                        SpanId = self.data.session_id,
                                    );

                                    self.write(
                                        b"503 5.5.1 AUTH not permitted during a mail transaction.\r\n",
                                    )
                                    .await?;
                                } else if let Some(mut token) =
                                    SaslToken::from_mechanism(mechanism & auth)
                                {
                                    if self
                                        .handle_sasl_response(
                                            &mut token,
                                            initial_response.as_bytes(),
                                        )
                                        .await?
                                    {
                                        state = State::Sasl(LineReceiver::new(token));
                                        continue 'outer;
                                    }
                                } else {
                                    trc::event!(
                                        Smtp(SmtpEvent::AuthMechanismNotSupported),
                                        SpanId = self.data.session_id,
                                    );

                                    self.write(
                                        b"554 5.7.8 Authentication mechanism not supported.\r\n",
                                    )
                                    .await?;
                                }
                            }
                            Request::Noop { .. } => {
                                trc::event!(Smtp(SmtpEvent::Noop), SpanId = self.data.session_id,);

                                self.write(b"250 2.0.0 OK\r\n").await?;
                            }
                            Request::Vrfy { value } => {
                                self.handle_vrfy(value).await?;
                            }
                            Request::Expn { value } => {
                                self.handle_expn(value).await?;
                            }
                            Request::StartTls => {
                                if !self.stream.is_tls() {
                                    if self.instance.acceptor.is_tls() {
                                        trc::event!(
                                            Smtp(SmtpEvent::StartTls),
                                            SpanId = self.data.session_id,
                                        );

                                        self.write(b"220 2.0.0 Ready to start TLS.\r\n").await?;
                                        #[cfg(any(test, stalwart_tests))]
                                        if self.data.helo_domain.contains("badtls") {
                                            return Err(());
                                        }
                                        self.state = State::default();
                                        self.reset_tls();
                                        return Ok(false);
                                    } else {
                                        trc::event!(
                                            Smtp(SmtpEvent::StartTlsUnavailable),
                                            SpanId = self.data.session_id,
                                        );

                                        self.write(b"502 5.7.0 TLS not available.\r\n").await?;
                                    }
                                } else {
                                    trc::event!(
                                        Smtp(SmtpEvent::StartTlsAlready),
                                        SpanId = self.data.session_id,
                                    );

                                    self.write(b"504 5.7.4 Already in TLS mode.\r\n").await?;
                                }
                            }
                            Request::Rset => {
                                trc::event!(Smtp(SmtpEvent::Rset), SpanId = self.data.session_id,);

                                self.reset();
                                self.write(b"250 2.0.0 OK\r\n").await?;
                            }
                            Request::Quit => {
                                trc::event!(Smtp(SmtpEvent::Quit), SpanId = self.data.session_id,);

                                self.write(b"221 2.0.0 Bye.\r\n").await?;
                                return Err(());
                            }
                            Request::Help { .. } => {
                                trc::event!(Smtp(SmtpEvent::Help), SpanId = self.data.session_id,);

                                self.write(b"250 2.0.0 Help can be found at https://stalw.art\r\n")
                                    .await?;
                            }
                            Request::Helo { host } => {
                                if self.instance.protocol == ServerProtocol::Smtp {
                                    self.handle_ehlo(host, false).await?;
                                } else {
                                    trc::event!(
                                        Smtp(SmtpEvent::LhloExpected),
                                        SpanId = self.data.session_id,
                                    );

                                    self.write(b"500 5.5.1 Invalid command: LHLO expected.\r\n")
                                        .await?;
                                }
                            }
                            Request::Lhlo { host } => {
                                if self.instance.protocol == ServerProtocol::Lmtp {
                                    self.handle_ehlo(host, true).await?;
                                } else {
                                    trc::event!(
                                        Smtp(SmtpEvent::EhloExpected),
                                        SpanId = self.data.session_id,
                                    );

                                    self.write(b"502 5.5.1 Invalid command: EHLO expected.\r\n")
                                        .await?;
                                }
                            }
                            cmd @ (Request::Etrn { .. }
                            | Request::Atrn { .. }
                            | Request::Burl { .. }) => {
                                trc::event!(
                                    Smtp(SmtpEvent::CommandNotImplemented),
                                    SpanId = self.data.session_id,
                                    Details = format_compact!("{cmd:?}"),
                                );

                                self.write(b"502 5.5.1 Command not implemented.\r\n")
                                    .await?;
                            }
                        },
                        Err(err) => match err {
                            Error::NeedsMoreData { .. } => break 'outer,
                            Error::UnknownCommand | Error::InvalidResponse { .. } => {
                                // Check for port scanners
                                if !self.is_authenticated() {
                                    match self
                                        .server
                                        .is_scanner_fail2banned(self.data.remote_ip)
                                        .await
                                    {
                                        Ok(true) => {
                                            trc::event!(
                                                Security(SecurityEvent::ScanBan),
                                                SpanId = self.data.session_id,
                                                RemoteIp = self.data.remote_ip,
                                                Reason = "Invalid SMTP command",
                                            );

                                            return Err(());
                                        }
                                        Ok(false) => {}
                                        Err(err) => {
                                            trc::error!(
                                                err.span_id(self.data.session_id)
                                                    .details("Failed to check for fail2ban")
                                            );
                                        }
                                    }
                                }

                                trc::event!(
                                    Smtp(SmtpEvent::InvalidCommand),
                                    SpanId = self.data.session_id,
                                );

                                self.write(b"500 5.5.1 Invalid command.\r\n").await?;
                            }
                            Error::InvalidSenderAddress => {
                                trc::event!(
                                    Smtp(SmtpEvent::InvalidSenderAddress),
                                    SpanId = self.data.session_id,
                                );

                                self.write(b"501 5.1.8 Bad sender's system address.\r\n")
                                    .await?;
                            }
                            Error::InvalidRecipientAddress => {
                                trc::event!(
                                    Smtp(SmtpEvent::InvalidRecipientAddress),
                                    SpanId = self.data.session_id,
                                );

                                self.write(
                                    b"501 5.1.3 Bad destination mailbox address syntax.\r\n",
                                )
                                .await?;
                            }
                            Error::SyntaxError { syntax } => {
                                trc::event!(
                                    Smtp(SmtpEvent::SyntaxError),
                                    SpanId = self.data.session_id,
                                    Details = syntax
                                );

                                if !self.params.ehlo_reject_non_fqdn && syntax.starts_with("EHLO ")
                                {
                                    self.handle_ehlo("null".into(), true).await?
                                } else {
                                    self.write(
                                        format!("501 5.5.2 Syntax error, expected: {syntax}\r\n")
                                            .as_bytes(),
                                    )
                                    .await?;
                                }
                            }
                            Error::InvalidChunk { chunk_size } => {
                                trc::event!(
                                    Smtp(SmtpEvent::SyntaxError),
                                    SpanId = self.data.session_id,
                                    Details = "BDAT chunk-size [LAST]",
                                    Size = chunk_size,
                                );

                                self.fail_chunk();
                                state = State::SkipData(
                                    DummyDataReceiver::new_bdat(chunk_size.unwrap_or(0)),
                                    INVALID_CHUNK,
                                    DataFailure::Chunk { is_last: false },
                                );
                                continue 'outer;
                            }
                            Error::InvalidParameter { param } => {
                                trc::event!(
                                    Smtp(SmtpEvent::InvalidParameter),
                                    SpanId = self.data.session_id,
                                    Name = param
                                );

                                self.write(
                                    format!("501 5.5.4 Invalid parameter {param:?}.\r\n")
                                        .as_bytes(),
                                )
                                .await?;
                            }
                            Error::UnsupportedParameter { param } => {
                                trc::event!(
                                    Smtp(SmtpEvent::UnsupportedParameter),
                                    SpanId = self.data.session_id,
                                    Value = param.clone()
                                );

                                self.write(
                                    format!("504 5.5.4 Unsupported parameter {param:?}.\r\n")
                                        .as_bytes(),
                                )
                                .await?;
                            }
                            Error::ResponseTooLong => {
                                state = State::RequestTooLarge(DummyLineReceiver::default());
                                continue 'outer;
                            }
                        },
                    }
                },
                State::Data(receiver) => {
                    if !self.grow_message_buffer(iter.len()) {
                        state = State::SkipData(
                            DummyDataReceiver::new_data(receiver),
                            INSUFFICIENT_STORAGE,
                            DataFailure::Transaction,
                        );
                        continue 'outer;
                    }

                    let completed = receiver.ingest(&mut iter, &mut self.data.message);
                    let size = self.data.message.len()
                        - usize::from(!completed && receiver.has_pending_cr());
                    if size > self.params.max_message_size {
                        trc::event!(
                            Smtp(SmtpEvent::MessageTooLarge),
                            SpanId = self.data.session_id,
                            Size = size,
                            Limit = self.params.max_message_size,
                        );

                        if completed {
                            self.write_data_responses(MESSAGE_TOO_BIG).await?;
                            self.reset();
                            state = State::default();
                        } else {
                            self.data.message = Vec::new();
                            self.data.message_memory = None;
                            state = State::SkipData(
                                DummyDataReceiver::new_data(receiver),
                                MESSAGE_TOO_BIG,
                                DataFailure::Transaction,
                            );
                        }
                    } else if completed {
                        self.finish_message().await?;
                        state = State::default();
                    } else {
                        break 'outer;
                    }
                }
                State::Bdat {
                    receiver,
                    bytes_left,
                } => {
                    if !self.grow_message_buffer(iter.len().min(*bytes_left)) {
                        let bytes_left = *bytes_left;
                        let is_last = receiver.is_last;
                        self.fail_chunk();
                        state = State::SkipData(
                            DummyDataReceiver::new_bdat(bytes_left),
                            INSUFFICIENT_STORAGE,
                            DataFailure::Chunk { is_last },
                        );
                        continue 'outer;
                    }
                    let available = iter.len();
                    let completed = receiver.ingest(&mut iter, &mut self.data.message);
                    *bytes_left = bytes_left.saturating_sub(available - iter.len());
                    if completed {
                        if receiver.is_last {
                            self.finish_message().await?;
                        } else {
                            self.write(b"250 2.6.0 Chunk accepted.\r\n").await?;
                        }
                        state = State::default();
                    } else {
                        break 'outer;
                    }
                }
                State::Sasl(receiver) => {
                    if receiver.ingest(&mut iter) {
                        if receiver.buf.len() < MAX_LINE_LENGTH {
                            if self
                                .handle_sasl_response(&mut receiver.state, &receiver.buf)
                                .await?
                            {
                                receiver.buf.clear();
                                continue 'outer;
                            }
                        } else {
                            trc::event!(
                                Smtp(SmtpEvent::AuthExchangeTooLong),
                                SpanId = self.data.session_id,
                                Limit = MAX_LINE_LENGTH,
                            );

                            self.auth_error(
                                b"500 5.5.6 Authentication Exchange line is too long.\r\n",
                            )
                            .await?;
                        }
                        state = State::default();
                    } else {
                        break 'outer;
                    }
                }
                State::SkipData(receiver, response, failure) => {
                    if receiver.ingest(&mut iter) {
                        match failure {
                            DataFailure::Chunk { is_last } => {
                                self.data.message = Vec::with_capacity(0);
                                self.data.message_memory = None;
                                if *is_last {
                                    self.write_data_responses(response).await?;
                                } else {
                                    self.write(response).await?;
                                }
                            }
                            DataFailure::Transaction => {
                                self.write_data_responses(response).await?;
                                self.reset();
                            }
                        }
                        state = State::default();
                    } else {
                        break 'outer;
                    }
                }
                State::RequestTooLarge(receiver) => {
                    if receiver.ingest(&mut iter) {
                        trc::event!(
                            Smtp(SmtpEvent::RequestTooLarge),
                            SpanId = self.data.session_id,
                        );

                        self.write(b"554 5.3.4 Line is too long.\r\n").await?;
                        state = State::default();
                    } else {
                        break 'outer;
                    }
                }
                State::None | State::Accepted(_) => unreachable!(),
            }
        }
        self.state = state;

        Ok(true)
    }

    fn bdat_required(&self) -> Option<&'static [u8]> {
        if self.has_chunks() {
            Some(b"503 5.5.1 DATA is not allowed after BDAT.\r\n")
        } else if self
            .data
            .mail_from
            .as_ref()
            .is_some_and(|mail_from| mail_from.flags & MAIL_BODY_BINARYMIME != 0)
        {
            Some(b"503 5.5.1 BINARYMIME messages require BDAT.\r\n")
        } else {
            None
        }
    }

    fn grow_message_buffer(&mut self, incoming: usize) -> bool {
        let required = self.data.message.len().saturating_add(incoming);
        let capacity = self.data.message.capacity();
        if required <= capacity {
            return true;
        }

        let target = if capacity == 0 {
            self.data
                .message_size
                .clamp(MIN_DATA_BUFFER, MEMORY_STEP as usize)
        } else {
            capacity.saturating_mul(2)
        }
        .min(self.params.max_message_size)
        .max(required);
        if let Some(memory) = &mut self.data.message_memory
            && !memory.reserve_to(target as u64)
        {
            trc::event!(
                Limit(LimitEvent::MemoryBudget),
                SpanId = self.data.session_id,
                Size = target,
                Limit = memory.limit(),
            );
            self.data.message = Vec::new();
            self.data.message_memory = None;
            return false;
        }

        self.data
            .message
            .reserve_exact(target - self.data.message.len());
        true
    }

    async fn finish_message(&mut self) -> Result<(), ()> {
        let response = self.queue_message(MessageOrigin::Client).await;
        if !response.reply.is_empty() {
            self.write_data_responses(&response.reply).await?;
        }
        if response.disconnect {
            return Err(());
        }
        self.reset();
        Ok(())
    }

    pub async fn write_filter_response(&mut self, response: FilterResponse) -> Result<(), ()> {
        if !response.message.is_empty() {
            self.write(response.message.as_bytes()).await?;
        }
        if response.disconnect { Err(()) } else { Ok(()) }
    }

    async fn write_data_responses(&mut self, response: &[u8]) -> Result<(), ()> {
        let count = if self.instance.protocol == ServerProtocol::Smtp {
            1
        } else {
            self.data.rcpt_oks
        };
        match count {
            0 => return Ok(()),
            1 => return self.write(response).await,
            _ => {}
        }

        let per_write = (MAX_BATCHED_RESPONSE / response.len().max(1)).clamp(1, count);
        let batch = response.repeat(per_write);
        let mut remaining = count;
        while remaining > 0 {
            let chunk = remaining.min(per_write);
            self.write(batch.get(..chunk * response.len()).unwrap_or_default())
                .await?;
            remaining -= chunk;
        }
        Ok(())
    }
}

impl<T: AsyncWrite + AsyncRead + Unpin> Session<T> {
    pub fn has_chunks(&self) -> bool {
        self.data.message_memory.is_some()
    }

    pub fn reset(&mut self) {
        self.data.mail_from = None;
        self.data.spf_mail_from = None;
        self.data.rcpt_to.clear();
        self.data.message = Vec::with_capacity(0);
        self.data.message_memory = None;
        self.data.message_size = 0;
        self.data.priority = 0;
        self.data.delivery_by = 0;
        self.data.future_release = 0;
        self.data.rcpt_oks = 0;
    }

    fn fail_chunk(&mut self) {
        let rcpt_oks = self.data.rcpt_oks;
        self.reset();
        self.data.rcpt_oks = rcpt_oks;
    }

    pub fn reset_tls(&mut self) {
        self.reset();
        self.data.helo_domain.clear();
        self.data.spf_ehlo = None;
        self.data.authenticated_as = None;
        self.data.access_token = None;
    }

    #[inline(always)]
    pub async fn write(&mut self, bytes: &[u8]) -> Result<(), ()> {
        let result = ready_or_timeout(self.params.timeout, async {
            match self.stream.write_all(bytes).await {
                Ok(_) => match self.stream.flush().await {
                    Ok(_) => {
                        trc::event!(
                            Smtp(SmtpEvent::RawOutput),
                            SpanId = self.data.session_id,
                            Size = bytes.len(),
                            Contents = trc::Value::from_maybe_string(bytes),
                        );

                        Ok(())
                    }
                    Err(err) => {
                        trc::event!(
                            Network(NetworkEvent::FlushError),
                            SpanId = self.data.session_id,
                            Reason = err.to_compact_string(),
                        );
                        Err(())
                    }
                },
                Err(err) => {
                    trc::event!(
                        Network(NetworkEvent::WriteError),
                        SpanId = self.data.session_id,
                        Reason = err.to_compact_string(),
                    );

                    Err(())
                }
            }
        })
        .await;

        result.unwrap_or_else(|| {
            trc::event!(
                Network(NetworkEvent::Timeout),
                SpanId = self.data.session_id,
                CausedBy = trc::location!()
            );
            Err(())
        })
    }

    #[inline(always)]
    pub async fn read(&mut self, bytes: &mut Vec<u8>) -> Result<usize, ()> {
        bytes.clear();
        match self.stream.read_buf(bytes).await {
            Ok(len) => {
                trc::event!(
                    Smtp(SmtpEvent::RawInput),
                    SpanId = self.data.session_id,
                    Size = len,
                    Contents = CompactString::from(String::from_utf8_lossy(
                        bytes.get(0..len).unwrap_or_default()
                    )),
                );

                Ok(len)
            }
            Err(err) => {
                trc::event!(
                    Network(NetworkEvent::ReadError),
                    SpanId = self.data.session_id,
                    Reason = err.to_compact_string(),
                );

                Err(())
            }
        }
    }
}

impl<T: SessionStream> ResolveVariable for Session<T> {
    fn resolve_variable<'a>(
        &'a self,
        variable: ExpressionVariable,
        arena: &'a Bump,
    ) -> Variable<'a> {
        match variable {
            ExpressionVariable::Rcpt => self
                .data
                .rcpt_to
                .last()
                .map(|r| r.address_lcase.as_str())
                .unwrap_or_default()
                .into(),
            ExpressionVariable::RcptDomain => self
                .data
                .rcpt_to
                .last()
                .map(|r| r.domain.as_str())
                .unwrap_or_default()
                .into(),
            ExpressionVariable::Recipients => Variable::Array(
                arena.alloc_slice_fill_iter(
                    self.data
                        .rcpt_to
                        .iter()
                        .map(|r| Variable::String(r.address_lcase.as_str())),
                ),
            ),
            ExpressionVariable::Sender => self
                .data
                .mail_from
                .as_ref()
                .map(|m| m.address_lcase.as_str())
                .unwrap_or_default()
                .into(),
            ExpressionVariable::SenderDomain => self
                .data
                .mail_from
                .as_ref()
                .map(|m| m.domain.as_str())
                .unwrap_or_default()
                .into(),
            ExpressionVariable::HeloDomain => self.data.helo_domain.as_str().into(),
            ExpressionVariable::AuthenticatedAs => {
                self.authenticated_as().unwrap_or_default().into()
            }
            ExpressionVariable::Listener => self.instance.id.as_str().into(),
            ExpressionVariable::RemoteIp => self.data.remote_ip_str.as_str().into(),
            ExpressionVariable::RemotePort => self.data.remote_port.into(),
            ExpressionVariable::LocalIp => self.data.local_ip_str.as_str().into(),
            ExpressionVariable::LocalPort => self.data.local_port.into(),
            ExpressionVariable::IsTls => self.stream.is_tls().into(),
            ExpressionVariable::Priority => self.data.priority.into(),
            ExpressionVariable::Protocol => self.instance.protocol.as_str().into(),
            ExpressionVariable::Asn => self
                .data
                .asn_geo_data
                .asn
                .as_ref()
                .map(|a| a.id)
                .unwrap_or_default()
                .into(),
            ExpressionVariable::Country => self
                .data
                .asn_geo_data
                .country
                .as_deref()
                .unwrap_or_default()
                .into(),
            _ => Variable::default(),
        }
    }
}
