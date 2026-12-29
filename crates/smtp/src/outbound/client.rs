/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::session::SessionParams;
use crate::{
    outbound::error::{AssertReply, ClientError, ClientResult},
    queue::{Error, ErrorDetails, HostResponse, MessageWrapper, Status},
};
use common::{
    Server,
    network::{CLOSE_TIMEOUT, ready_or_timeout},
};
use compact_str::format_compact;
use directory::Credentials;
use encodify::base64::STANDARD;
use memchr::memchr_iter;
use rustls::ClientConnection;
use rustls_pki_types::ServerName;
use smtp_proto::{
    AUTH_LOGIN, AUTH_OAUTHBEARER, AUTH_PLAIN, AUTH_XOAUTH2, EXT_START_TLS, EhloResponse, Response,
    response::{generate::BitToString, parser::ResponseReceiver},
};
use std::{
    borrow::Cow,
    net::{IpAddr, SocketAddr},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpSocket, TcpStream},
};
use tokio_rustls::{TlsConnector, client::TlsStream};
use trc::DeliveryEvent;
use types::blob_hash::BlobHash;

const READ_BUFFER_SIZE: usize = 8192;
const WRITE_BUFFER_SIZE: usize = 65536;
const WRITE_PREFIX_SIZE: usize = 16384;
const END_OF_DATA: &[u8] = b".\r\n";
const LINE_END_OF_DATA: &[u8] = b"\r\n.\r\n";
const CRLF: &str = "\r\n";
const MAX_COMMAND_LENGTH: usize = 512;
const REDACTED: &str = "[redacted]";
const ECHO_PREFIX_LENGTH: usize = 16;

pub struct SmtpClient<T: AsyncRead + AsyncWrite> {
    pub stream: T,
    pub timeout: Duration,
    pub session_id: u64,
    buf: Box<[u8]>,
    buf_pos: usize,
    buf_len: usize,
    out_buf: Vec<u8>,
}

impl<T: AsyncRead + AsyncWrite + Unpin> SmtpClient<T> {
    pub async fn authenticate(
        &mut self,
        credentials: &Credentials,
        capabilities: impl AsRef<EhloResponse<String>>,
    ) -> ClientResult<&mut Self> {
        let capabilities = capabilities.as_ref();
        let mut available_mechanisms = match &credentials {
            Credentials::Basic { .. } => AUTH_LOGIN | AUTH_PLAIN,
            Credentials::Bearer { .. } => AUTH_OAUTHBEARER | AUTH_XOAUTH2,
        } & capabilities.auth_mechanisms;

        // Try authenticating from most secure to least secure
        let mut has_err = None;
        let mut has_failed = false;

        while available_mechanisms != 0 && !has_failed {
            let mechanism = 1 << ((63 - available_mechanisms.leading_zeros()) as u64);
            available_mechanisms ^= mechanism;
            match self.auth(mechanism, credentials).await {
                Ok(_) => {
                    return Ok(self);
                }
                Err(err) => match err {
                    ClientError::UnexpectedReply(reply) => {
                        has_failed = reply.code() == 535;
                        has_err = reply.into();
                    }
                    ClientError::UnsupportedAuthMechanism => (),
                    _ => return Err(err),
                },
            }
        }

        if let Some(has_err) = has_err {
            Err(ClientError::AuthenticationFailed(has_err))
        } else {
            Err(ClientError::UnsupportedAuthMechanism)
        }
    }

    pub(crate) async fn auth(
        &mut self,
        mechanism: u64,
        credentials: &Credentials,
    ) -> ClientResult<()> {
        let mut command = format!("AUTH {}", mechanism.to_mechanism());
        let mut response = String::new();
        let mut is_pending = false;
        let mut reply = if (mechanism & (AUTH_PLAIN | AUTH_XOAUTH2 | AUTH_OAUTHBEARER)) != 0 {
            encode_credentials(credentials, mechanism, "", &mut response)?;
            let visible_len = command.len() + 1;
            if visible_len + response.len() + CRLF.len() <= MAX_COMMAND_LENGTH {
                command.push(' ');
                command.push_str(&response);
                command.push_str(CRLF);
                self.cmd_redacted(&command, visible_len).await?
            } else {
                is_pending = true;
                command.push_str(CRLF);
                self.cmd(&command).await?
            }
        } else {
            command.push_str(CRLF);
            self.cmd(&command).await?
        };

        for _ in 0..3 {
            match reply.code() {
                334 => {
                    command.clear();
                    if std::mem::take(&mut is_pending) {
                        command.push_str(&response);
                    } else if mechanism == AUTH_LOGIN {
                        response.clear();
                        encode_credentials(credentials, mechanism, reply.message(), &mut response)?;
                        command.push_str(&response);
                    } else {
                        encode_credentials(credentials, mechanism, reply.message(), &mut command)?;
                    }
                    command.push_str(CRLF);
                    reply = self.cmd_redacted(&command, 0).await?;
                }
                235 => {
                    return Ok(());
                }
                _ => break,
            }
        }

        let echo = response.get(..ECHO_PREFIX_LENGTH).unwrap_or(&response);
        if !echo.is_empty() && reply.message.contains(echo) {
            reply.message = REDACTED.into();
        }
        Err(ClientError::UnexpectedReply(Box::new(reply)))
    }

    pub async fn read_greeting(
        &mut self,
        hostname: &str,
    ) -> Result<(), Status<HostResponse<Box<str>>, ErrorDetails>> {
        tokio::time::timeout(self.timeout, self.read())
            .await
            .map_err(|_| Status::timeout(hostname, "reading greeting"))?
            .and_then(|r| r.assert_code(220))
            .map_err(|err| Status::from_smtp_error(hostname, "", err))
    }

    pub async fn read_smtp_data_response(
        &mut self,
        hostname: &str,
        bdat_cmd: &Option<String>,
    ) -> Result<Response<String>, Status<HostResponse<Box<str>>, ErrorDetails>> {
        tokio::time::timeout(self.timeout, self.read())
            .await
            .map_err(|_| Status::timeout(hostname, "reading SMTP DATA response"))?
            .map_err(|err| {
                Status::from_smtp_error(hostname, bdat_cmd.as_deref().unwrap_or("DATA"), err)
            })
    }

    pub async fn read_lmtp_data_response(
        &mut self,
        hostname: &str,
        num_responses: usize,
    ) -> Result<Vec<Response<Box<str>>>, Status<HostResponse<Box<str>>, ErrorDetails>> {
        tokio::time::timeout(self.timeout, async { self.read_many(num_responses).await })
            .await
            .map_err(|_| Status::timeout(hostname, "reading LMTP DATA responses"))?
            .map_err(|err| Status::from_smtp_error(hostname, "", err))
    }

    pub async fn write_chunks(&mut self, chunks: &[&[u8]]) -> Result<(), ClientError> {
        for chunk in chunks {
            self.write_buffered(chunk)
                .await
                .map_err(ClientError::from)?;
        }
        self.flush_buffered().await.map_err(ClientError::from)
    }

    async fn write_buffered(&mut self, bytes: &[u8]) -> tokio::io::Result<()> {
        if bytes.len() >= WRITE_BUFFER_SIZE {
            if !self.out_buf.is_empty() {
                let prefix = WRITE_PREFIX_SIZE.saturating_sub(self.out_buf.len());
                let (head, rest) = bytes.split_at_checked(prefix).unwrap_or((bytes, &[]));
                self.out_buf.extend_from_slice(head);
                self.stream.write_all(&self.out_buf).await?;
                self.out_buf.clear();
                return self.stream.write_all(rest).await;
            }
            return self.stream.write_all(bytes).await;
        }
        let room = WRITE_BUFFER_SIZE.saturating_sub(self.out_buf.len());
        let Some((head, rest)) = bytes.split_at_checked(room) else {
            self.out_buf.extend_from_slice(bytes);
            return Ok(());
        };
        self.out_buf.extend_from_slice(head);
        self.stream.write_all(&self.out_buf).await?;
        self.out_buf.clear();
        self.out_buf.extend_from_slice(rest);
        Ok(())
    }

    async fn flush_buffered(&mut self) -> tokio::io::Result<()> {
        if !self.out_buf.is_empty() {
            self.stream.write_all(&self.out_buf).await?;
            self.out_buf.clear();
        }
        self.stream.flush().await
    }

    pub async fn send_message(
        &mut self,
        message: &MessageWrapper,
        rcpt_headers: Option<&[u8]>,
        bdat_cmd: &mut Option<String>,
        params: &SessionParams<'_>,
    ) -> Result<(), Status<HostResponse<Box<str>>, ErrorDetails>> {
        let recipient_blob;
        let raw_message = match params.recipient_blob {
            Some(blob) => {
                recipient_blob = message.read_blob(params.server, &blob.hash).await?;
                recipient_blob.as_slice()
            }
            None => params
                .message_blob
                .get_or_try_init(|| message.read_blob(params.server, &message.message.blob_hash))
                .await?
                .as_slice(),
        };

        tokio::time::timeout(params.conn_strategy.timeout_data, async {
            if let Some(bdat_cmd) = bdat_cmd {
                *bdat_cmd = format!(
                    "BDAT {} LAST\r\n",
                    raw_message.len() + rcpt_headers.map(|h| h.len()).unwrap_or(0)
                );

                trc::event!(
                    Delivery(DeliveryEvent::RawOutput),
                    SpanId = self.session_id,
                    Contents = bdat_cmd.clone(),
                    Size = bdat_cmd.len()
                );

                let chunks = if let Some(rcpt_headers) = rcpt_headers {
                    &[bdat_cmd.as_bytes(), rcpt_headers, raw_message][..]
                } else {
                    &[bdat_cmd.as_bytes(), raw_message][..]
                };

                self.write_chunks(chunks).await
            } else {
                trc::event!(
                    Delivery(DeliveryEvent::RawOutput),
                    SpanId = self.session_id,
                    Contents = "DATA\r\n",
                    Size = 6
                );

                self.write_chunks(&[b"DATA\r\n"]).await?;
                self.read().await?.assert_code(354)?;
                if let Some(rcpt_headers) = rcpt_headers {
                    self.write_buffered(rcpt_headers)
                        .await
                        .map_err(ClientError::from)?;
                }
                self.write_message(raw_message)
                    .await
                    .map_err(ClientError::from)
            }
        })
        .await
        .map_err(|_| Status::timeout(params.hostname, "sending message"))?
        .map_err(|err| {
            Status::from_smtp_error(params.hostname, bdat_cmd.as_deref().unwrap_or("DATA"), err)
        })
    }

    pub async fn say_helo(
        &mut self,
        params: &SessionParams<'_>,
    ) -> Result<EhloResponse<String>, Status<HostResponse<Box<str>>, ErrorDetails>> {
        let cmd = if params.is_smtp {
            format!("EHLO {}\r\n", params.local_hostname)
        } else {
            format!("LHLO {}\r\n", params.local_hostname)
        };

        trc::event!(
            Delivery(DeliveryEvent::RawOutput),
            SpanId = self.session_id,
            Contents = cmd.clone(),
            Size = cmd.len()
        );

        tokio::time::timeout(params.conn_strategy.timeout_ehlo, async {
            self.stream.write_all(cmd.as_bytes()).await?;
            self.stream.flush().await?;
            self.read_ehlo().await
        })
        .await
        .map_err(|_| Status::timeout(params.hostname, "reading EHLO response"))?
        .map_err(|err| Status::from_smtp_error(params.hostname, &cmd, err))
    }

    pub async fn quit(mut self: SmtpClient<T>) {
        trc::event!(
            Delivery(DeliveryEvent::RawOutput),
            SpanId = self.session_id,
            Contents = "QUIT\r\n",
            Size = 6
        );

        let _ = tokio::time::timeout(Duration::from_secs(10), async {
            if self.stream.write_all(b"QUIT\r\n").await.is_ok() && self.stream.flush().await.is_ok()
            {
                let mut buf = [0u8; 128];
                let _ = self.stream.read(&mut buf).await;
            }
        })
        .await;
        ready_or_timeout(CLOSE_TIMEOUT, self.stream.shutdown()).await;
    }

    pub async fn read_ehlo(&mut self) -> ClientResult<EhloResponse<String>> {
        self.discard_buffered();
        let mut len = 0;

        loop {
            let unread = self.buf.get_mut(len..).unwrap_or_default();
            if unread.is_empty() {
                return Err(ClientError::UnparseableReply);
            }
            let br = self.stream.read(unread).await?;
            if br == 0 {
                return Err(ClientError::UnparseableReply);
            }

            trc::event!(
                Delivery(DeliveryEvent::RawInput),
                SpanId = self.session_id,
                Contents = trc::Value::from_maybe_string(unread.get(..br).unwrap_or_default()),
                Size = br,
            );

            len += br;
            let mut iter = self.buf.get(..len).unwrap_or_default().iter();

            match EhloResponse::parse(&mut iter) {
                Ok(reply) => return Ok(reply),
                Err(smtp_proto::Error::NeedsMoreData { .. }) => (),
                Err(smtp_proto::Error::InvalidResponse { code }) => {
                    match ResponseReceiver::from_code(code).parse(&mut iter) {
                        Ok(response) => {
                            return Err(ClientError::UnexpectedReply(Box::new(response)));
                        }
                        Err(smtp_proto::Error::NeedsMoreData { .. }) => (),
                        Err(_) => return Err(ClientError::UnparseableReply),
                    }
                }
                Err(_) => return Err(ClientError::UnparseableReply),
            }
        }
    }

    pub async fn read(&mut self) -> ClientResult<Response<String>> {
        self.discard_buffered();
        self.read_buffered().await
    }

    pub async fn read_many(&mut self, num: usize) -> ClientResult<Vec<Response<Box<str>>>> {
        self.discard_buffered();
        let mut response = Vec::with_capacity(num);
        while response.len() < num {
            response.push(self.read_buffered().await?.into_box());
        }
        Ok(response)
    }

    async fn read_buffered(&mut self) -> ClientResult<Response<String>> {
        let mut parser = ResponseReceiver::default();

        loop {
            if self.buf_pos >= self.buf_len {
                let br = self.stream.read(&mut self.buf).await?;
                if br == 0 {
                    return Err(ClientError::UnparseableReply);
                }

                trc::event!(
                    Delivery(DeliveryEvent::RawInput),
                    SpanId = self.session_id,
                    Contents =
                        trc::Value::from_maybe_string(self.buf.get(..br).unwrap_or_default()),
                    Size = br
                );

                self.buf_pos = 0;
                self.buf_len = br;
            }

            let pending = self.buf.get(self.buf_pos..self.buf_len).unwrap_or_default();
            let mut iter = pending.iter();
            let result = parser.parse(&mut iter);
            self.buf_pos = self.buf_len - iter.as_slice().len();

            match result {
                Ok(reply) => return Ok(reply),
                Err(smtp_proto::Error::NeedsMoreData { .. }) => (),
                Err(_) => return Err(ClientError::UnparseableReply),
            }
        }
    }

    fn discard_buffered(&mut self) {
        self.buf_pos = 0;
        self.buf_len = 0;
    }

    /// Sends a command to the SMTP server and waits for a reply.
    pub async fn cmd(&mut self, cmd: impl AsRef<[u8]>) -> ClientResult<Response<String>> {
        let cmd = cmd.as_ref();

        trc::event!(
            Delivery(DeliveryEvent::RawOutput),
            SpanId = self.session_id,
            Contents = trc::Value::from_maybe_string(cmd),
            Size = cmd.len()
        );

        self.exchange(cmd).await
    }

    async fn cmd_redacted(
        &mut self,
        cmd: &str,
        visible_len: usize,
    ) -> ClientResult<Response<String>> {
        let contents = format_compact!(
            "{}{REDACTED}{CRLF}",
            cmd.get(..visible_len).unwrap_or_default()
        );
        trc::event!(
            Delivery(DeliveryEvent::RawOutput),
            SpanId = self.session_id,
            Size = contents.len(),
            Contents = contents
        );

        self.exchange(cmd.as_bytes()).await
    }

    async fn exchange(&mut self, cmd: &[u8]) -> ClientResult<Response<String>> {
        self.discard_buffered();
        tokio::time::timeout(self.timeout, async {
            self.stream.write_all(cmd).await?;
            self.stream.flush().await?;
            self.read_buffered().await
        })
        .await
        .map_err(|_| ClientError::Timeout)?
    }

    pub async fn read_pipelined(&mut self) -> ClientResult<Response<String>> {
        tokio::time::timeout(self.timeout, self.read_buffered())
            .await
            .map_err(|_| ClientError::Timeout)?
    }

    pub async fn write_message(&mut self, message: &[u8]) -> tokio::io::Result<()> {
        // Transparency procedure
        // As per RFC 5322bis, section 2.3:
        // CR and LF MUST only occur together as CRLF; they MUST NOT appear
        // independently in the body.
        // For this reason, we apply the transparency procedure when there is
        // a CR or LF followed by a dot, or a dot that starts the message.

        let end_of_data = if message.is_empty() || message.ends_with(b"\r\n") {
            END_OF_DATA
        } else {
            LINE_END_OF_DATA
        };

        trc::event!(
            Delivery(DeliveryEvent::RawOutput),
            SpanId = self.session_id,
            Contents = "[message]",
            Size = message.len() + end_of_data.len()
        );

        let mut last_pos = 0;
        for pos in memchr_iter(b'.', message) {
            if matches!(
                message.get(..pos).and_then(<[u8]>::last),
                None | Some(b'\n' | b'\r')
            ) && let Some(bytes) = message.get(last_pos..pos)
            {
                self.write_buffered(bytes).await?;
                self.write_buffered(b".").await?;
                last_pos = pos;
            }
        }
        if let Some(bytes) = message.get(last_pos..) {
            self.write_buffered(bytes).await?;
        }
        self.write_buffered(end_of_data).await?;
        self.flush_buffered().await
    }
}

impl SmtpClient<TcpStream> {
    /// Upgrade the connection to TLS.
    pub async fn start_tls(
        mut self,
        tls_connector: &TlsConnector,
        hostname: &str,
    ) -> ClientResult<SmtpClient<TlsStream<TcpStream>>> {
        // Send STARTTLS command
        self.cmd(b"STARTTLS\r\n")
            .await?
            .assert_positive_completion()?;

        self.into_tls(tls_connector, hostname).await
    }

    pub async fn into_tls(
        self,
        tls_connector: &TlsConnector,
        hostname: &str,
    ) -> ClientResult<SmtpClient<TlsStream<TcpStream>>> {
        tokio::time::timeout(self.timeout, async {
            Ok(SmtpClient {
                stream: tls_connector
                    .connect(
                        ServerName::try_from(hostname)
                            .map_err(|_| ClientError::InvalidTLSName)?
                            .to_owned(),
                        self.stream,
                    )
                    .await
                    .map_err(|err| {
                        let kind = err.kind();
                        if let Some(inner) = err.into_inner() {
                            match inner.downcast::<rustls::Error>() {
                                Ok(error) => ClientError::Tls(error),
                                Err(error) => ClientError::Io(std::io::Error::new(kind, error)),
                            }
                        } else {
                            ClientError::Io(std::io::Error::new(kind, "Unspecified"))
                        }
                    })?,
                timeout: self.timeout,
                session_id: self.session_id,
                buf: self.buf,
                buf_pos: 0,
                buf_len: 0,
                out_buf: Vec::new(),
            })
        })
        .await
        .map_err(|_| ClientError::Timeout)?
    }
}

impl SmtpClient<TcpStream> {
    /// Connects to a remote host address
    pub async fn connect(
        remote_addr: SocketAddr,
        timeout: Duration,
        session_id: u64,
    ) -> ClientResult<Self> {
        tokio::time::timeout(timeout, async {
            let stream = TcpStream::connect(remote_addr).await?;
            let _ = stream.set_nodelay(true);
            Ok(SmtpClient {
                stream,
                timeout,
                session_id,
                buf: vec![0u8; READ_BUFFER_SIZE].into_boxed_slice(),
                buf_pos: 0,
                buf_len: 0,
                out_buf: Vec::new(),
            })
        })
        .await
        .map_err(|_| ClientError::Timeout)?
    }

    /// Connects to a remote host address using the provided local IP
    pub async fn connect_using(
        local_ip: IpAddr,
        remote_addr: SocketAddr,
        timeout: Duration,
        session_id: u64,
    ) -> ClientResult<Self> {
        tokio::time::timeout(timeout, async {
            let socket = if local_ip.is_ipv4() {
                TcpSocket::new_v4()?
            } else {
                TcpSocket::new_v6()?
            };
            socket.bind(SocketAddr::new(local_ip, 0))?;
            let stream = socket.connect(remote_addr).await?;
            let _ = stream.set_nodelay(true);

            Ok(SmtpClient {
                stream,
                timeout,
                session_id,
                buf: vec![0u8; READ_BUFFER_SIZE].into_boxed_slice(),
                buf_pos: 0,
                buf_len: 0,
                out_buf: Vec::new(),
            })
        })
        .await
        .map_err(|_| ClientError::Timeout)?
    }

    pub async fn try_start_tls(
        mut self,
        tls_connector: &TlsConnector,
        hostname: &str,
        capabilities: &EhloResponse<String>,
    ) -> StartTlsResult {
        if capabilities.has_capability(EXT_START_TLS) {
            match self.cmd("STARTTLS\r\n").await {
                Ok(response) => {
                    if response.code() == 220 {
                        match self.into_tls(tls_connector, hostname).await {
                            Ok(smtp_client) => StartTlsResult::Success { smtp_client },
                            Err(error) => StartTlsResult::Error { error },
                        }
                    } else {
                        StartTlsResult::Unavailable {
                            response: response.into_box().into(),
                            smtp_client: self,
                        }
                    }
                }
                Err(error) => StartTlsResult::Error { error },
            }
        } else {
            StartTlsResult::Unavailable {
                smtp_client: self,
                response: None,
            }
        }
    }
}

fn encode_credentials(
    credentials: &Credentials,
    mechanism: u64,
    challenge: &str,
    out: &mut String,
) -> ClientResult<()> {
    let response: Cow<'_, str> = match (mechanism, credentials) {
        (
            AUTH_PLAIN,
            Credentials::Basic {
                username, secret, ..
            },
        ) => format!("\u{0}{}\u{0}{}", username, secret).into(),
        (
            AUTH_LOGIN,
            Credentials::Basic {
                username, secret, ..
            },
        ) => {
            let challenge = STANDARD.decode(challenge)?;

            if b"user name"
                .eq_ignore_ascii_case(challenge.get(0..9).ok_or(ClientError::InvalidChallenge)?)
                || b"username".eq_ignore_ascii_case(
                    // Because Google makes its own standards
                    challenge.get(0..8).ok_or(ClientError::InvalidChallenge)?,
                )
            {
                username.as_str().into()
            } else if b"password"
                .eq_ignore_ascii_case(challenge.get(0..8).ok_or(ClientError::InvalidChallenge)?)
            {
                secret.as_str().into()
            } else {
                return Err(ClientError::InvalidChallenge);
            }
        }

        (AUTH_XOAUTH2, Credentials::Bearer { .. }) if !challenge.is_empty() => "".into(),
        (AUTH_OAUTHBEARER, Credentials::Bearer { .. }) if !challenge.is_empty() => "\x01".into(),
        (AUTH_XOAUTH2, Credentials::Bearer { token, username }) => format!(
            "user={}\x01auth=Bearer {}\x01\x01",
            username.as_deref().unwrap_or_default(),
            token
        )
        .into(),
        (AUTH_OAUTHBEARER, Credentials::Bearer { token, username }) => {
            let mut response =
                String::with_capacity(token.len() + username.as_ref().map_or(0, String::len) + 24);
            response.push_str("n,");
            if let Some(username) = username {
                response.push_str("a=");
                for ch in username.chars() {
                    match ch {
                        ',' => response.push_str("=2C"),
                        '=' => response.push_str("=3D"),
                        ch => response.push(ch),
                    }
                }
            }
            response.push_str(",\x01auth=Bearer ");
            response.push_str(token);
            response.push_str("\x01\x01");
            response.into()
        }
        _ => return Err(ClientError::UnsupportedAuthMechanism),
    };
    STANDARD.encode_append(response.as_bytes(), out);
    Ok(())
}

impl SmtpClient<TlsStream<TcpStream>> {
    pub fn tls_connection(&self) -> &ClientConnection {
        self.stream.get_ref().1
    }
}

#[allow(clippy::large_enum_variant)]
pub enum StartTlsResult {
    Success {
        smtp_client: SmtpClient<TlsStream<TcpStream>>,
    },
    Error {
        error: ClientError,
    },
    Unavailable {
        response: Option<Response<Box<str>>>,
        smtp_client: SmtpClient<TcpStream>,
    },
}

pub(crate) trait BoxResponse {
    fn into_box(self) -> Response<Box<str>>;
}

impl BoxResponse for Response<String> {
    fn into_box(self) -> Response<Box<str>> {
        Response {
            code: self.code,
            esc: self.esc,
            message: self.message.into_boxed_str(),
        }
    }
}

pub(crate) fn from_mail_send_error(error: &ClientError) -> trc::Error {
    let event = trc::EventType::Smtp(trc::SmtpEvent::Error).into_err();
    match error {
        ClientError::Io(err) => event.details("I/O Error").reason(err),
        ClientError::Tls(err) => event.details("TLS Error").reason(err),
        ClientError::Base64(err) => event.details("Base64 Error").reason(err),
        ClientError::InvalidChallenge => event
            .details("SMTP Authentication Error")
            .reason("Invalid Challenge"),
        ClientError::UnparseableReply => event.details("Unparseable SMTP Reply"),
        ClientError::UnexpectedReply(reply) => event
            .details("Unexpected SMTP Response")
            .ctx(trc::Key::Code, reply.code)
            .ctx(trc::Key::Reason, reply.message.clone()),
        ClientError::AuthenticationFailed(reply) => event
            .details("SMTP Authentication Failed")
            .ctx(trc::Key::Code, reply.code)
            .ctx(trc::Key::Reason, reply.message.clone()),
        ClientError::InvalidTLSName => event.details("Invalid TLS Name"),
        ClientError::MissingCredentials => event.details("Missing Authentication Credentials"),
        ClientError::MissingMailFrom => event.details("Missing Message Sender"),
        ClientError::MissingRcptTo => event.details("Missing Message Recipients"),
        ClientError::UnsupportedAuthMechanism => {
            event.details("Unsupported Authentication Mechanism")
        }
        ClientError::Timeout => event.details("Connection Timeout"),
        ClientError::MissingStartTls => event.details("STARTTLS not available"),
    }
}

pub(crate) fn from_error_status(err: &Status<HostResponse<Box<str>>, ErrorDetails>) -> trc::Error {
    match err {
        Status::Scheduled | Status::Completed(_) => {
            trc::EventType::Smtp(trc::SmtpEvent::Error).into_err()
        }
        Status::TemporaryFailure(err) | Status::PermanentFailure(err) => {
            from_error_details(&err.details)
        }
    }
}

pub(crate) fn from_error_details(err: &Error) -> trc::Error {
    let event = trc::EventType::Smtp(trc::SmtpEvent::Error).into_err();
    match err {
        Error::DnsError(err) => event.details("DNS Error").reason(err),
        Error::UnexpectedResponse(reply) => event
            .details("Unexpected SMTP Response")
            .ctx(trc::Key::Code, reply.response.code)
            .ctx(trc::Key::Command, reply.command.clone())
            .ctx(trc::Key::Reason, reply.response.message.clone()),
        Error::ConnectionError(err) => event
            .details("Connection Error")
            .ctx(trc::Key::Reason, err.clone()),
        Error::TlsError(err) => event
            .details("TLS Error")
            .ctx(trc::Key::Reason, err.clone()),
        Error::DaneError(err) => event
            .details("DANE Error")
            .ctx(trc::Key::Reason, err.clone()),
        Error::MtaStsError(err) => event.details("MTA-STS Error").reason(err),
        Error::EncryptionError(err) => event.details("Encryption Error").reason(err),
        Error::RateLimited => event.details("Rate Limited"),
        Error::ConcurrencyLimited => event.details("Concurrency Limited"),
        Error::Io(err) => event.details("I/O Error").reason(err),
    }
}

impl MessageWrapper {
    async fn read_blob(
        &self,
        server: &Server,
        hash: &BlobHash,
    ) -> Result<Vec<u8>, Status<HostResponse<Box<str>>, ErrorDetails>> {
        match server.get_blob(hash.as_slice(), 0..usize::MAX).await {
            Ok(Some(raw_message)) => Ok(raw_message),
            Ok(None) => {
                trc::event!(
                    Queue(trc::QueueEvent::BlobNotFound),
                    SpanId = self.span_id,
                    BlobId = hash.to_hex(),
                    CausedBy = trc::location!()
                );
                Err(Status::TemporaryFailure(Box::new(ErrorDetails {
                    entity: "localhost".into(),
                    details: Error::Io("Queue system error.".into()),
                })))
            }
            Err(err) => {
                trc::error!(
                    err.span_id(self.span_id)
                        .details("Failed to fetch blobId")
                        .caused_by(trc::location!())
                );

                Err(Status::TemporaryFailure(Box::new(ErrorDetails {
                    entity: "localhost".into(),
                    details: Error::Io("Queue system error.".into()),
                })))
            }
        }
    }
}

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../../stalwart-tests/unit/smtp/src/outbound/client/tests.rs"]
mod tests;
