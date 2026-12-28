/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::{
    ImapSessionManager, MAX_CONCURRENT_OPS, Session, State,
    compress::{DeflateWriter, InflateReader},
};
use crate::{auth_capability, greeting};
use common::{
    BuildServer,
    network::{
        CLOSE_TIMEOUT, SessionData, SessionManager, SessionResult, SessionStream, ready_or_timeout,
        stream::NullIo,
    },
};
use compact_str::ToCompactString;
use imap_proto::{
    ResponseCode, StatusResponse,
    protocol::{ProtocolVersion, SerializeResponse, id::ClientId},
    receiver::{MAX_UNAUTHENTICATED_REQUEST_SIZE, Receiver},
};
use std::{sync::Arc, time::Duration};
use store::write::is_commit_contention;
use tokio::io::{AsyncReadExt, AsyncWriteExt, WriteHalf};
use tokio::sync::Semaphore;
use tokio_rustls::server::TlsStream;

impl SessionManager for ImapSessionManager {
    #[allow(clippy::manual_async_fn)]
    fn handle<T: SessionStream>(
        self,
        session: SessionData<T>,
    ) -> impl std::future::Future<Output = ()> + Send {
        async move {
            if let Ok(mut session) = Session::new(session, self).await {
                if session.handle_conn().await && session.instance.acceptor.is_tls() {
                    if let Ok(mut session) = session.into_tls().await {
                        session.handle_conn().await;
                        session.close().await;
                    }
                } else {
                    session.close().await;
                }
            }
        }
    }

    #[allow(clippy::manual_async_fn)]
    fn shutdown(&self) -> impl std::future::Future<Output = ()> + Send {
        async {}
    }
}

impl<T: SessionStream> Session<T> {
    pub async fn handle_conn(&mut self) -> bool {
        let mut buf = vec![0; 65536];
        let mut shutdown_rx = self.instance.shutdown_rx.clone();

        loop {
            tokio::select! {
                result = tokio::time::timeout(
                    self.timeout(),
                    self.stream_rx.read(&mut buf)) => {
                    match result {
                        Ok(Ok(bytes_read)) => {
                            if bytes_read > 0 {
                                match self.ingest(&buf[..bytes_read]).await {
                                    SessionResult::Continue => (),
                                    SessionResult::UpgradeTls => {
                                        return true;
                                    }
                                    SessionResult::Close => {
                                        break;
                                    }
                                }
                            } else {
                                trc::event!(
                                    Network(trc::NetworkEvent::Closed),
                                    SpanId = self.session_id,
                                    CausedBy = trc::location!()
                                );
                                break;
                            }
                        },
                        Ok(Err(err)) => {
                            trc::event!(
                                Network(trc::NetworkEvent::ReadError),
                                SpanId = self.session_id,
                                Reason = err.to_compact_string(),
                                CausedBy = trc::location!()
                            );
                            break;
                        },
                        Err(_) => {
                            trc::event!(
                                Network(trc::NetworkEvent::Timeout),
                                SpanId = self.session_id,
                                CausedBy = trc::location!()
                            );
                            self.write_bytes(&b"* BYE Connection timed out.\r\n"[..]).await.ok();
                            break;
                        }
                    }
                },
                _ = shutdown_rx.changed() => {
                    trc::event!(
                        Network(trc::NetworkEvent::Closed),
                        SpanId = self.session_id,
                        Reason = "Server shutting down",
                        CausedBy = trc::location!()
                    );
                    self.write_bytes(&b"* BYE Server shutting down.\r\n"[..]).await.ok();
                    break;
                }
            };
        }

        false
    }

    async fn close(&self) {
        ready_or_timeout(CLOSE_TIMEOUT, async {
            let _permit = self.acquire_write_permit().await;
            self.stream_tx.lock().await.shutdown().await
        })
        .await;
    }

    pub async fn new(
        mut session: SessionData<T>,
        manager: ImapSessionManager,
    ) -> Result<Session<T>, ()> {
        // Write greeting
        let is_tls = session.stream.is_tls();
        let server = manager.inner.build_server();
        let offer_tls = !is_tls && session.instance.acceptor.is_tls();
        let greeting = greeting(offer_tls, auth_capability(&server, is_tls));

        if let Err(err) = session.stream.write_all(greeting).await {
            trc::event!(
                Network(trc::NetworkEvent::WriteError),
                Reason = err.to_compact_string(),
                SpanId = session.session_id,
                Details = "Failed to write to stream"
            );
            return Err(());
        }
        let _ = session.stream.flush().await;

        // Split stream into read and write halves
        let (stream_rx, stream_tx) = tokio::io::split(session.stream);

        Ok(Session {
            receiver: Receiver::with_max_request_size(MAX_UNAUTHENTICATED_REQUEST_SIZE),
            op_semaphore: Arc::new(Semaphore::new(MAX_CONCURRENT_OPS as usize)),
            version: ProtocolVersion::Rev1,
            state: State::NotAuthenticated {
                auth_failures: 0,
                sasl_failure: None,
            },
            is_tls,
            is_condstore: false,
            is_qresync: false,
            is_utf8: false,
            is_objectid: false,
            is_uidonly: false,
            client: ClientId::default(),
            server,
            instance: session.instance,
            session_id: session.session_id,
            in_flight: session.in_flight,
            remote_addr: session.remote_ip,
            stream_rx: InflateReader::new(stream_rx),
            stream_tx: Arc::new(tokio::sync::Mutex::new(DeflateWriter::new(stream_tx))),
        })
    }

    pub async fn into_tls(self) -> Result<Session<TlsStream<T>>, ()> {
        // Drop references to write half from state
        let state = if let Some(state) =
            self.state
                .try_replace_stream_tx(Arc::new(tokio::sync::Mutex::new(DeflateWriter::new(
                    tokio::io::split(NullIo::default()).1,
                )))) {
            state
        } else {
            trc::event!(
                Network(trc::NetworkEvent::SplitError),
                SpanId = self.session_id,
                Details = "Failed to obtain write half state"
            );
            return Err(());
        };

        // Take ownership of WriteHalf and unsplit it from ReadHalf
        let stream = if let Ok(stream_tx) =
            Arc::try_unwrap(self.stream_tx).map(|mutex| mutex.into_inner())
        {
            self.stream_rx.into_inner().unsplit(stream_tx.into_inner())
        } else {
            trc::event!(
                Network(trc::NetworkEvent::SplitError),
                SpanId = self.session_id,
                Details = "Failed to take ownership of write half"
            );

            return Err(());
        };

        // Upgrade to TLS
        let (stream_rx, stream_tx) =
            tokio::io::split(self.instance.tls_accept(stream, self.session_id).await?);
        let stream_rx = InflateReader::new(stream_rx);
        let stream_tx = Arc::new(tokio::sync::Mutex::new(DeflateWriter::new(stream_tx)));
        let receiver = Receiver::with_max_request_size(self.receiver.max_request_size);

        Ok(Session {
            server: self.server,
            op_semaphore: self.op_semaphore,
            instance: self.instance,
            receiver,
            version: self.version,
            state: state.try_replace_stream_tx(stream_tx.clone()).unwrap(),
            is_tls: true,
            is_condstore: self.is_condstore,
            is_qresync: self.is_qresync,
            is_utf8: self.is_utf8,
            is_objectid: self.is_objectid,
            is_uidonly: self.is_uidonly,
            client: self.client,
            session_id: self.session_id,
            in_flight: self.in_flight,
            remote_addr: self.remote_addr,
            stream_rx,
            stream_tx,
        })
    }
}

impl<T: SessionStream> Session<T> {
    pub fn activate_objectid(&mut self) -> Option<&'static [u8]> {
        if self.is_objectid {
            None
        } else {
            self.is_objectid = true;
            Some(b"* ENABLED OBJECTID+\r\n")
        }
    }

    pub async fn write_bytes(&self, bytes: impl AsRef<[u8]>) -> trc::Result<()> {
        self.write_bytes_to(&mut *self.stream_tx.lock().await, bytes.as_ref())
            .await
    }

    pub async fn write_bytes_to(
        &self,
        stream_tx: &mut DeflateWriter<WriteHalf<T>>,
        bytes: &[u8],
    ) -> trc::Result<()> {
        trc::event!(
            Imap(trc::ImapEvent::RawOutput),
            SpanId = self.session_id,
            Size = bytes.len(),
            Contents = trc::Value::from_maybe_string(bytes),
        );

        write_stream(stream_tx, bytes, self.timeout()).await
    }

    fn timeout(&self) -> Duration {
        if !matches!(self.state, State::NotAuthenticated { .. }) {
            self.server.core.imap.timeout_auth
        } else {
            self.server.core.imap.timeout_unauth
        }
    }

    pub async fn write_error(&self, err: trc::Error) -> bool {
        if err.should_write_err() {
            let disconnect = err.must_disconnect();
            let bytes = error_response(&err);
            trc::error!(err.span_id(self.session_id));

            if let Err(err) = self.write_bytes(bytes).await {
                trc::error!(err.span_id(self.session_id));
                false
            } else {
                !disconnect
            }
        } else {
            trc::error!(err);

            false
        }
    }
}

async fn write_stream<T: SessionStream>(
    stream: &mut DeflateWriter<WriteHalf<T>>,
    bytes: &[u8],
    timeout: Duration,
) -> trc::Result<()> {
    ready_or_timeout(timeout, async {
        stream.write_all(bytes).await.map_err(|err| {
            trc::NetworkEvent::WriteError
                .into_err()
                .reason(err)
                .details("Failed to write to stream")
        })?;
        stream.flush().await.map_err(|err| {
            trc::NetworkEvent::WriteError
                .into_err()
                .reason(err)
                .details("Failed to flush stream")
        })
    })
    .await
    .unwrap_or_else(|| {
        Err(trc::NetworkEvent::Timeout
            .into_err()
            .details("Write timed out"))
    })
}

fn error_response(err: &trc::Error) -> Vec<u8> {
    if is_commit_contention(err) {
        let response =
            StatusResponse::no("Temporary failure, try again.").with_code(ResponseCode::InUse);
        match err
            .keys()
            .iter()
            .rev()
            .find_map(|(key, value)| (*key == trc::Key::Id).then_some(value))
            .and_then(|value| value.as_str())
        {
            Some(tag) => response.with_tag(tag),
            None => response,
        }
        .into_bytes()
    } else {
        err.serialize()
    }
}

pub const OUTPUT_FLUSH_THRESHOLD: usize = 64 * 1024;
const OUTPUT_RETAIN_CAPACITY: usize = 4 * OUTPUT_FLUSH_THRESHOLD;

fn reset_output(output: &mut Vec<u8>) {
    output.clear();
    if output.capacity() > OUTPUT_RETAIN_CAPACITY {
        output.shrink_to(OUTPUT_FLUSH_THRESHOLD);
    }
}

impl<T: SessionStream> super::SessionData<T> {
    pub async fn flush_output(&self, output: &mut Vec<u8>, force: bool) -> trc::Result<()> {
        if !output.is_empty() && (force || output.len() >= OUTPUT_FLUSH_THRESHOLD) {
            self.write_bytes(&output).await?;
            reset_output(output);
        }
        Ok(())
    }

    pub async fn flush_output_to(
        &self,
        stream_tx: &mut DeflateWriter<WriteHalf<T>>,
        output: &mut Vec<u8>,
    ) -> trc::Result<()> {
        if !output.is_empty() {
            self.write_bytes_to(stream_tx, output).await?;
            reset_output(output);
        }
        Ok(())
    }

    pub async fn write_bytes(&self, bytes: impl AsRef<[u8]>) -> trc::Result<()> {
        self.write_bytes_to(&mut *self.stream_tx.lock().await, bytes.as_ref())
            .await
    }

    pub async fn write_bytes_to(
        &self,
        stream_tx: &mut DeflateWriter<WriteHalf<T>>,
        bytes: &[u8],
    ) -> trc::Result<()> {
        trc::event!(
            Imap(trc::ImapEvent::RawOutput),
            SpanId = self.session_id,
            Size = bytes.len(),
            Contents = trc::Value::from_maybe_string(bytes),
        );

        write_stream(stream_tx, bytes, self.server.core.imap.timeout_auth).await
    }

    pub async fn write_error(&self, err: trc::Error) -> trc::Result<()> {
        if err.should_write_err() {
            let bytes = error_response(&err);
            trc::error!(err.span_id(self.session_id));
            self.write_bytes(bytes).await
        } else {
            trc::error!(err.span_id(self.session_id));
            Ok(())
        }
    }
}

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../../stalwart-tests/unit/imap/src/core/session/tests.rs"]
mod tests;
