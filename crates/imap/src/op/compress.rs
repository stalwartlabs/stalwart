/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::core::Session;
use common::network::SessionStream;
use flate2::Compression;
use imap_proto::{Command, ResponseType, StatusResponse, receiver::Request};
use std::time::Instant;

impl<T: SessionStream> Session<T> {
    pub async fn handle_compress(
        &mut self,
        request: Request<Command>,
        is_last_request: bool,
    ) -> trc::Result<()> {
        let op_start = Instant::now();
        let Some(level) = self.server.core.imap.compression_level else {
            return Err(trc::ImapEvent::Error
                .into_err()
                .details("COMPRESS is not enabled.")
                .ctx(trc::Key::Type, ResponseType::Bad)
                .id(request.tag));
        };
        let tag = request.tag.clone();
        request.parse_compress()?;

        if self.stream_rx.is_active() {
            return Err(trc::ImapEvent::Error
                .into_err()
                .details("Compression is already active.")
                .ctx(trc::Key::Type, ResponseType::Bad)
                .id(tag));
        } else if !is_last_request || self.receiver.has_pending_input() {
            return Err(trc::ImapEvent::Error
                .into_err()
                .details("COMPRESS must not be pipelined.")
                .ctx(trc::Key::Type, ResponseType::Bad)
                .id(tag));
        }

        let response = StatusResponse::ok("DEFLATE active")
            .with_tag(tag)
            .into_bytes();
        let mut stream_tx = self.stream_tx.lock().await;
        self.write_bytes_to(&mut stream_tx, &response).await?;
        stream_tx.enable(Compression::new(level));
        drop(stream_tx);
        self.stream_rx.enable();

        trc::event!(
            Imap(trc::ImapEvent::Compress),
            SpanId = self.session_id,
            Elapsed = op_start.elapsed()
        );

        Ok(())
    }
}
