/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use std::time::Instant;

use crate::{
    auth_capability,
    core::{Session, State},
};
use common::network::SessionStream;
use imap_proto::{
    Command, StatusResponse,
    protocol::{
        capability::{Capability, Response},
        quoted_string,
    },
    receiver::Request,
};
use registry::schema::enums::Permission;

impl<T: SessionStream> Session<T> {
    pub async fn handle_capability(&mut self, request: Request<Command>) -> trc::Result<()> {
        // Validate access
        self.assert_has_permission(Permission::ImapCapability)?;

        let op_start = Instant::now();
        trc::event!(
            Imap(trc::ImapEvent::Capabilities),
            SpanId = self.session_id,
            Tls = self.is_tls,
            Strict = !self.server.core.imap.allow_plain_auth,
            Elapsed = op_start.elapsed()
        );

        self.write_bytes(
            StatusResponse::completed(Command::Capability)
                .with_tag(request.tag)
                .serialize_after(&Response {
                    capabilities: self.capabilities(),
                }),
        )
        .await
    }

    pub fn capabilities(&self) -> Vec<Capability> {
        let is_authenticated = self.state.is_authenticated();
        let mut capabilities = Capability::all_capabilities(
            is_authenticated,
            !is_authenticated
                && !self.is_tls
                && !self.stream_rx.is_active()
                && self.instance.acceptor.is_tls(),
            auth_capability(&self.server, self.is_tls),
            self.server.core.imap.max_messages_per_command,
            self.server.core.imap.max_messages_per_save,
        );
        if is_authenticated && self.server.core.imap.compression_level.is_some() {
            capabilities.push(Capability::CompressDeflate);
        }
        if let State::Authenticated { data } | State::Selected { data, .. } = &self.state
            && data
                .access_token
                .has_permission(Permission::ImapMetadataGet)
        {
            capabilities.extend([Capability::Metadata, Capability::ListMetadata]);
        }
        capabilities
    }

    pub async fn handle_id(&mut self, request: Request<Command>) -> trc::Result<()> {
        // Validate access
        self.assert_has_permission(Permission::ImapId)?;

        let op_start = Instant::now();
        let arguments = request.parse_id();
        self.client = arguments.client;

        trc::event!(
            Imap(trc::ImapEvent::Id),
            SpanId = self.session_id,
            Elapsed = op_start.elapsed()
        );

        self.write_bytes(
            StatusResponse::completed(Command::Id)
                .with_tag(arguments.tag)
                .serialize(
                    concat!(
                        "* ID (\"name\" \"Stalwart\" \"version\" \"1.0.0\" \"vendor\" \"Stalwart Labs LLC\" ",
                        "\"support-url\" \"https://stalw.art\")\r\n"
                    )
                    .as_bytes()
                    .to_vec(),
                ),
        )
        .await
    }

    pub async fn handle_jmap_access(&mut self, request: Request<Command>) -> trc::Result<()> {
        // Validate access
        self.assert_has_permission(Permission::ImapCapability)?;

        let op_start = Instant::now();
        trc::event!(
            Imap(trc::ImapEvent::Capabilities),
            SpanId = self.session_id,
            Elapsed = op_start.elapsed()
        );

        let mut response = b"* JMAPACCESS ".to_vec();
        quoted_string(
            &mut response,
            &format!(
                "{}/.well-known/jmap",
                self.server.core.network.http.url_https
            ),
        );
        response.extend_from_slice(b"\r\n");

        self.write_bytes(
            StatusResponse::completed(Command::GetJmapAccess)
                .with_tag(request.tag)
                .serialize(response),
        )
        .await
    }
}
