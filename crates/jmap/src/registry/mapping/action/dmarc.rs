/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::{Diagnose, session::MailSession};
use common::Server;
use jmap_proto::error::set::SetError;
use mail_auth::{AuthenticatedMessage, Dkim2Result, DkimResult, DmarcResult};
use registry::schema::{prelude::Property, structs::DmarcTroubleshoot};
use std::time::Instant;

impl Diagnose for DmarcTroubleshoot {
    const REQUEST_FIELDS: &[Property] = &[
        Property::Message,
        Property::RemoteIp,
        Property::EhloDomain,
        Property::MailFrom,
        Property::RcptTo,
    ];

    fn parse_error() -> SetError<Property> {
        let error = SetError::invalid_properties()
            .with_description("Failed to parse the message for DMARC troubleshooting");
        // SPDX-SnippetBegin
        // SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
        // SPDX-License-Identifier: LicenseRef-SEL
        #[cfg(feature = "enterprise")]
        let error = error.with_property(Property::Body);
        // SPDX-SnippetEnd
        error
    }

    async fn diagnose(mut self, server: &Server) -> Option<Self> {
        let started = Instant::now();
        let session = MailSession::new(
            server,
            self.remote_ip.into_inner(),
            &self.ehlo_domain,
            self.mail_from.as_deref(),
        );
        let session_auth = session.verify().await;

        let body = match self.message.take() {
            Some(body) => body,
            None if session.mail_from.is_empty() => {
                format!(
                    "From: postmaster@{}\r\nSubject: test\r\n\r\ntest",
                    session.ehlo_domain
                )
            }
            None => format!("From: {}\r\nSubject: test\r\n\r\ntest", session.mail_from),
        };
        let auth_message = AuthenticatedMessage::parse_with_opts(body.as_bytes(), None, true)?;

        let auth = session
            .verify_message(
                &auth_message,
                self.rcpt_to.iter(),
                &session_auth.spf_mail_from,
            )
            .await;
        let dmarc_result = auth.dmarc.result();

        self.spf_ehlo_domain = session_auth.spf_ehlo.domain().to_string();
        self.spf_ehlo_result = (&session_auth.spf_ehlo).into();
        self.spf_mail_from_domain = session_auth.spf_mail_from.domain().to_string();
        self.spf_mail_from_result = (&session_auth.spf_mail_from).into();
        self.ip_rev_ptr = session_auth
            .iprev
            .ptr
            .as_ref()
            .map(|ptr| {
                ptr.iter()
                    .map(|label| label.to_string())
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default()
            .into();
        self.ip_rev_result = (&session_auth.iprev).into();
        self.dkim_pass = auth
            .dkim
            .iter()
            .any(|output| matches!(output.result(), DkimResult::Pass));
        self.dkim2_result = auth.dkim2.result().into();
        self.dkim2_pass = matches!(auth.dkim2.result(), Dkim2Result::Pass);
        self.dkim_results = auth
            .dkim
            .iter()
            .map(|result| result.result().into())
            .collect();
        self.arc_result = auth.arc.result().into();
        self.dmarc_result = (&dmarc_result).into();
        self.dmarc_policy = (&auth.dmarc.policy()).into();
        self.dmarc_pass = dmarc_result == DmarcResult::Pass;
        self.elapsed = started.elapsed().into();

        Some(self)
    }
}
