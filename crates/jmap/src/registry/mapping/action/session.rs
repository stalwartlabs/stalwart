/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use common::Server;
use mail_auth::{
    ArcOutput, AuthenticatedMessage, Dkim2Output, DkimOutput, DmarcOutput, IprevOutput, SpfOutput,
    dkim2::Envelope, dmarc::verify::DmarcParameters, spf::verify::SpfParameters,
};
use std::net::IpAddr;

pub(super) struct MailSession<'x> {
    server: &'x Server,
    pub remote_ip: IpAddr,
    pub ehlo_domain: String,
    pub mail_from: String,
}

pub(super) struct SessionAuth {
    pub spf_ehlo: SpfOutput,
    pub iprev: IprevOutput,
    pub spf_mail_from: SpfOutput,
}

pub(super) struct MessageAuth<'x> {
    pub dkim: Vec<DkimOutput<'x>>,
    pub dkim2: Dkim2Output<'x>,
    pub arc: ArcOutput<'x>,
    pub dmarc: DmarcOutput,
}

impl<'x> MailSession<'x> {
    pub fn new(
        server: &'x Server,
        remote_ip: IpAddr,
        ehlo_domain: &str,
        mail_from: Option<&str>,
    ) -> Self {
        MailSession {
            server,
            remote_ip,
            ehlo_domain: ehlo_domain.to_lowercase(),
            mail_from: mail_from.map(str::to_lowercase).unwrap_or_default(),
        }
    }

    fn sender_domain(&self) -> Option<&str> {
        self.mail_from.rsplit_once('@').map(|(_, domain)| domain)
    }

    pub async fn verify(&self) -> SessionAuth {
        let dns = &self.server.core.smtp.resolvers.dns;
        let cache = &self.server.inner.cache;
        let local_host = &self.server.core.network.server_name;

        let spf_ehlo = dns
            .verify_spf(cache.build_auth_parameters(SpfParameters::helo(
                self.remote_ip,
                &self.ehlo_domain,
                local_host,
            )))
            .await;
        let iprev = dns
            .verify_iprev(cache.build_auth_parameters(self.remote_ip))
            .await;
        let postmaster;
        let (domain, sender) = match self.sender_domain() {
            Some(domain) => (domain, self.mail_from.as_str()),
            None => {
                postmaster = format!("postmaster@{}", self.ehlo_domain);
                (self.ehlo_domain.as_str(), postmaster.as_str())
            }
        };
        let spf_mail_from = dns
            .check_host(cache.build_auth_parameters(SpfParameters::new(
                self.remote_ip,
                domain,
                &self.ehlo_domain,
                local_host,
                sender,
            )))
            .await;

        SessionAuth {
            spf_ehlo,
            iprev,
            spf_mail_from,
        }
    }

    pub async fn verify_message<'y>(
        &self,
        message: &'y AuthenticatedMessage<'y>,
        rcpt_to: impl IntoIterator<Item: AsRef<str>>,
        spf_mail_from: &SpfOutput,
    ) -> MessageAuth<'y>
    where
        'x: 'y,
    {
        let dns = &self.server.core.smtp.resolvers.dns;
        let cache = &self.server.inner.cache;

        let dkim = dns.verify_dkim(cache.build_auth_parameters(message)).await;
        let dkim2 = dns
            .verify_dkim2(
                cache.build_auth_parameters(message),
                Envelope {
                    mail_from: &self.mail_from,
                    rcpt_to,
                },
            )
            .await;
        let arc = dns.verify_arc(cache.build_auth_parameters(message)).await;
        let dmarc = dns
            .verify_dmarc(cache.build_auth_parameters(DmarcParameters {
                message,
                dkim_output: &dkim,
                dkim2_output: Some(&dkim2),
                mail_from_domain: self.sender_domain().unwrap_or(&self.ehlo_domain),
                spf_output: spf_mail_from,
            }))
            .await;

        MessageAuth {
            dkim,
            dkim2,
            arc,
            dmarc,
        }
    }
}
