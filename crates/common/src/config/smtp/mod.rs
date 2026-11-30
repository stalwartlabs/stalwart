/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

pub mod auth;
pub mod oauth;
pub mod queue;
pub mod report;
pub mod resolver;
pub mod session;

use self::{
    auth::MailAuthConfig, queue::QueueConfig, report::ReportConfig, resolver::Resolvers,
    session::SessionConfig,
};
use crate::{config::smtp::queue::RequireOptional, expr::if_block::IfBlock};
use registry::{
    schema::{properties::ObjectType, structs::Rate},
    types::id::ObjectId,
};
use store::registry::bootstrap::Bootstrap;
use utils::outbound::{OutboundClient, OutboundPolicy, Redirects};

#[derive(Clone)]
pub struct SmtpConfig {
    pub session: SessionConfig,
    pub queue: QueueConfig,
    pub resolvers: Resolvers,
    pub mail_auth: MailAuthConfig,
    pub report: ReportConfig,
    pub mta_sts_client: OutboundClient,
    pub tls_report_client: OutboundClient,
}

#[derive(Debug, Clone)]
//#[cfg_attr(stalwart_tests, derive(PartialEq, Eq))]
pub struct QueueRateLimiter {
    pub id: ObjectId,
    pub expr: IfBlock,
    pub keys: u16,
    pub rate: Rate,
}

pub const THROTTLE_RCPT: u16 = 1 << 0;
pub const THROTTLE_RCPT_DOMAIN: u16 = 1 << 1;
pub const THROTTLE_SENDER: u16 = 1 << 2;
pub const THROTTLE_SENDER_DOMAIN: u16 = 1 << 3;
pub const THROTTLE_AUTH_AS: u16 = 1 << 4;
pub const THROTTLE_LISTENER: u16 = 1 << 5;
pub const THROTTLE_MX: u16 = 1 << 6;
pub const THROTTLE_REMOTE_IP: u16 = 1 << 7;
pub const THROTTLE_LOCAL_IP: u16 = 1 << 8;
pub const THROTTLE_HELO_DOMAIN: u16 = 1 << 9;

impl SmtpConfig {
    pub async fn parse(bp: &mut Bootstrap) -> Self {
        let queue = QueueConfig::parse(bp).await;
        let resolvers = Resolvers::parse(bp).await;
        let mail_auth = MailAuthConfig::parse(bp).await;
        let report = Box::new(ReportConfig::parse(bp).await);
        let session = SessionConfig::parse(bp).await;
        let config = Self {
            session,
            queue,
            resolvers,
            mail_auth,
            report: *report,
            mta_sts_client: OutboundClient::new(
                utils::http::http_client_builder(false)
                    .pool_max_idle_per_host(0)
                    .user_agent(crate::USER_AGENT),
                OutboundPolicy::PublicOnly,
                Redirects::None,
            ),
            tls_report_client: OutboundClient::new(
                utils::http::http_client_builder(false).pool_max_idle_per_host(0),
                OutboundPolicy::PublicOnly,
                Redirects::None,
            ),
        };

        if !config.resolvers.dnssec_available
            && (config.queue.tls_strategy.is_empty()
                || config
                    .queue
                    .tls_strategy
                    .values()
                    .any(|t| !matches!(t.dane, RequireOptional::Disable)))
        {
            bp.build_warning(
                ObjectType::DnsResolver.singleton(),
                concat!(
                    "The configured DNS resolver cannot validate DNSSEC. ",
                    "DANE has been disabled to avoid deferring mail. ",
                    "Ensure the resolver is DNSSEC-capable and reachable over TCP."
                ),
            );
        }

        config
    }
}
