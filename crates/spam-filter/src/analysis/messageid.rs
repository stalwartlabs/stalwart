/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{Hostname, SpamFilterContext, analysis::to_lowercase_cow};
use common::Server;
use mail_parser::HeaderName;
use std::future::Future;

const MAX_MESSAGE_ID_LEN: usize = 998;

pub trait SpamFilterAnalyzeMid: Sync + Send {
    fn spam_filter_analyze_message_id(
        &self,
        ctx: &mut SpamFilterContext<'_>,
    ) -> impl Future<Output = ()> + Send;
}

impl SpamFilterAnalyzeMid for Server {
    async fn spam_filter_analyze_message_id(&self, ctx: &mut SpamFilterContext<'_>) {
        let mut mid = "";
        let mut mid_raw = "";

        for header in ctx.input.message.headers() {
            if header.name() == HeaderName::MessageId {
                mid = header.value().as_text().unwrap_or_default();
                mid_raw = std::str::from_utf8(header.raw_value())
                    .unwrap_or_default()
                    .trim();
                break;
            }
        }

        if !mid.is_empty() {
            let mid = to_lowercase_cow(mid);
            let mid = mid.as_ref();
            if let Some(mid_host) = mid.rsplit_once('@').map(|(_, host)| Hostname::new(host)) {
                if mid_host.ip.is_some() {
                    if mid_host.fqdn.starts_with('[') {
                        ctx.result.add_tag("MID_RHS_IP_LITERAL");
                    } else {
                        ctx.result.add_tag("MID_BARE_IP");
                    }
                } else if !mid_host.fqdn.contains('.') {
                    ctx.result.add_tag("MID_RHS_NOT_FQDN");
                } else if mid_host.fqdn.starts_with("www.") {
                    ctx.result.add_tag("MID_RHS_WWW");
                }

                if !mid_raw.is_ascii() || mid_raw.contains('(') || mid.starts_with('@') {
                    ctx.result.add_tag("INVALID_MSGID");
                }

                if mid_host.fqdn.len() > 255 {
                    ctx.result.add_tag("MID_RHS_TOO_LONG");
                }

                // From address present in Message-ID checks
                for (tags, sender) in [
                    (
                        [
                            "MID_CONTAINS_FROM",
                            "MID_RHS_MATCH_FROM",
                            "MID_RHS_MATCH_FROMTLD",
                        ],
                        &ctx.output.from.email,
                    ),
                    (
                        [
                            "MID_CONTAINS_ENV_FROM",
                            "MID_RHS_MATCH_ENV_FROM",
                            "MID_RHS_MATCH_ENV_FROMTLD",
                        ],
                        &ctx.output.env_from_addr,
                    ),
                ] {
                    if !sender.address.is_empty() {
                        if mid.contains(sender.address.as_str()) {
                            ctx.result.add_tag(tags[0]);
                        } else if mid_host.fqdn == sender.domain_part.fqdn {
                            ctx.result.add_tag(tags[1]);
                        } else if matches!((&mid_host.sld, &sender.domain_part.sld), (Some(mid_sld), Some(sender_sld)) if mid_sld == sender_sld)
                        {
                            ctx.result.add_tag(tags[2]);
                        }
                    }
                }

                // To/Cc addresses present in Message-ID checks
                if mid.len() <= MAX_MESSAGE_ID_LEN {
                    let mut has_contains = false;
                    let mut has_rhs_match = false;
                    for rcpt in ctx
                        .output
                        .all_recipients()
                        .filter(|rcpt| !rcpt.email.address.is_empty())
                    {
                        if mid.contains(rcpt.email.address.as_str()) {
                            has_contains = true;
                        } else if mid_host.fqdn == rcpt.email.domain_part.fqdn {
                            has_rhs_match = true;
                        }
                        if has_contains && has_rhs_match {
                            break;
                        }
                    }
                    if has_contains {
                        ctx.result.add_tag("MID_CONTAINS_TO");
                    }
                    if has_rhs_match {
                        ctx.result.add_tag("MID_RHS_MATCH_TO");
                    }
                }
            } else {
                ctx.result.add_tag("INVALID_MSGID");
            }

            if !mid_raw.starts_with('<') || !mid_raw.contains('>') {
                ctx.result.add_tag("MID_MISSING_BRACKETS");
            }
        } else {
            ctx.result.add_tag("MISSING_MID");
        }
    }
}
