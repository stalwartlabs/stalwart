/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::{ElementLocation, RepeatedLookup};
use crate::{
    Email, Hostname, Recipient, SpamFilterContext, TextPart,
    modules::{
        dnsbl::check_dnsbl,
        expression::StringResolver,
        html::{A, HREF, HtmlToken},
    },
};
use common::{
    Server,
    config::mailstore::spamfilter::{Element, Location},
};
use mail_auth::DkimResult;
use mail_parser::{HeaderForm, HeaderName, HeaderValue, Host};
use nlp::tokenizers::types::TokenType;
use std::future::Future;
use store::ahash::AHashSet;

pub trait SpamFilterAnalyzeDomain: Sync + Send {
    fn spam_filter_analyze_domain(
        &self,
        ctx: &mut SpamFilterContext<'_>,
    ) -> impl Future<Output = ()> + Send;
}

impl SpamFilterAnalyzeDomain for Server {
    async fn spam_filter_analyze_domain(&self, ctx: &mut SpamFilterContext<'_>) {
        let (mut domains, emails) = collect_domains_and_emails(ctx);

        if !ctx.input.is_train {
            // Validate email
            for email in &emails {
                // Skip trusted domains
                if !email.element.email.is_valid()
                    || ctx
                        .trust_answers
                        .is_trusted(
                            self,
                            &email.element.email.domain_part.fqdn,
                            ctx.input.span_id,
                        )
                        .await
                {
                    continue;
                }

                // Check Email DNSBL
                check_dnsbl(self, ctx, &email.element, Element::Email, email.location).await;

                domains.insert(ElementLocation::new(
                    email.element.email.domain_part.fqdn.clone(),
                    email.location,
                ));
            }

            // Validate domains
            let dnsbl = &self.core.spam.dnsbl.domain;
            for domain in &domains {
                if dnsbl.servers.is_empty()
                    || dnsbl.max_checks == 0
                    || ctx.result.rbl_domain_checks > dnsbl.max_checks
                {
                    break;
                }

                // Skip trusted domains
                if !ctx
                    .trust_answers
                    .is_trusted(self, &domain.element, ctx.input.span_id)
                    .await
                {
                    // Check Domain DNSBL
                    check_dnsbl(
                        self,
                        ctx,
                        &StringResolver(domain.element.as_str()),
                        Element::Domain,
                        domain.location,
                    )
                    .await;
                }
            }
        }
        ctx.output.emails = emails;
        ctx.output.domains = domains;
    }
}

type DomainsAndEmails = (
    AHashSet<ElementLocation<String>>,
    AHashSet<ElementLocation<Recipient>>,
);

pub fn collect_domains_and_emails(ctx: &mut SpamFilterContext<'_>) -> DomainsAndEmails {
    // Obtain email addresses and domains
    let mut domains: AHashSet<ElementLocation<String>> = AHashSet::new();
    let mut emails: AHashSet<ElementLocation<Recipient>> = AHashSet::new();

    // Add DKIM domains
    for dkim in ctx.input.dkim_result {
        if dkim.result() == &DkimResult::Pass
            && let Some(domain) = dkim.signature().map(|s| &s.d)
        {
            domains.insert(ElementLocation::new(
                domain.to_lowercase(),
                Location::HeaderDkimPass,
            ));
        }
    }

    // Add Received headers
    for header in ctx.input.message.headers() {
        match (header.name(), header.value()) {
            (HeaderName::Received, HeaderValue::Received(received)) => {
                for host in [received.from(), received.helo(), received.by()]
                    .into_iter()
                    .flatten()
                {
                    if let Host::Name(name) = host {
                        let host = Hostname::new(name);

                        if host.sld.is_some() {
                            domains
                                .insert(ElementLocation::new(host.fqdn, Location::HeaderReceived));
                        }
                    }
                }
            }
            (HeaderName::MessageId, value) => {
                if let Some(mid_domain) =
                    value
                        .as_text()
                        .and_then(|s| s.rsplit_once('@'))
                        .and_then(|(_, d)| {
                            let host = Hostname::new(d);
                            if host.sld.is_some() { Some(host) } else { None }
                        })
                {
                    domains.insert(ElementLocation::new(mid_domain.fqdn, Location::HeaderMid));
                }
            }
            (HeaderName::DispositionNotificationTo, _) => {
                if let Some(address) = HeaderForm::Addresses
                    .parse(header.raw_value())
                    .value()
                    .as_address()
                {
                    for addr in address.mailboxes() {
                        if let Some(email) = addr.address() {
                            emails.insert(ElementLocation::new(
                                Recipient {
                                    email: Email::new(email),
                                    name: None,
                                },
                                Location::HeaderDnt,
                            ));
                        }
                    }
                }
            }
            _ => (),
        }
    }

    // Add EHLO domain
    if ctx.output.ehlo_host.sld.is_some() {
        domains.insert(ElementLocation::new(
            ctx.output.ehlo_host.fqdn.clone(),
            Location::Ehlo,
        ));
    }

    // Add PTR
    if let Some(ptr) = &ctx.output.iprev_ptr {
        domains.insert(ElementLocation::new(ptr.clone(), Location::Tcp));
    }

    // Add From, Envelope From and Reply-To
    emails.insert(ElementLocation::new(
        ctx.output.from.clone(),
        Location::HeaderFrom,
    ));
    if let Some(reply_to) = &ctx.output.reply_to {
        emails.insert(ElementLocation::new(
            reply_to.clone(),
            Location::HeaderReplyTo,
        ));
    }
    emails.insert(ElementLocation::new(
        Recipient {
            email: ctx.output.env_from_addr.clone(),
            name: None,
        },
        Location::EnvelopeFrom,
    ));

    // Add emails found in the message
    let mut recipients = RepeatedLookup::new();
    for (part_id, part) in ctx.output.text_parts.iter().enumerate() {
        let is_body = ctx.input.is_body(part_id as u32);
        let (tokens, hidden_tokens) = match part {
            TextPart::Plain { tokens, .. } => (tokens, &[][..]),
            TextPart::Html {
                tokens,
                hidden_tokens,
                html_tokens,
                ..
            } => {
                emails.extend(html_tokens.iter().filter_map(|token| {
                    if let HtmlToken::StartTag {
                        name: A,
                        attributes,
                        ..
                    } = token
                    {
                        attributes.iter().find_map(|(attr, value)| {
                            if *attr == HREF {
                                let value = value.as_deref()?.strip_prefix("mailto:")?;
                                let email =
                                    Email::new(value.split_once('?').map_or(value, |(e, _)| e));

                                if email.is_valid() {
                                    return Some(ElementLocation::new(
                                        Recipient { email, name: None },
                                        if is_body {
                                            Location::BodyHtml
                                        } else {
                                            Location::Attachment
                                        },
                                    ));
                                }
                            }
                            None
                        })
                    } else {
                        None
                    }
                }));
                (tokens, hidden_tokens.as_slice())
            }
            TextPart::None => continue,
        };

        for token in tokens.addresses().chain(hidden_tokens) {
            if let TokenType::Email(email) = token {
                if !ctx.input.is_train
                    && is_body
                    && !ctx.result.has_tag("RCPT_IN_BODY")
                    && recipients
                        .contains(ctx.output.all_recipients().map(|rcpt| &rcpt.email), email)
                {
                    ctx.result.add_tag("RCPT_IN_BODY");
                }

                if email.is_valid() && !emails.contains(&**email) {
                    emails.insert(ElementLocation::new(
                        Recipient {
                            email: (**email).clone(),
                            name: None,
                        },
                        if is_body {
                            Location::BodyText
                        } else {
                            Location::Attachment
                        },
                    ));
                }
            }
        }
    }

    (domains, emails)
}
