/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{
    Server,
    auth::{
        DOMAIN_FLAG_RELAY, DOMAIN_FLAG_SUB_ADDRESSING, DomainCache, EmailAddressRef, EmailCache,
    },
    config::{
        mailstore::spamfilter::SpamClassifier,
        smtp::{
            auth::DkimSigners,
            queue::{
                ConnectionStrategy, DEFAULT_QUEUE_NAME, MxConfig, QueueExpiry, QueueName,
                QueueStrategy, RequireOptional, RoutingStrategy, TlsStrategy, VirtualQueue,
            },
        },
    },
    expr::{Bump, Variable, functions::ResolveVariable},
    manager::SPAM_CLASSIFIER_KEY,
    network::{RcptResolution, masked::MaskedAddress},
};
use ahash::AHashSet;
use compact_str::{CompactString, ToCompactString};
use directory::Recipient;
use mail_auth::IpLookupStrategy;
use registry::schema::{enums::ExpressionVariable, structs::MaskedEmail};
use sieve::Sieve;
use std::{
    borrow::Cow,
    sync::{Arc, LazyLock},
    time::Duration,
};
use store::{
    Deserialize, IterateParams, ValueKey,
    write::{Archive, ArchiveBytes, QueueClass, ValueClass},
};
use trc::{AddContext, SpamEvent};
use types::id::Id;
use utils::DomainPart;

impl Server {
    pub(crate) async fn resolve_sub_address<'x>(
        &self,
        domain: &DomainCache,
        local_part: &'x str,
        session_id: u64,
    ) -> Cow<'x, str> {
        if domain.flags & DOMAIN_FLAG_SUB_ADDRESSING == 0 {
            Cow::Borrowed(local_part)
        } else if let Some(sub_addressing) = &domain.sub_addressing_custom {
            let mut arena = Bump::new();
            Box::pin(self.eval_if::<String, _>(
                sub_addressing,
                &AddressResolver(local_part),
                &mut arena,
                session_id,
            ))
            .await
            .map_or(Cow::Borrowed(local_part), Cow::Owned)
        } else {
            Cow::Borrowed(
                local_part
                    .split_once('+')
                    .map_or(local_part, |(base, _)| base),
            )
        }
    }

    pub async fn sub_address_base(
        &self,
        address: &str,
        session_id: u64,
    ) -> trc::Result<Option<String>> {
        let Some((local_part, domain_part)) = address.rsplit_once('@') else {
            return Ok(None);
        };
        let Some(domain) = self.domain(domain_part).await? else {
            return Ok(None);
        };
        let base = self
            .resolve_sub_address(&domain, local_part, session_id)
            .await;
        Ok((base != local_part).then(|| format!("{base}@{domain_part}")))
    }

    pub async fn rcpt_resolve(
        &self,
        rcpt: &str,
        allow_catch_all: bool,
        session_id: u64,
    ) -> trc::Result<RcptResolution> {
        // Obtain domain settings
        let Some((local_part, domain_part)) = rcpt.rsplit_once('@') else {
            return Ok(RcptResolution::UnknownDomain);
        };
        let Some(domain) = self.domain(domain_part).await? else {
            return Ok(RcptResolution::UnknownDomain);
        };

        // Sub-addressing resolution
        let local_part_orig = local_part;
        let local_part = self
            .resolve_sub_address(&domain, local_part, session_id)
            .await;

        if let Some(masked_id) = MaskedAddress::parse(local_part.as_ref())
            && let Some(masked_entry) = self
                .registry()
                .object::<MaskedEmail>(Id::new(masked_id))
                .await
                .caused_by(trc::location!())?
        {
            // Masked email resolution
            return if MaskedAddress::is_deliverable(&masked_entry, local_part.as_ref(), &domain)
                && let Some(account) = self
                    .try_account(masked_entry.account_id.document_id())
                    .await
                    .caused_by(trc::location!())?
                && account
                    .addresses
                    .iter()
                    .any(|addr| addr.domain_id == domain.id)
            {
                Ok(RcptResolution::Rewrite(account.name().to_string()))
            } else {
                Ok(RcptResolution::UnknownRecipient)
            };
        }

        // Obtain external directory, if configured
        let directory = self
            .get_directory_for_cached_domain(&domain)
            .filter(|directory| directory.can_lookup_recipients());
        if let Some(directory) = directory {
            let is_subaddressed = local_part.as_ref() != local_part_orig;
            let address = if is_subaddressed {
                Cow::Owned(format!("{local_part}@{domain_part}"))
            } else {
                Cow::Borrowed(rcpt)
            };
            let accept = |address: Cow<'_, str>| {
                if is_subaddressed {
                    RcptResolution::Rewrite(address.into_owned())
                } else {
                    RcptResolution::Accept
                }
            };

            if self
                .inner
                .cache
                .directory_recipients
                .get(address.as_ref())
                .is_some()
            {
                return Ok(accept(address));
            }

            match directory.recipient(address.as_ref()).await? {
                Recipient::Account(account) => {
                    self.synchronize_account(account).await?;
                    self.cache_directory_recipient(address.as_ref());
                    return Ok(accept(address));
                }
                Recipient::Group(group) => {
                    self.synchronize_group(group).await?;
                    self.cache_directory_recipient(address.as_ref());
                    return Ok(accept(address));
                }
                Recipient::Invalid => {}
            }
        }

        // Try resolving address from registry
        if let Some(address_type) = self
            .rcpt_id_from_parts(local_part.as_ref(), domain.id)
            .await?
        {
            match address_type {
                EmailCache::Account(id) if directory.is_none() => {
                    if self.try_account(id).await?.is_some() {
                        return if local_part.as_ref() == local_part_orig {
                            Ok(RcptResolution::Accept)
                        } else {
                            Ok(RcptResolution::Rewrite(format!(
                                "{local_part}@{domain_part}"
                            )))
                        };
                    } else {
                        self.inner
                            .cache
                            .emails
                            .remove(&EmailAddressRef::new(local_part.as_ref(), domain.id));
                    }
                }
                EmailCache::MailingList(id) => {
                    if let Some(list) = self.try_list(id).await? {
                        let members = self
                            .expand_nested_lists(id, list.recipients.clone())
                            .await?;
                        if !members.is_empty() {
                            return Ok(RcptResolution::Expand(members));
                        }
                    } else {
                        self.inner
                            .cache
                            .emails
                            .remove(&EmailAddressRef::new(local_part.as_ref(), domain.id));
                    }
                }
                _ => {}
            }
        }

        // Catch-all resolution
        if allow_catch_all && let Some(catch_all) = &domain.catch_all {
            return Ok(
                match Box::pin(self.rcpt_resolve(catch_all, false, session_id)).await? {
                    resolution @ (RcptResolution::Expand(_) | RcptResolution::Rewrite(_)) => {
                        resolution
                    }
                    _ => RcptResolution::Rewrite(catch_all.to_string()),
                },
            );
        }

        // Verify whether domain relaying is enabled
        if domain.flags & DOMAIN_FLAG_RELAY != 0 {
            Ok(RcptResolution::Accept)
        } else {
            Ok(RcptResolution::UnknownRecipient)
        }
    }

    async fn expand_nested_lists(
        &self,
        list_id: u32,
        recipients: Arc<[Box<str>]>,
    ) -> trc::Result<Arc<[Box<str>]>> {
        let mut first_nested = None;
        for (index, member) in recipients.iter().enumerate() {
            if let Some(EmailCache::MailingList(nested_id)) =
                self.rcpt_id_from_email(member).await?
            {
                first_nested = Some((index, nested_id));
                break;
            }
        }
        let Some((mut start, nested_id)) = first_nested else {
            return Ok(recipients);
        };

        let mut expanded = Vec::with_capacity(recipients.len());
        let mut seen: AHashSet<Box<str>> = AHashSet::with_capacity(recipients.len());
        let mut visited = AHashSet::from_iter([list_id]);
        let mut pending: Vec<Arc<[Box<str>]>> = Vec::new();
        let mut resolved = Some(nested_id);

        for member in recipients.get(..start).unwrap_or_default() {
            if seen.insert(member.to_canonical_address().into()) {
                expanded.push(member.clone());
            }
        }

        let mut members = recipients;
        loop {
            for member in members.get(start..).unwrap_or_default() {
                let nested_id = match resolved.take() {
                    Some(nested_id) => Some(nested_id),
                    None => match self.rcpt_id_from_email(member).await? {
                        Some(EmailCache::MailingList(nested_id)) => Some(nested_id),
                        _ => None,
                    },
                };
                if let Some(nested_id) = nested_id {
                    if !visited.insert(nested_id) {
                        continue;
                    }
                    if let Some(nested) = self.try_list(nested_id).await? {
                        pending.push(nested.recipients.clone());
                        continue;
                    }
                }

                if seen.insert(member.to_canonical_address().into()) {
                    expanded.push(member.clone());
                }
            }

            let Some(next) = pending.pop() else {
                break;
            };
            members = next;
            start = 0;
        }

        Ok(expanded.into())
    }

    pub async fn get_dkim_signers(
        &self,
        domain: &str,
        session_id: u64,
    ) -> trc::Result<Option<Arc<DkimSigners>>> {
        if let Some(signers) = self.dkim_signers(domain).await? {
            Ok(Some(signers))
        } else {
            trc::event!(
                Dkim(trc::DkimEvent::SignerNotFound),
                Id = CompactString::from(domain),
                SpanId = session_id,
            );

            Ok(None)
        }
    }

    pub fn get_trusted_sieve_script(&self, name: &str, session_id: u64) -> Option<&Sieve<'static>> {
        self.core.sieve.trusted_script(name).or_else(|| {
            trc::event!(
                Sieve(trc::SieveEvent::ScriptNotFound),
                Script = CompactString::from(name),
                SpanId = session_id,
            );

            None
        })
    }

    pub fn get_untrusted_sieve_script(
        &self,
        name: &str,
        session_id: u64,
    ) -> Option<&Sieve<'static>> {
        self.core.sieve.untrusted_script(name).or_else(|| {
            trc::event!(
                Sieve(trc::SieveEvent::ScriptNotFound),
                Script = CompactString::from(name),
                SpanId = session_id,
            );

            None
        })
    }

    pub fn get_route_or_default(&self, name: &str, session_id: u64) -> &RoutingStrategy {
        static LOCAL_GATEWAY: RoutingStrategy = RoutingStrategy::Local;
        static MX_GATEWAY: RoutingStrategy = RoutingStrategy::Mx(MxConfig {
            max_mx: 5,
            max_multi_homed: 2,
            ip_lookup_strategy: IpLookupStrategy::Ipv4thenIpv6,
        });
        self.core
            .smtp
            .queue
            .routing_strategy
            .get(name)
            .unwrap_or_else(|| match name {
                "local" => &LOCAL_GATEWAY,
                "mx" => &MX_GATEWAY,
                _ => {
                    trc::event!(
                        Smtp(trc::SmtpEvent::IdNotFound),
                        Name = CompactString::from(name),
                        Details = "Gateway not found",
                        SpanId = session_id,
                    );
                    &MX_GATEWAY
                }
            })
    }

    pub fn get_virtual_queue_or_default(&self, name: &QueueName) -> &VirtualQueue {
        static DEFAULT_QUEUE: VirtualQueue = VirtualQueue { threads: 25 };
        self.core
            .smtp
            .queue
            .virtual_queues
            .get(name)
            .unwrap_or_else(|| {
                if name != &DEFAULT_QUEUE_NAME {
                    trc::event!(
                        Smtp(trc::SmtpEvent::IdNotFound),
                        Name = name.to_compact_string(),
                        Details = "Virtual queue not found",
                    );
                }

                &DEFAULT_QUEUE
            })
    }

    pub fn get_queue_or_default(&self, name: &str, session_id: u64) -> &QueueStrategy {
        static DEFAULT_SCHEDULE: LazyLock<QueueStrategy> = LazyLock::new(|| QueueStrategy {
            retry: vec![
                120,  // 2 minutes
                300,  // 5 minutes
                600,  // 10 minutes
                900,  // 15 minutes
                1800, // 30 minutes
                3600, // 1 hour
                7200, // 2 hours
            ],
            notify: vec![
                86400,  // 1 day
                259200, // 3 days
            ],
            expiry: QueueExpiry::Ttl(432000), // 5 days
            virtual_queue: QueueName::default(),
        });
        self.core
            .smtp
            .queue
            .queue_strategy
            .get(name)
            .unwrap_or_else(|| {
                if name != "default" {
                    trc::event!(
                        Smtp(trc::SmtpEvent::IdNotFound),
                        Name = CompactString::from(name),
                        Details = "Queue strategy not found",
                        SpanId = session_id,
                    );
                }

                &DEFAULT_SCHEDULE
            })
    }

    pub fn get_tls_or_default(&self, name: &str, session_id: u64) -> &TlsStrategy {
        static DEFAULT_TLS: TlsStrategy = TlsStrategy {
            dane: RequireOptional::Optional,
            mta_sts: RequireOptional::Optional,
            tls: RequireOptional::Optional,
            allow_invalid_certs: false,
            timeout_tls: Duration::from_secs(3 * 60),
            timeout_mta_sts: Duration::from_secs(5 * 60),
        };
        self.core
            .smtp
            .queue
            .tls_strategy
            .get(name)
            .unwrap_or_else(|| {
                if name != "default" {
                    trc::event!(
                        Smtp(trc::SmtpEvent::IdNotFound),
                        Name = CompactString::from(name),
                        Details = "TLS strategy not found",
                        SpanId = session_id,
                    );
                }

                &DEFAULT_TLS
            })
    }

    pub fn get_connection_or_default(&self, name: &str, session_id: u64) -> &ConnectionStrategy {
        static DEFAULT_CONNECTION: ConnectionStrategy = ConnectionStrategy {
            source_ipv4: Vec::new(),
            source_ipv6: Vec::new(),
            ehlo_hostname: None,
            timeout_connect: Duration::from_secs(5 * 60),
            timeout_greeting: Duration::from_secs(5 * 60),
            timeout_ehlo: Duration::from_secs(5 * 60),
            timeout_mail: Duration::from_secs(5 * 60),
            timeout_rcpt: Duration::from_secs(5 * 60),
            timeout_data: Duration::from_secs(10 * 60),
        };

        self.core
            .smtp
            .queue
            .connection_strategy
            .get(name)
            .unwrap_or_else(|| {
                if name != "default" {
                    trc::event!(
                        Smtp(trc::SmtpEvent::IdNotFound),
                        Name = CompactString::from(name),
                        Details = "Connection strategy not found",
                        SpanId = session_id,
                    );
                }

                &DEFAULT_CONNECTION
            })
    }

    pub async fn spam_model_reload(&self) -> trc::Result<()> {
        if self.core.spam.classifier.is_some() {
            if let Some(model) = self
                .get_blob(SPAM_CLASSIFIER_KEY, 0..usize::MAX)
                .await
                .and_then(|archive| match archive {
                    Some(archive) => <Archive<ArchiveBytes> as Deserialize>::deserialize(&archive)
                        .and_then(|archive| archive.deserialize_untrusted::<SpamClassifier>())
                        .map(Some),
                    None => Ok(None),
                })
                .caused_by(trc::location!())?
            {
                let last_trained_at = match &model {
                    SpamClassifier::FhClassifier {
                        last_trained_at, ..
                    } => Some(*last_trained_at),
                    SpamClassifier::CcfhClassifier {
                        last_trained_at, ..
                    } => Some(*last_trained_at),
                    SpamClassifier::Disabled => None,
                };

                trc::event!(
                    Spam(SpamEvent::ModelLoaded),
                    Details = last_trained_at.map(trc::Value::Timestamp),
                );
                self.inner.data.spam_classifier.store(Arc::new(model));
            } else {
                trc::event!(Spam(SpamEvent::ModelNotFound));
            }
        }

        Ok(())
    }

    pub async fn total_queued_messages(&self) -> trc::Result<u64> {
        let mut total = 0;
        self.store()
            .iterate(
                IterateParams::new(
                    ValueKey::from(ValueClass::Queue(QueueClass::Message(0))),
                    ValueKey::from(ValueClass::Queue(QueueClass::Message(u64::MAX))),
                )
                .no_values(),
                |_, _| {
                    total += 1;

                    Ok(true)
                },
            )
            .await
            .caused_by(trc::location!())
            .map(|_| total)
    }

    fn cache_directory_recipient(&self, address: &str) {
        self.inner.cache.directory_recipients.insert(
            address.into(),
            (),
            self.inner.cache.directory_recipients_ttl,
        );
    }
}

pub struct AddressResolver<'x>(pub &'x str);

impl ResolveVariable for AddressResolver<'_> {
    fn resolve_variable<'a>(&'a self, _: ExpressionVariable, _: &'a Bump) -> Variable<'a> {
        Variable::from(self.0)
    }
}
