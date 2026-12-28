/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{
    api::set::SetFailure,
    registry::{
        mapping::{ObjectResponse, branding::BrandTarget},
        prepare::{PrepareContext, PrepareObject, PrepareResult},
    },
};
use common::{
    Server,
    network::{
        acme::order::is_within_domain,
        dkim::generate_dkim_selector,
        dns::{records::publishes_web_key_host, update::DnsUpdater},
    },
};
use jmap_proto::error::set::{SetError, SetErrorType};
use registry::{
    schema::{
        enums::{AcmeChallengeType, DkimSignatureType, DnsRecordType},
        prelude::{ObjectType, Property},
        structs::{
            AcmeProvider, CertificateManagement, CertificateManagementProperties, DkimManagement,
            DkimManagementProperties, DnsManagement, DnsServer, Domain, Task, TaskDnsManagement,
            TaskDomainManagement, TaskStatus,
        },
    },
    types::map::Map,
};
use std::{borrow::Cow, sync::Arc};
use types::id::Id;
use utils::outbound::{
    OutboundAccess, OutboundError, OutboundPolicy, OutboundTarget, TrustedDestinations,
};
// SPDX-SnippetBegin
// SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
// SPDX-License-Identifier: LicenseRef-SEL
#[cfg(feature = "enterprise")]
use crate::registry::mapping::branding::{BrandLocks, OwnLocks};
#[cfg(feature = "enterprise")]
use common::brand::BrandKey;
// SPDX-SnippetEnd

const MAX_HOSTNAME_LEN: usize = 253;
const MAX_LABEL_LEN: usize = 63;

struct DomainChange<'x> {
    domain: &'x Domain,
    old: Option<&'x Domain>,
}

trait IssuableNames {
    fn is_issuable_name(&self, name: &str) -> bool;

    fn tenant_id(&self) -> Option<Id>;
}

trait DnsDestination {
    fn check_destination(
        &self,
        trusted: &Arc<TrustedDestinations>,
    ) -> impl Future<Output = Result<(), (Property, OutboundError)>> + Send;
}

impl PrepareObject for Domain {
    async fn prepare(&mut self, old: Option<&Self>, cx: &mut PrepareContext<'_>) -> PrepareResult {
        BrandTarget {
            parent: Some(Property::Branding),
            // SPDX-SnippetBegin
            // SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
            // SPDX-License-Identifier: LicenseRef-SEL
            #[cfg(feature = "enterprise")]
            locks: {
                let key = self
                    .member_tenant_id
                    .map_or(BrandKey::Global, |id| BrandKey::Tenant(id.document_id()));
                if old.is_some_and(|old| old.member_tenant_id != self.member_tenant_id) {
                    BrandLocks::Moved(key)
                } else {
                    BrandLocks::Unchanged(key)
                }
            },
            #[cfg(feature = "enterprise")]
            own_locks: OwnLocks::default(),
            #[cfg(feature = "enterprise")]
            policy: cx.outbound_policy,
            // SPDX-SnippetEnd
        }
        .check(cx.server, &self.branding, old.map(|old| &old.branding))
        .await?;

        let change = DomainChange { domain: self, old };
        change.check_dkim_selector()?;
        change.check_certificate_names()?;
        change.check_unique_names(cx.server).await?;
        change.schedule(cx).await?;
        Ok(ObjectResponse::default())
    }
}

impl DomainChange<'_> {
    fn check_dkim_selector(&self) -> Result<(), SetError<Property>> {
        let DkimManagement::Automatic(DkimManagementProperties {
            selector_template, ..
        }) = &self.domain.dkim_management
        else {
            return Ok(());
        };
        let is_changed = self.old.is_none_or(|old| {
            matches!(
                &old.dkim_management,
                DkimManagement::Automatic(old) if old.selector_template != *selector_template
            )
        });
        if is_changed {
            generate_dkim_selector(selector_template, DkimSignatureType::Dkim1RsaSha256)
                .map_err(|err| SetError::invalid_property(Property::SelectorTemplate, err))?;
        }
        Ok(())
    }

    fn check_certificate_names(&self) -> Result<(), SetError<Property>> {
        let CertificateManagement::Automatic(CertificateManagementProperties {
            subject_alternative_names,
            ..
        }) = &self.domain.certificate_management
        else {
            return Ok(());
        };
        let tenant_id = self.domain.tenant_id();
        let old_names = self
            .old
            .filter(|old| old.tenant_id() == tenant_id)
            .and_then(|old| match &old.certificate_management {
                CertificateManagement::Automatic(props) => Some(&props.subject_alternative_names),
                CertificateManagement::Manual => None,
            });
        match subject_alternative_names.iter().find(|name| {
            old_names.is_none_or(|old| !old.contains(name)) && !self.domain.is_issuable_name(name)
        }) {
            Some(name) => {
                let scope = if tenant_id.is_some() {
                    "within this domain or its aliases"
                } else {
                    "under a public suffix"
                };
                Err(SetError::invalid_property(
                    Property::SubjectAlternativeNames,
                    format!(
                        "{name:?} is not a valid hostname {scope}; names containing a dot are used as written"
                    ),
                ))
            }
            None => Ok(()),
        }
    }

    async fn check_unique_names(&self, server: &Server) -> Result<(), SetFailure<Property>> {
        let domain = self.domain;
        let check_name = self
            .old
            .is_none_or(|old| old.name != domain.name && !old.aliases.contains(&domain.name));
        let mut lookups = Vec::with_capacity(usize::from(check_name) + domain.aliases.len() * 2);
        if check_name {
            lookups.push((Property::Aliases, domain.name.as_bytes()));
        }
        for alias in domain.aliases.iter().filter(|alias| {
            *alias != &domain.name
                && self
                    .old
                    .is_none_or(|old| !old.aliases.contains(*alias) && &old.name != *alias)
        }) {
            lookups.push((Property::Name, alias.as_bytes()));
            lookups.push((Property::Aliases, alias.as_bytes()));
        }
        if !lookups.is_empty()
            && let Some((position, existing)) = server
                .registry()
                .first_primary_key(ObjectType::Domain.into(), &lookups)
                .await?
        {
            return Err(SetError::new(SetErrorType::PrimaryKeyViolation)
                .with_property(if check_name && position == 0 {
                    Property::Name
                } else {
                    Property::Aliases
                })
                .with_object_id(existing)
                .into());
        }
        Ok(())
    }

    async fn schedule(&self, cx: &mut PrepareContext<'_>) -> Result<(), SetFailure<Property>> {
        let dns_task = self.dns_task();
        let renews_after_dns = dns_task
            .as_ref()
            .is_some_and(|task| task.on_success_renew_certificate);
        cx.tasks.extend(dns_task.map(Task::DnsManagement));

        if self.rotates_dkim() || self.starts_publishing_dkim() {
            cx.tasks.push(Task::DkimManagement(TaskDomainManagement {
                domain_id: Id::default(),
                status: TaskStatus::now(),
            }));
        }

        if let CertificateManagement::Automatic(details) = &self.domain.certificate_management {
            let is_changed = self
                .old
                .is_none_or(|old| old.certificate_management != self.domain.certificate_management);
            if is_changed && !(renews_after_dns && self.old.is_none()) {
                self.check_acme_provider(cx.server, details.acme_provider_id)
                    .await?;
            }
            if !renews_after_dns && (is_changed || self.enables_web_keys()) {
                cx.tasks.push(Task::AcmeRenewal(TaskDomainManagement {
                    domain_id: Id::default(),
                    status: TaskStatus::now(),
                }));
            }
        }
        Ok(())
    }

    async fn check_acme_provider(
        &self,
        server: &Server,
        provider_id: Id,
    ) -> Result<(), SetFailure<Property>> {
        let Some(provider) = server
            .registry()
            .object::<AcmeProvider>(provider_id)
            .await?
        else {
            return Err(SetError::invalid_property(
                Property::AcmeProviderId,
                "ACME provider not found",
            )
            .into());
        };
        if matches!(provider.challenge_type, AcmeChallengeType::Dns01)
            && !matches!(self.domain.dns_management, DnsManagement::Automatic(_))
        {
            return Err(SetError::invalid_property(
                Property::AcmeProviderId,
                "ACME provider requires automatic DNS management",
            )
            .into());
        }
        Ok(())
    }

    fn dns_task(&self) -> Option<TaskDnsManagement> {
        let has_acme = matches!(
            self.domain.certificate_management,
            CertificateManagement::Automatic(_)
        );
        let (update_records, on_success_renew_certificate) = match &self.domain.dns_management {
            DnsManagement::Automatic(details)
                if self.old.is_none_or(|old| {
                    !matches!(old.dns_management, DnsManagement::Automatic(_))
                }) =>
            {
                let rotates_dkim = self.rotates_dkim();
                (
                    details
                        .publish_records
                        .iter()
                        .filter(|&&record| record != DnsRecordType::Dkim || !rotates_dkim)
                        .copied()
                        .collect(),
                    has_acme && (self.old.is_none() || self.enables_web_keys()),
                )
            }
            _ => {
                let update_records = self.changed_records();
                if update_records.is_empty() {
                    return None;
                }
                (update_records, has_acme && self.publishes_web_keys())
            }
        };
        Some(TaskDnsManagement {
            domain_id: Id::default(),
            update_records: Map::new(update_records),
            on_success_renew_certificate,
            status: TaskStatus::now(),
        })
    }

    fn changed_records(&self) -> Vec<DnsRecordType> {
        let dns = &self.domain.dns_management;
        let mut records = Vec::new();
        if self.starts_publishing_dkim() {
            records.push(DnsRecordType::Dkim);
        }
        if dns.publishes(DnsRecordType::Dkim2Policy)
            && self.old.is_some_and(|old| {
                old.dns_management.allows_subdomain_signing() != dns.allows_subdomain_signing()
                    || !old.dns_management.publishes(DnsRecordType::Dkim2Policy)
            })
        {
            records.push(DnsRecordType::Dkim2Policy);
        }
        if self.publishes_web_keys() {
            records.push(DnsRecordType::OpenPgpKey);
            if dns.publishes(DnsRecordType::Tlsa) {
                records.push(DnsRecordType::Tlsa);
            }
        }
        if let DnsManagement::Automatic(new) = dns
            && let Some(previous) = self.old
            && let DnsManagement::Automatic(old) = &previous.dns_management
        {
            let target_changed = new.dns_server_id != old.dns_server_id
                || new.origin.as_deref().unwrap_or(&self.domain.name)
                    != old.origin.as_deref().unwrap_or(&previous.name);
            for &record in new.publish_records.iter() {
                if (target_changed || !old.publish_records.contains(&record))
                    && !records.contains(&record)
                {
                    records.push(record);
                }
            }
        }
        records
    }

    fn rotates_dkim(&self) -> bool {
        matches!(self.domain.dkim_management, DkimManagement::Automatic(_))
            && self
                .old
                .is_none_or(|old| old.dkim_management != self.domain.dkim_management)
    }

    fn starts_publishing_dkim(&self) -> bool {
        !self.rotates_dkim()
            && matches!(self.domain.dkim_management, DkimManagement::Automatic(_))
            && self.domain.dns_management.publishes(DnsRecordType::Dkim)
            && self
                .old
                .is_some_and(|old| !old.dns_management.publishes(DnsRecordType::Dkim))
    }

    fn enables_web_keys(&self) -> bool {
        publishes_web_key_host(self.domain)
            && self.old.is_some_and(|old| !publishes_web_key_host(old))
    }

    fn publishes_web_keys(&self) -> bool {
        self.enables_web_keys()
            && self
                .domain
                .dns_management
                .publishes(DnsRecordType::OpenPgpKey)
    }
}

impl IssuableNames for Domain {
    fn is_issuable_name(&self, name: &str) -> bool {
        if !name.contains('.') {
            return (name == "*" || is_ldh_label(name))
                && name.len() + 1 + self.name.len() <= MAX_HOSTNAME_LEN;
        }
        let name = if name.bytes().any(|b| b.is_ascii_uppercase()) {
            Cow::Owned(name.to_ascii_lowercase())
        } else {
            Cow::Borrowed(name)
        };
        let hostname = name.strip_prefix("*.").unwrap_or(&name);
        hostname.len() <= MAX_HOSTNAME_LEN
            && hostname.split('.').all(is_ldh_label)
            && (is_within_domain(hostname, &self.name, self.aliases.as_slice())
                || (self.tenant_id().is_none()
                    && psl::domain(hostname.as_bytes())
                        .is_some_and(|d| d.suffix().typ().is_some())))
    }

    // SPDX-SnippetBegin
    // SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
    // SPDX-License-Identifier: LicenseRef-SEL
    #[cfg(feature = "enterprise")]
    fn tenant_id(&self) -> Option<Id> {
        self.member_tenant_id
    }
    // SPDX-SnippetEnd

    #[cfg(not(feature = "enterprise"))]
    fn tenant_id(&self) -> Option<Id> {
        None
    }
}

impl PrepareObject for DnsServer {
    async fn prepare(&mut self, old: Option<&Self>, cx: &mut PrepareContext<'_>) -> PrepareResult {
        if old.is_some_and(|old| old == self) {
            return Ok(ObjectResponse::default());
        }
        if cx.outbound_policy == OutboundPolicy::PublicOnly {
            self.check_destination(&cx.server.core.network.tenant_trusted_destinations)
                .await
                .map_err(|(property, err)| SetError::invalid_property(property, err.as_str()))?;
        }
        DnsUpdater::build(self.clone(), cx.server.core.clone())
            .await
            .map_err(|err| {
                SetError::invalid_properties()
                    .with_description(format!("Failed to build DNS server: {err}"))
            })?;
        Ok(ObjectResponse::default())
    }
}

impl DnsDestination for DnsServer {
    async fn check_destination(
        &self,
        trusted: &Arc<TrustedDestinations>,
    ) -> Result<(), (Property, OutboundError)> {
        let access = OutboundAccess::Listed(trusted.clone());
        let check_url = |url: &str, property: Property| {
            access
                .parse_url(url)
                .map(|_| ())
                .map_err(|err| (property, err))
        };

        match self {
            DnsServer::Tsig(server) => access
                .check_ip(server.host.into_inner())
                .map_err(|err| (Property::Host, err)),
            DnsServer::BluecatV2(server) => check_url(&server.url, Property::Url),
            DnsServer::Cpanel(server) => check_url(&server.url, Property::Url),
            DnsServer::Plesk(server) => check_url(&server.url, Property::Url),
            DnsServer::PowerDns(server) => server
                .url
                .as_deref()
                .ok_or((Property::Url, OutboundError::MissingHost))
                .and_then(|url| check_url(url, Property::Url)),
            DnsServer::UltraDns(server) => server
                .url
                .as_deref()
                .map_or(Ok(()), |url| check_url(url, Property::Url)),
            DnsServer::EdgeDns(server) => check_url(&host_url(&server.host), Property::Host),
            DnsServer::Infoblox(server) => check_url(&host_url(&server.host), Property::Host),
            DnsServer::Volcengine(server) => {
                let url = server.host.as_deref().map(host_url);
                let is_listed = url
                    .as_deref()
                    .is_some_and(|url| trusted.contains(OutboundTarget::Url(url)));
                if server.scheme.as_deref().is_some_and(|scheme| {
                    !scheme.eq_ignore_ascii_case("https")
                        && !(is_listed && scheme.eq_ignore_ascii_case("http"))
                }) {
                    Err((Property::Scheme, OutboundError::InsecureScheme))
                } else {
                    url.map_or(Ok(()), |url| check_url(&url, Property::Host))
                }
            }
            DnsServer::GoogleCloudDns(server) => {
                let Ok(service_account) = server.service_account_json.secret().await else {
                    return Ok(());
                };
                serde_json::from_str::<ServiceAccountTokenUri<'_>>(&service_account)
                    .ok()
                    .and_then(|account| account.token_uri)
                    .map_or(Ok(()), |token_uri| {
                        check_url(&token_uri, Property::ServiceAccountJson)
                    })
            }
            _ => Ok(()),
        }
    }
}

fn is_ldh_label(label: &str) -> bool {
    !label.is_empty()
        && label.len() <= MAX_LABEL_LEN
        && !label.starts_with('-')
        && !label.ends_with('-')
        && label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

fn host_url(host: &str) -> Cow<'_, str> {
    if host.contains("://") {
        Cow::Borrowed(host)
    } else {
        Cow::Owned(format!("https://{host}"))
    }
}

#[derive(serde::Deserialize)]
struct ServiceAccountTokenUri<'x> {
    #[serde(borrow)]
    token_uri: Option<Cow<'x, str>>,
}

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../../../stalwart-tests/unit/jmap/src/registry/mapping/domain/tests.rs"]
mod tests;
