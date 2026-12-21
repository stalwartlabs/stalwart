/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use ahash::AHashMap;
use mail_auth::{
    MessageAuthenticator,
    hickory_resolver::{
        TokioResolver,
        config::{
            CLOUDFLARE, ConnectionConfig, GOOGLE, NameServerConfig, ProtocolConfig, QUAD9,
            ResolverConfig, ResolverOpts,
        },
        net::runtime::TokioRuntimeProvider,
        system_conf::read_system_conf,
    },
};
use registry::schema::{
    enums::{DnsResolverProtocol, PolicyEnforcement},
    prelude::ObjectType,
    structs::{Cache, DnsResolver, MtaSts, SystemSettings},
};
use serde::{Deserialize, Serialize};
use std::{
    fmt::Display,
    hash::{DefaultHasher, Hash, Hasher},
    net::IpAddr,
    str::FromStr,
    sync::Arc,
    time::Instant,
};
use store::registry::bootstrap::Bootstrap;
use utils::cache::CacheItemWeight;

pub struct Resolvers {
    pub dns: MessageAuthenticator,
    pub dnssec: DnssecResolver,
    pub dnssec_available: bool,
}

#[derive(Clone)]
pub struct DnssecResolver {
    pub resolver: TokioResolver,
}

#[derive(Debug, Clone, Copy, Hash, PartialEq, Eq, Serialize, Deserialize)]
pub enum TlsaMatching {
    Full,
    Sha256,
    Sha512,
}

#[derive(Debug, Clone, Hash, PartialEq, Eq, Serialize, Deserialize)]
pub struct TlsaEntry {
    pub is_end_entity: bool,
    pub is_spki: bool,
    pub matching: TlsaMatching,
    pub data: Vec<u8>,
}

#[derive(Debug, Clone, Hash, PartialEq, Eq, Serialize, Deserialize)]
pub struct Tlsa {
    pub entries: Vec<TlsaEntry>,
    pub has_end_entities: bool,
    pub has_intermediates: bool,
}

#[derive(Debug, PartialEq, Eq, Hash, Default, Clone, Copy, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Mode {
    Enforce,
    Testing,
    #[default]
    None,
}

#[derive(Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum MxPattern {
    Equals(String),
    StartsWith(String),
}

#[derive(Debug, PartialEq, Eq, Hash, Clone, Serialize, Deserialize)]
pub struct Policy {
    pub id: String,
    pub mode: Mode,
    pub mx: Box<[MxPattern]>,
    pub max_age: u64,
}

#[derive(Debug, Clone)]
pub struct CachedPolicy {
    pub policy: Arc<Policy>,
    pub expires: Instant,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MtaStsFailureKind {
    TemporaryFetchError,
    PermanentFetchError,
    InvalidPolicy,
}

#[derive(Debug)]
pub struct MtaStsFailure {
    pub id: Box<str>,
    pub kind: MtaStsFailureKind,
    pub reason: Box<str>,
    pub retry_after: Instant,
    pub fallback: Option<CachedPolicy>,
}

#[derive(Debug, Clone)]
pub enum MtaStsEntry {
    Policy(CachedPolicy),
    Failed(Arc<MtaStsFailure>),
}

impl MtaStsEntry {
    pub fn policy_for(
        &self,
        id: &str,
        now: Instant,
    ) -> Option<Result<Arc<Policy>, Arc<MtaStsFailure>>> {
        match self {
            MtaStsEntry::Policy(cached) => {
                (cached.policy.id == id).then(|| Ok(cached.policy.clone()))
            }
            MtaStsEntry::Failed(failure) => {
                let fallback = failure.live_fallback(now);
                if let Some(cached) = fallback.filter(|cached| cached.policy.id == id) {
                    Some(Ok(cached.policy.clone()))
                } else {
                    (&*failure.id == id && now < failure.retry_after).then(|| match fallback {
                        Some(cached) => Ok(cached.policy.clone()),
                        None => Err(failure.clone()),
                    })
                }
            }
        }
    }

    pub fn fallback(&self, now: Instant) -> Option<&CachedPolicy> {
        match self {
            MtaStsEntry::Policy(cached) => Some(cached),
            MtaStsEntry::Failed(failure) => failure.live_fallback(now),
        }
    }
}

impl MtaStsFailure {
    fn live_fallback(&self, now: Instant) -> Option<&CachedPolicy> {
        self.fallback.as_ref().filter(|cached| cached.expires > now)
    }
}

impl CacheItemWeight for MtaStsEntry {
    fn weight(&self) -> u64 {
        match self {
            MtaStsEntry::Policy(cached) => cached.policy.weight(),
            MtaStsEntry::Failed(failure) => {
                (std::mem::size_of::<MtaStsFailure>() + failure.id.len() + failure.reason.len())
                    as u64
                    + failure
                        .fallback
                        .as_ref()
                        .map_or(0, |cached| cached.policy.weight())
            }
        }
    }
}

impl CacheItemWeight for Tlsa {
    fn weight(&self) -> u64 {
        self.entries
            .iter()
            .map(|entry| (entry.data.len() + std::mem::size_of::<TlsaEntry>()) as u64)
            .sum::<u64>()
            + std::mem::size_of::<Tlsa>() as u64
    }
}

impl CacheItemWeight for Policy {
    fn weight(&self) -> u64 {
        (std::mem::size_of::<Policy>()
            + self
                .mx
                .iter()
                .map(|mx| match mx {
                    MxPattern::Equals(t) => t.len(),
                    MxPattern::StartsWith(t) => t.len(),
                })
                .sum::<usize>()) as u64
    }
}

impl Resolvers {
    pub async fn parse(bp: &mut Bootstrap) -> Self {
        let mut resolver_config: ResolverConfig;
        let mut opts = ResolverOpts::default();

        match bp.setting_infallible::<DnsResolver>().await {
            DnsResolver::System(resolver) => match read_system_conf() {
                Ok((config, options)) => {
                    resolver_config = config;
                    opts = options;
                    opts.num_concurrent_reqs = resolver.max_concurrent_requests as usize;
                    opts.timeout = resolver.timeout.into_inner();
                    opts.preserve_intermediates = resolver.preserve_intermediates;
                    opts.try_tcp_on_error = resolver.tcp_on_error;
                    opts.attempts = resolver.attempts as usize;
                    opts.edns0 = resolver.enable_edns;
                }
                Err(err) => {
                    bp.build_error(
                        ObjectType::DnsResolver.singleton(),
                        format!("Failed to read system DNS config: {err}"),
                    );
                    resolver_config = ResolverConfig::udp_and_tcp(&CLOUDFLARE);
                }
            },
            DnsResolver::Custom(resolver) => {
                resolver_config = ResolverConfig::default();
                let mut nameservers: AHashMap<IpAddr, Vec<ConnectionConfig>> = AHashMap::new();

                for server in resolver.servers {
                    let ip = server.address.into_inner();
                    let port = server.port as u16;
                    let protocol = match server.protocol {
                        DnsResolverProtocol::Udp => ProtocolConfig::Udp,
                        DnsResolverProtocol::Tcp => ProtocolConfig::Tcp,
                        DnsResolverProtocol::Tls => ProtocolConfig::Tls {
                            server_name: Arc::from(server.address.to_string()),
                        },
                    };
                    let mut connection = ConnectionConfig::new(protocol);
                    connection.port = port;
                    nameservers.entry(ip).or_default().push(connection);
                }

                for (ip, connections) in nameservers {
                    resolver_config.add_name_server(NameServerConfig::new(ip, true, connections));
                }

                opts.num_concurrent_reqs = resolver.max_concurrent_requests as usize;
                opts.timeout = resolver.timeout.into_inner();
                opts.preserve_intermediates = resolver.preserve_intermediates;
                opts.try_tcp_on_error = resolver.tcp_on_error;
                opts.attempts = resolver.attempts as usize;
                opts.edns0 = resolver.enable_edns;
            }
            DnsResolver::Cloudflare(resolver) => {
                resolver_config = if resolver.use_tls {
                    ResolverConfig::tls(&CLOUDFLARE)
                } else {
                    ResolverConfig::udp_and_tcp(&CLOUDFLARE)
                };

                opts.num_concurrent_reqs = resolver.max_concurrent_requests as usize;
                opts.timeout = resolver.timeout.into_inner();
                opts.preserve_intermediates = resolver.preserve_intermediates;
                opts.try_tcp_on_error = resolver.tcp_on_error;
                opts.attempts = resolver.attempts as usize;
                opts.edns0 = resolver.enable_edns;
            }
            DnsResolver::Quad9(resolver) => {
                resolver_config = if resolver.use_tls {
                    ResolverConfig::tls(&QUAD9)
                } else {
                    ResolverConfig::udp_and_tcp(&QUAD9)
                };
                opts.num_concurrent_reqs = resolver.max_concurrent_requests as usize;
                opts.timeout = resolver.timeout.into_inner();
                opts.preserve_intermediates = resolver.preserve_intermediates;
                opts.try_tcp_on_error = resolver.tcp_on_error;
                opts.attempts = resolver.attempts as usize;
                opts.edns0 = resolver.enable_edns;
            }
            DnsResolver::Google(resolver) => {
                resolver_config = ResolverConfig::udp_and_tcp(&GOOGLE);
                opts.num_concurrent_reqs = resolver.max_concurrent_requests as usize;
                opts.timeout = resolver.timeout.into_inner();
                opts.preserve_intermediates = resolver.preserve_intermediates;
                opts.try_tcp_on_error = resolver.tcp_on_error;
                opts.attempts = resolver.attempts as usize;
                opts.edns0 = resolver.enable_edns;
            }
        }

        // We already have a cache, so disable the built-in cache
        opts.cache_size = 0;

        // Prepare DNSSEC resolver options
        let config_dnssec = resolver_config.clone();
        let mut opts_dnssec = opts.clone();
        opts_dnssec.validate = true;

        let dnssec = DnssecResolver {
            resolver: TokioResolver::builder_with_config(
                config_dnssec,
                TokioRuntimeProvider::default(),
            )
            .with_options(opts_dnssec)
            .build()
            .expect("Failed to build DNSSEC resolver"),
        };

        let negative_ttl = bp.setting_infallible::<Cache>().await.negative_ttl;

        Resolvers {
            #[cfg(not(stalwart_tests))]
            dnssec_available: ensure_dnssec(&resolver_config, &dnssec.resolver).await,
            #[cfg(stalwart_tests)]
            dnssec_available: true,
            dns: MessageAuthenticator::new(resolver_config, opts)
                .unwrap()
                .with_max_negative_ttl(negative_ttl.into_inner()),
            dnssec,
        }
    }
}

#[cfg(not(stalwart_tests))]
async fn ensure_dnssec(config: &ResolverConfig, resolver: &TokioResolver) -> bool {
    config.name_servers().iter().any(|name_server| {
        name_server
            .connections
            .iter()
            .any(|connection| !matches!(connection.protocol, ProtocolConfig::Udp))
    }) && resolver
        .lookup(
            hickory_proto::rr::Name::root(),
            hickory_proto::rr::RecordType::DNSKEY,
        )
        .await
        .is_ok_and(|lookup| {
            lookup
                .answers()
                .iter()
                .any(|record| record.proof.is_secure())
        })
}

impl Policy {
    pub async fn try_parse(bp: &mut Bootstrap) -> Option<Self> {
        let mta = bp.setting_infallible::<MtaSts>().await;

        if matches!(mta.mode, PolicyEnforcement::Disable) {
            return None;
        }

        let mut mx_hosts = mta.mx_hosts.into_inner();

        if mx_hosts.is_empty() {
            let settings = bp.setting_infallible::<SystemSettings>().await;
            let default_host = settings.default_hostname.as_str();
            mx_hosts = settings
                .mail_exchangers
                .iter()
                .map(|mx| mx.hostname.as_deref().unwrap_or(default_host).to_string())
                .collect();
        }

        if !mx_hosts.is_empty() {
            mx_hosts.sort_unstable();
            mx_hosts.dedup();

            let mut policy = Policy {
                id: Default::default(),
                mode: match mta.mode {
                    PolicyEnforcement::Enforce => Mode::Enforce,
                    PolicyEnforcement::Testing => Mode::Testing,
                    PolicyEnforcement::Disable => Mode::None,
                },
                mx: mx_hosts
                    .into_iter()
                    .map(|mx| {
                        if let Some(mx) = mx.strip_prefix("*.") {
                            MxPattern::StartsWith(mx.to_string())
                        } else {
                            MxPattern::Equals(mx)
                        }
                    })
                    .collect(),
                max_age: mta.max_age.into_inner().as_secs(),
            };

            policy.id = policy.hash().to_string();

            Some(policy)
        } else {
            None
        }
    }

    fn hash(&self) -> u64 {
        let mut s = DefaultHasher::new();
        self.mode.hash(&mut s);
        self.max_age.hash(&mut s);
        self.mx.hash(&mut s);
        s.finish()
    }
}

impl FromStr for Mode {
    type Err = String;
    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "enforce" => Ok(Self::Enforce),
            "testing" | "test" => Ok(Self::Testing),
            "none" => Ok(Self::None),
            _ => Err(format!("Invalid mode value {value:?}")),
        }
    }
}

impl Default for Resolvers {
    fn default() -> Self {
        let (config, opts) = match read_system_conf() {
            Ok(conf) => conf,
            Err(_) => (
                ResolverConfig::udp_and_tcp(&CLOUDFLARE),
                ResolverOpts::default(),
            ),
        };

        let config_dnssec = config.clone();
        let mut opts_dnssec = opts.clone();
        opts_dnssec.validate = true;

        Self {
            dns: MessageAuthenticator::new(config, opts).expect("Failed to build DNS resolver"),
            dnssec: DnssecResolver {
                resolver: TokioResolver::builder_with_config(
                    config_dnssec,
                    TokioRuntimeProvider::default(),
                )
                .with_options(opts_dnssec)
                .build()
                .expect("Failed to build DNSSEC resolver"),
            },
            dnssec_available: true,
        }
    }
}

impl Display for Policy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("version: STSv1\r\n")?;
        f.write_str("mode: ")?;
        match self.mode {
            Mode::Enforce => f.write_str("enforce")?,
            Mode::Testing => f.write_str("testing")?,
            Mode::None => f.write_str("none")?,
        }
        f.write_str("\r\nmax_age: ")?;
        self.max_age.fmt(f)?;
        f.write_str("\r\n")?;

        for mx in &self.mx {
            f.write_str("mx: ")?;
            mx.fmt(f)?;
            f.write_str("\r\n")?;
        }

        Ok(())
    }
}

impl Display for MxPattern {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            MxPattern::Equals(mx) => f.write_str(mx),
            MxPattern::StartsWith(mx) => {
                f.write_str("*.")?;
                f.write_str(mx)
            }
        }
    }
}

impl Clone for Resolvers {
    fn clone(&self) -> Self {
        Self {
            dns: self.dns.clone(),
            dnssec: self.dnssec.clone(),
            dnssec_available: self.dnssec_available,
        }
    }
}

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../../../stalwart-tests/unit/common/src/config/smtp/resolver/tests.rs"]
mod tests;
