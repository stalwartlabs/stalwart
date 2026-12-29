/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::{
    DEFAULT_TLS_TIMEOUT, Listener, Listeners, ServerProtocol, TcpListener,
    tls::{TLS12_VERSION, TLS13_VERSION},
};
use crate::{
    Inner,
    network::{TcpAcceptor, tls::CertificateResolver},
};
use registry::{
    schema::{
        enums::{NetworkListenerProtocol, TlsCipherSuite, TlsKeyExchangeGroup, TlsVersion},
        prelude::{ObjectType, SocketAddr},
        structs::{ClusterListenerGroup, NetworkListener, SystemSettings, TlsClientAuth},
    },
    types::{id::ObjectId, map::Map},
};
use rustls::{
    ALL_VERSIONS, NamedGroup, ServerConfig, SupportedCipherSuite,
    crypto::aws_lc_rs::{ALL_CIPHER_SUITES, cipher_suite::*, default_provider},
};
use socket2::SockRef;
use std::{
    iter,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr as StdSocketAddr},
    sync::Arc,
};
use store::registry::{RegistryObject, bootstrap::Bootstrap};
use tokio::net::TcpSocket;
use tokio_rustls::TlsAcceptor;
use types::id::Id;
use utils::{failed, snowflake::SnowflakeIdGenerator, tls::client_cert_verifier};

const DEFAULT_RECOVERY_MODE_PORT: u16 = 8080;

pub fn recovery_mode_addr() -> StdSocketAddr {
    let ip = match std::env::var("STALWART_RECOVERY_MODE_BIND")
        .ok()
        .filter(|value| !value.trim().is_empty())
    {
        Some(ip) => ip.trim().parse().unwrap_or_else(|_| {
            failed(&format!(
                "Invalid STALWART_RECOVERY_MODE_BIND value {ip:?}: expected an IP address."
            ))
        }),
        None => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
    };
    let port = match std::env::var("STALWART_RECOVERY_MODE_PORT")
        .ok()
        .filter(|value| !value.trim().is_empty())
    {
        Some(port) => port.trim().parse().unwrap_or_else(|_| {
            failed(&format!(
                "Invalid STALWART_RECOVERY_MODE_PORT value {port:?}: expected a port number."
            ))
        }),
        None => DEFAULT_RECOVERY_MODE_PORT,
    };
    StdSocketAddr::new(ip, port)
}

impl Listeners {
    pub async fn parse(bp: &mut Bootstrap) -> Self {
        // Parse ACME managers
        let mut servers = Listeners {
            span_id_gen: Arc::new(SnowflakeIdGenerator::new()),
            ..Default::default()
        };

        // Parse servers
        if !bp.registry.is_recovery_mode() {
            let system = bp.setting_infallible::<SystemSettings>().await;
            for listener in bp.list_infallible::<NetworkListener>().await {
                if bp.role.as_ref().is_none_or(|r| match &r.listeners {
                    ClusterListenerGroup::EnableAll => true,
                    ClusterListenerGroup::DisableAll => false,
                    ClusterListenerGroup::EnableSome(group) => {
                        group.listener_ids.iter().any(|id| *id == listener.id.id())
                    }
                    ClusterListenerGroup::DisableSome(group) => {
                        !group.listener_ids.iter().any(|id| *id == listener.id.id())
                    }
                }) {
                    servers.parse_server(bp, listener, &system);
                }
            }
        } else {
            servers.parse_server(
                bp,
                RegistryObject {
                    id: ObjectId::new(ObjectType::NetworkListener, Id::singleton()),
                    object: NetworkListener {
                        bind: Map::new(vec![SocketAddr(recovery_mode_addr())]),
                        name: "http-recovery".to_string(),
                        protocol: NetworkListenerProtocol::Http,
                        implicit_tls: false,
                        ..Default::default()
                    },
                    revision: 0,
                },
                &SystemSettings::default(),
            );
        }
        servers
    }

    pub fn parse_server(
        &mut self,
        bp: &mut Bootstrap,
        listener: RegistryObject<NetworkListener>,
        system: &SystemSettings,
    ) {
        let id = listener.id;
        let revision = listener.revision;
        let listener = listener.object;

        // Parse protocol
        let protocol = match listener.protocol {
            NetworkListenerProtocol::Smtp => ServerProtocol::Smtp,
            NetworkListenerProtocol::Lmtp => ServerProtocol::Lmtp,
            NetworkListenerProtocol::Http => ServerProtocol::Http,
            NetworkListenerProtocol::Imap => ServerProtocol::Imap,
            NetworkListenerProtocol::Pop3 => ServerProtocol::Pop3,
            NetworkListenerProtocol::ManageSieve => ServerProtocol::ManageSieve,
        };

        // Build listeners
        let mut listeners = Vec::new();
        for addr in listener.bind.iter() {
            // Parse bind address and build socket
            let mut addr = addr.0;
            let socket = match if addr.is_ipv4() {
                TcpSocket::new_v4()
            } else {
                TcpSocket::new_v6()
            } {
                Ok(socket) => socket,
                Err(err)
                    if is_ipv6_unsupported(&err)
                        && addr.is_ipv6()
                        && addr.ip().is_unspecified() =>
                {
                    let v4_addr =
                        StdSocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), addr.port());
                    bp.build_warning(
                        id,
                        format!(
                            "IPv6 unavailable on this host ({err}); \
                             falling back from {addr} to {v4_addr}"
                        ),
                    );
                    addr = v4_addr;
                    match TcpSocket::new_v4() {
                        Ok(socket) => socket,
                        Err(err) => {
                            bp.build_error(
                                id,
                                format!("Failed to create IPv4 fallback socket: {err}"),
                            );
                            return;
                        }
                    }
                }
                Err(err) => {
                    bp.build_error(id, format!("Failed to create socket: {err}"));
                    return;
                }
            };

            let mut v4_companion = None;
            if addr.is_ipv6() && addr.ip().is_unspecified() {
                let has_v4_wildcard = listener.bind.iter().any(|other| {
                    other.0.is_ipv4()
                        && other.0.ip().is_unspecified()
                        && other.0.port() == addr.port()
                });
                if has_v4_wildcard {
                    if let Err(err) = SockRef::from(&socket).set_only_v6(true) {
                        bp.build_warning(
                            id,
                            format!("Failed to enable IPV6_V6ONLY on {addr} ({err})"),
                        );
                    }
                } else if let Err(err) = SockRef::from(&socket).set_only_v6(false) {
                    let v4_addr =
                        StdSocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), addr.port());
                    bp.build_warning(
                        id,
                        format!(
                            "Failed to disable IPV6_V6ONLY on {addr} ({err}); \
                             binding an additional IPv4 socket on {v4_addr}"
                        ),
                    );
                    match TcpSocket::new_v4() {
                        Ok(socket) => v4_companion = Some((socket, v4_addr)),
                        Err(err) => {
                            bp.build_error(
                                id,
                                format!("Failed to create IPv4 socket for {v4_addr}: {err}"),
                            );
                            return;
                        }
                    }
                }
            }

            for (socket, addr) in iter::once((socket, addr)).chain(v4_companion) {
                if let Err(err) = configure_socket(&socket, &listener) {
                    bp.build_error(id, err);
                    return;
                }

                listeners.push(TcpListener {
                    socket,
                    addr,
                    ttl: listener.socket_ttl.map(|v| v as u32),
                    backlog: listener.socket_backlog.map(|v| v as u32),
                    nodelay: listener.socket_no_delay,
                });
            }
        }

        let span_id_gen = self.span_id_gen.clone();

        self.servers.push(Listener {
            max_connections: listener.max_connections.unwrap_or(system.max_connections),
            tls_timeout: listener
                .tls_timeout
                .map_or(DEFAULT_TLS_TIMEOUT, |timeout| timeout.into_inner()),
            id: listener.name.clone(),
            registry_id: id,
            protocol,
            listeners,
            proxy_networks: if !listener.override_proxy_trusted_networks.is_empty() {
                listener.override_proxy_trusted_networks.as_slice().to_vec()
            } else {
                system.proxy_trusted_networks.as_slice().to_vec()
            },
            span_id_gen,
        });
        self.parsed_listeners.push(RegistryObject {
            id,
            object: listener,
            revision,
        });
    }

    pub async fn parse_tcp_acceptors(&mut self, bp: &mut Bootstrap, inner: Arc<Inner>) {
        let resolver = Arc::new(CertificateResolver::new(inner.clone()));

        for listener in std::mem::take(&mut self.parsed_listeners) {
            let id = listener.id;
            let listener = listener.object;

            if matches!(listener.tls_client_auth, TlsClientAuth::Required(_))
                && !(listener.use_tls && listener.implicit_tls)
            {
                bp.build_error(
                    id,
                    "Client certificates require implicit TLS, otherwise clients can skip the handshake",
                );
                continue;
            }

            // Build TLS config
            let acceptor = if listener.use_tls {
                // Parse protocol versions
                let mut tls_v2 = true;
                let mut tls_v3 = true;

                for disabled in listener.tls_disable_protocols {
                    match disabled {
                        TlsVersion::Tls12 => {
                            tls_v2 = false;
                        }
                        TlsVersion::Tls13 => {
                            tls_v3 = false;
                        }
                    }
                }

                // Parse cipher suites
                let mut disabled_ciphers: Vec<SupportedCipherSuite> = Vec::new();
                for disabled in listener.tls_disable_cipher_suites {
                    disabled_ciphers.push(match disabled {
                        TlsCipherSuite::Tls13Aes256GcmSha384 => TLS13_AES_256_GCM_SHA384,
                        TlsCipherSuite::Tls13Aes128GcmSha256 => TLS13_AES_128_GCM_SHA256,
                        TlsCipherSuite::Tls13Chacha20Poly1305Sha256 => {
                            TLS13_CHACHA20_POLY1305_SHA256
                        }
                        TlsCipherSuite::TlsEcdheEcdsaWithAes256GcmSha384 => {
                            TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384
                        }
                        TlsCipherSuite::TlsEcdheEcdsaWithAes128GcmSha256 => {
                            TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
                        }
                        TlsCipherSuite::TlsEcdheEcdsaWithChacha20Poly1305Sha256 => {
                            TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256
                        }
                        TlsCipherSuite::TlsEcdheRsaWithAes256GcmSha384 => {
                            TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384
                        }
                        TlsCipherSuite::TlsEcdheRsaWithAes128GcmSha256 => {
                            TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
                        }
                        TlsCipherSuite::TlsEcdheRsaWithChacha20Poly1305Sha256 => {
                            TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256
                        }
                    });
                }

                // Build cert provider
                let mut provider = default_provider();
                if !disabled_ciphers.is_empty() {
                    provider.cipher_suites = ALL_CIPHER_SUITES
                        .iter()
                        .filter(|suite| !disabled_ciphers.contains(suite))
                        .copied()
                        .collect();
                }

                for disabled in listener.tls_disable_groups {
                    let disabled = match disabled {
                        TlsKeyExchangeGroup::X25519mlkem768 => NamedGroup::X25519MLKEM768,
                        TlsKeyExchangeGroup::Secp384r1 => NamedGroup::secp384r1,
                        TlsKeyExchangeGroup::X25519 => NamedGroup::X25519,
                        TlsKeyExchangeGroup::Secp256r1 => NamedGroup::secp256r1,
                    };
                    provider.kx_groups.retain(|group| group.name() != disabled);
                }

                let provider = Arc::new(provider);
                let client_verifier = match &listener.tls_client_auth {
                    TlsClientAuth::Disabled => None,
                    TlsClientAuth::Required(required) => {
                        let verifier = match (
                            required.ca_certificates.value().await,
                            required.revocation_lists.value().await,
                        ) {
                            (Ok(ca_certificates), Ok(revocation_lists)) => client_cert_verifier(
                                ca_certificates.as_bytes(),
                                revocation_lists.as_ref().map(|crl| crl.as_bytes()),
                                provider.clone(),
                            ),
                            (Err(err), _) | (_, Err(err)) => Err(err),
                        };
                        match verifier {
                            Ok(verifier) => Some(verifier),
                            Err(err) => {
                                bp.build_error(
                                    id,
                                    format!("Invalid client certificate settings: {err}"),
                                );
                                continue;
                            }
                        }
                    }
                };

                // Build server config
                let mut server_config = match ServerConfig::builder_with_provider(provider)
                    .with_protocol_versions(if tls_v3 == tls_v2 {
                        ALL_VERSIONS
                    } else if tls_v3 {
                        TLS13_VERSION
                    } else {
                        TLS12_VERSION
                    }) {
                    Ok(server_config) => match client_verifier {
                        Some(verifier) => server_config.with_client_cert_verifier(verifier),
                        None => server_config.with_no_client_auth(),
                    }
                    .with_cert_resolver(resolver.clone()),
                    Err(err) => {
                        bp.build_error(id, format!("Failed to build TLS server config: {err}"));
                        continue;
                    }
                };

                server_config.ignore_client_order = listener.tls_ignore_client_order;

                // Build acceptor
                let default_config = Arc::new(server_config);
                TcpAcceptor::Tls {
                    acceptor: TlsAcceptor::from(default_config.clone()),
                    config: default_config,
                    implicit: listener.implicit_tls,
                }
            } else {
                TcpAcceptor::Plain
            };

            self.tcp_acceptors.insert(listener.name, acceptor);
        }
    }
}

fn configure_socket(socket: &TcpSocket, listener: &NetworkListener) -> Result<(), String> {
    socket
        .set_reuseaddr(listener.socket_reuse_address)
        .map_err(|err| format!("Failed to set SO_REUSEADDR: {err}"))?;

    #[cfg(not(target_env = "msvc"))]
    socket
        .set_reuseport(listener.socket_reuse_port)
        .map_err(|err| format!("Failed to set SO_REUSEPORT: {err}"))?;

    if let Some(send_size) = listener.socket_send_buffer_size {
        socket
            .set_send_buffer_size(send_size as u32)
            .map_err(|err| format!("Failed to set SO_SNDBUF: {err}"))?;
    }

    if let Some(recv_size) = listener.socket_receive_buffer_size {
        socket
            .set_recv_buffer_size(recv_size as u32)
            .map_err(|err| format!("Failed to set SO_RCVBUF: {err}"))?;
    }

    if let Some(tos) = listener.socket_tos_v4 {
        socket
            .set_tos_v4(tos as u32)
            .map_err(|err| format!("Failed to set IP_TOS: {err}"))?;
    }

    Ok(())
}

fn is_ipv6_unsupported(err: &std::io::Error) -> bool {
    let code = err.raw_os_error();
    #[cfg(unix)]
    {
        matches!(code, Some(libc::EAFNOSUPPORT) | Some(libc::EPROTONOSUPPORT))
    }
    #[cfg(windows)]
    {
        matches!(code, Some(10047) | Some(10043))
    }
    #[cfg(not(any(unix, windows)))]
    {
        false
    }
}

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../../../stalwart-tests/unit/common/src/config/server/listener/tests.rs"]
mod tests;
