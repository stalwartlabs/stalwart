/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{
    KV_ACME, Server,
    network::acme::{SerializedCert, StaticResolver, directory::ACME_TLS_ALPN_NAME},
};
use compact_str::{CompactString, ToCompactString};
use rustls::{
    Error, ServerConfig,
    crypto::aws_lc_rs::{default_provider, sign::any_ecdsa_type},
    server::{ClientHello, ResolvesServerCert},
    sign::CertifiedKey,
};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use std::sync::Arc;
use store::{
    dispatch::lookup::KeyValue,
    write::{Archive, ArchiveBytes},
};
use trc::AcmeEvent;

impl Server {
    pub(crate) async fn build_acme_certificate(&self, domain: &str) -> Option<Arc<CertifiedKey>> {
        match self
            .in_memory_store()
            .key_get::<Archive<ArchiveBytes>>(KeyValue::<()>::build_key(KV_ACME, domain))
            .await
        {
            Ok(Some(cert_)) => match cert_.unarchive::<SerializedCert>() {
                Ok(cert) => {
                    match any_ecdsa_type(&PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
                        cert.private_key.as_ref(),
                    ))) {
                        Ok(key) => Some(Arc::new(CertifiedKey::new(
                            vec![CertificateDer::from(cert.certificate.to_vec())],
                            key,
                        ))),
                        Err(err) => {
                            trc::event!(
                                Acme(AcmeEvent::Error),
                                Domain = CompactString::from(domain),
                                Reason = err.to_compact_string(),
                                Details = "Failed to parse private key"
                            );
                            None
                        }
                    }
                }

                Err(err) => {
                    trc::event!(
                        Acme(AcmeEvent::Error),
                        Domain = CompactString::from(domain),
                        CausedBy = err,
                        Details = "Failed to unarchive certificate"
                    );
                    None
                }
            },
            Err(err) => {
                trc::event!(
                    Acme(AcmeEvent::Error),
                    Domain = CompactString::from(domain),
                    CausedBy = err
                );
                None
            }
            Ok(None) => {
                trc::event!(
                    Acme(AcmeEvent::TokenNotFound),
                    Domain = CompactString::from(domain)
                );
                None
            }
        }
    }

    #[inline(always)]
    pub fn has_acme_tls_providers(&self) -> bool {
        self.core.network.has_acme_tls_challenge
    }

    #[inline(always)]
    pub fn has_acme_http_providers(&self) -> bool {
        self.core.network.has_acme_http_challenge
    }
}

impl ResolvesServerCert for StaticResolver {
    fn resolve(&self, _: ClientHello) -> Option<Arc<CertifiedKey>> {
        self.key.clone()
    }
}

pub(crate) fn build_acme_static_resolver(
    key: Option<Arc<CertifiedKey>>,
) -> Result<Arc<ServerConfig>, Error> {
    let mut challenge = ServerConfig::builder_with_provider(Arc::new(default_provider()))
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(StaticResolver { key }));
    challenge.alpn_protocols.push(ACME_TLS_ALPN_NAME.to_vec());
    Ok(Arc::new(challenge))
}

pub trait IsTlsAlpnChallenge {
    fn is_tls_alpn_challenge(&self) -> bool;
}

impl IsTlsAlpnChallenge for ClientHello<'_> {
    fn is_tls_alpn_challenge(&self) -> bool {
        self.alpn().into_iter().flatten().eq([ACME_TLS_ALPN_NAME])
    }
}
