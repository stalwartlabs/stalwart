/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use rustls::{
    CertificateError, ClientConfig, Error, RootCertStore, SignatureScheme,
    client::{
        WebPkiServerVerifier,
        danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    },
    crypto::{
        CryptoProvider, WebPkiSupportedAlgorithms, aws_lc_rs::default_provider,
        verify_tls12_signature, verify_tls13_signature,
    },
    server::{WebPkiClientVerifier, danger::ClientCertVerifier},
};
use rustls_pki_types::{
    CertificateDer, CertificateRevocationListDer, PrivateKeyDer, ServerName, UnixTime,
    pem::PemObject,
};
use rustls_platform_verifier::BuilderVerifierExt;
use std::sync::Arc;
use tokio_rustls::TlsConnector;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlsClientMaterial {
    pub trust: TlsServerTrust,
    pub identity: Option<TlsClientIdentity>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TlsServerTrust {
    Platform,
    Custom {
        ca_certificates: Vec<u8>,
        revocation_lists: Option<Vec<u8>>,
        verify_hostname: bool,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlsClientIdentity {
    pub certificate: Vec<u8>,
    pub private_key: Vec<u8>,
}

impl Default for TlsClientMaterial {
    fn default() -> Self {
        TlsClientMaterial {
            trust: TlsServerTrust::Platform,
            identity: None,
        }
    }
}

impl TlsClientMaterial {
    pub fn client_config(&self, allow_invalid_certs: bool) -> Result<ClientConfig, String> {
        self.build_client_config(
            allow_invalid_certs.then(|| Arc::new(DummyVerifier) as Arc<dyn ServerCertVerifier>),
        )
    }

    fn build_client_config(
        &self,
        verifier: Option<Arc<dyn ServerCertVerifier>>,
    ) -> Result<ClientConfig, String> {
        let provider = Arc::new(default_provider());
        let builder = ClientConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()
            .map_err(|err| format!("Failed to build TLS client config: {err}"))?;
        let builder = match (verifier, &self.trust) {
            (Some(verifier), _) => builder
                .dangerous()
                .with_custom_certificate_verifier(verifier),
            (None, TlsServerTrust::Platform) => builder
                .with_platform_verifier()
                .map_err(|err| format!("Failed to build platform verifier: {err}"))?,
            (
                None,
                TlsServerTrust::Custom {
                    ca_certificates,
                    revocation_lists,
                    verify_hostname,
                },
            ) => {
                let mut verifier = WebPkiServerVerifier::builder_with_provider(
                    root_store(ca_certificates)?,
                    provider,
                );
                if let Some(revocation_lists) = revocation_lists {
                    verifier = verifier
                        .with_crls(revocation_list(revocation_lists)?)
                        .allow_unknown_revocation_status();
                }
                let verifier = verifier
                    .build()
                    .map_err(|err| format!("Failed to build certificate verifier: {err}"))?;
                if *verify_hostname {
                    builder.with_webpki_verifier(verifier)
                } else {
                    builder
                        .dangerous()
                        .with_custom_certificate_verifier(Arc::new(AnyHostnameVerifier(verifier)))
                }
            }
        };

        match &self.identity {
            Some(identity) => builder
                .with_client_auth_cert(
                    certificate_chain(&identity.certificate)?,
                    PrivateKeyDer::from_pem_slice(&identity.private_key)
                        .map_err(|err| format!("Failed to read client private key: {err}"))?,
                )
                .map_err(|err| format!("Invalid client certificate or private key: {err}")),
            None => Ok(builder.with_no_client_auth()),
        }
    }

    pub fn tls_connector(&self, allow_invalid_certs: bool) -> Result<TlsConnector, String> {
        self.client_config(allow_invalid_certs)
            .map(Arc::new)
            .map(TlsConnector::from)
    }

    pub fn dane_connector(&self) -> Result<TlsConnector, String> {
        self.build_client_config(Some(Arc::new(DaneVerifier(
            default_provider().signature_verification_algorithms,
        ))))
        .map(Arc::new)
        .map(TlsConnector::from)
    }
}

pub fn client_cert_verifier(
    ca_certificates: &[u8],
    revocation_lists: Option<&[u8]>,
    provider: Arc<CryptoProvider>,
) -> Result<Arc<dyn ClientCertVerifier>, String> {
    let mut verifier =
        WebPkiClientVerifier::builder_with_provider(root_store(ca_certificates)?, provider);
    if let Some(revocation_lists) = revocation_lists {
        verifier = verifier
            .with_crls(revocation_list(revocation_lists)?)
            .allow_unknown_revocation_status();
    }
    verifier
        .build()
        .map_err(|err| format!("Failed to build client certificate verifier: {err}"))
}

pub fn validate_client_auth(
    ca_certificates: &[u8],
    revocation_lists: Option<&[u8]>,
) -> Result<(), String> {
    client_cert_verifier(
        ca_certificates,
        revocation_lists,
        Arc::new(default_provider()),
    )
    .map(|_| ())
}

pub fn rustls_client_config(allow_invalid_certs: bool) -> Result<ClientConfig, String> {
    TlsClientMaterial::default().client_config(allow_invalid_certs)
}

pub fn build_tls_connector(allow_invalid_certs: bool) -> Result<TlsConnector, String> {
    TlsClientMaterial::default().tls_connector(allow_invalid_certs)
}

fn root_store(pem: &[u8]) -> Result<Arc<RootCertStore>, String> {
    let mut roots = RootCertStore::empty();
    for cert in certificate_chain(pem)? {
        roots
            .add(cert)
            .map_err(|err| format!("Invalid CA certificate: {err}"))?;
    }
    Ok(Arc::new(roots))
}

fn certificate_chain(pem: &[u8]) -> Result<Vec<CertificateDer<'static>>, String> {
    let certs = CertificateDer::pem_slice_iter(pem)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|err| format!("Failed to read certificates: {err}"))?;
    if !certs.is_empty() {
        Ok(certs)
    } else {
        Err("No certificates found".to_string())
    }
}

fn revocation_list(pem: &[u8]) -> Result<Vec<CertificateRevocationListDer<'static>>, String> {
    let crls = CertificateRevocationListDer::pem_slice_iter(pem)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|err| format!("Failed to read revocation lists: {err}"))?;
    if !crls.is_empty() {
        Ok(crls)
    } else {
        Err("No revocation lists found".to_string())
    }
}

#[derive(Debug)]
struct AnyHostnameVerifier(Arc<WebPkiServerVerifier>);

impl ServerCertVerifier for AnyHostnameVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        match self
            .0
            .verify_server_cert(end_entity, intermediates, server_name, ocsp_response, now)
        {
            Err(Error::InvalidCertificate(
                CertificateError::NotValidForName | CertificateError::NotValidForNameContext { .. },
            )) => Ok(ServerCertVerified::assertion()),
            result => result,
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.0.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.0.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.supported_verify_schemes()
    }
}

#[derive(Debug)]
struct DaneVerifier(WebPkiSupportedAlgorithms);

impl ServerCertVerifier for DaneVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_tls12_signature(message, cert, dss, &self.0)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_tls13_signature(message, cert, dss, &self.0)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.supported_schemes()
    }
}

#[derive(Debug)]
struct DummyVerifier;

impl ServerCertVerifier for DummyVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![
            SignatureScheme::RSA_PKCS1_SHA1,
            SignatureScheme::ECDSA_SHA1_Legacy,
            SignatureScheme::RSA_PKCS1_SHA256,
            SignatureScheme::ECDSA_NISTP256_SHA256,
            SignatureScheme::RSA_PKCS1_SHA384,
            SignatureScheme::ECDSA_NISTP384_SHA384,
            SignatureScheme::RSA_PKCS1_SHA512,
            SignatureScheme::ECDSA_NISTP521_SHA512,
            SignatureScheme::RSA_PSS_SHA256,
            SignatureScheme::RSA_PSS_SHA384,
            SignatureScheme::RSA_PSS_SHA512,
            SignatureScheme::ED25519,
            SignatureScheme::ED448,
        ]
    }
}

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../stalwart-tests/unit/utils/src/tls/tests.rs"]
mod tests;
