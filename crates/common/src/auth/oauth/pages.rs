/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::client::RequestOrigin;
use crate::{Server, manager::app_client::is_safe_authority};
use directory::{
    Directory,
    backend::oidc::{
        OidcError, OpenIdDirectory, TokenAccess,
        exchange::{CodeExchange, CodeRequest},
    },
};
use registry::schema::prelude::{ObjectType, Property};
use serde::Serialize;
use std::ptr;
use trc::AddContext;

pub const PAGES_CLIENT_PATH: &str = "/book/oauth-client.json";
pub const PAGES_REDIRECT_PATH: &str = "/book/_signin";
pub const PAGES_CLIENT_NAME: &str = "Booking and poll pages";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PagesClient {
    pub redirect_uri: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PagesClientId<'x> {
    pub is_tls: bool,
    pub authority: &'x str,
}

pub enum PagesSignIn<'x> {
    Local,
    External(ExternalSignIn<'x>),
    Unsupported,
}

#[derive(Clone, Copy)]
pub struct ExternalSignIn<'x> {
    directory: &'x Directory,
    openid: &'x OpenIdDirectory,
}

pub enum ExchangeError {
    Rejected,
    Unavailable(trc::Error),
}

#[derive(Serialize)]
struct PagesClientDocument<'x> {
    client_id: &'x str,
    client_name: &'static str,
    redirect_uris: [&'x str; 1],
    token_endpoint_auth_method: &'static str,
    grant_types: [&'static str; 1],
    response_types: [&'static str; 1],
}

impl<'x> PagesClientId<'x> {
    pub fn parse(client_id: &'x str) -> Option<Self> {
        let (is_tls, rest) = match client_id.strip_prefix("https://") {
            Some(rest) => (true, rest),
            None => (false, client_id.strip_prefix("http://")?),
        };
        rest.strip_suffix(PAGES_CLIENT_PATH)
            .filter(|authority| is_safe_authority(authority))
            .map(|authority| PagesClientId { is_tls, authority })
    }

    pub fn from_origin(origin: RequestOrigin<'x>) -> Option<Self> {
        is_safe_authority(origin.authority).then_some(PagesClientId {
            is_tls: origin.is_tls || !cfg!(feature = "dev_mode"),
            authority: origin.authority,
        })
    }

    fn is_origin(&self, origin: RequestOrigin<'_>) -> bool {
        (self.is_tls || cfg!(feature = "dev_mode"))
            && self.authority.eq_ignore_ascii_case(origin.authority)
    }

    pub fn client_id(&self) -> String {
        self.url(PAGES_CLIENT_PATH)
    }

    pub fn redirect_uri(&self) -> String {
        self.url(PAGES_REDIRECT_PATH)
    }

    fn url(&self, path: &str) -> String {
        let scheme = if self.is_tls { "https://" } else { "http://" };
        let mut url = String::with_capacity(scheme.len() + self.authority.len() + path.len());
        url.push_str(scheme);
        url.push_str(self.authority);
        url.push_str(path);
        url
    }
}

impl<'x> ExternalSignIn<'x> {
    pub fn authorization_endpoint(&self) -> &'x str {
        &self.openid.discovery.document.authorization_endpoint
    }

    pub fn issuer(&self) -> &'x str {
        &self.openid.discovery.document.issuer
    }

    pub fn scope(&self) -> &'x str {
        &self.openid.discovery.required_scope
    }

    pub fn accepts_issuer(&self, issuer: Option<&str>) -> bool {
        match issuer {
            Some(issuer) => self.directory.accepts_oidc_issuer(issuer),
            None => !self
                .openid
                .discovery
                .document
                .authorization_response_iss_parameter_supported
                .unwrap_or_default(),
        }
    }

    pub async fn exchange(
        &self,
        client: PagesClientId<'_>,
        resource: Option<&str>,
        code: &str,
        code_verifier: &str,
    ) -> Result<CodeExchange, ExchangeError> {
        let client_id = client.client_id();
        let redirect_uri = client.redirect_uri();
        self.openid
            .exchange_code(&CodeRequest {
                code,
                code_verifier,
                redirect_uri: &redirect_uri,
                client_id: &client_id,
                resource,
            })
            .await
            .map_err(|err| match err {
                OidcError::AuthorizationFailed(_)
                | OidcError::TokenValidation(_)
                | OidcError::TokenExpired(_) => ExchangeError::Rejected,
                err @ (OidcError::Network(_) | OidcError::Provider(_) | OidcError::Config(_)) => {
                    ExchangeError::Unavailable(
                        trc::AuthEvent::Unavailable
                            .into_err()
                            .reason(err)
                            .caused_by(trc::location!()),
                    )
                }
            })
    }
}

impl Server {
    pub async fn public_hostname_domain(&self, host: &str) -> trc::Result<Option<u32>> {
        let host = host
            .rsplit_once(':')
            .filter(|(_, port)| port.bytes().all(|ch| ch.is_ascii_digit()))
            .map_or(host, |(host, _)| host)
            .trim_end_matches('.');
        if host.is_empty() {
            return Ok(None);
        }
        self.registry()
            .primary_key(
                ObjectType::Domain.into(),
                Property::PublicHostname,
                host.to_ascii_lowercase().into_bytes(),
            )
            .await
            .caused_by(trc::location!())
            .map(|id| id.map(|id| id.id().document_id()))
    }

    pub async fn is_pages_host(&self, authority: &str) -> trc::Result<bool> {
        if self.core.network.resources.is_trusted_host(authority) {
            Ok(true)
        } else {
            self.public_hostname_domain(authority)
                .await
                .map(|domain_id| domain_id.is_some())
        }
    }

    pub async fn pages_client(
        &self,
        id: PagesClientId<'_>,
        origin: Option<RequestOrigin<'_>>,
    ) -> trc::Result<Option<PagesClient>> {
        if origin.is_some_and(|origin| id.is_origin(origin))
            && self.is_pages_host(id.authority).await?
        {
            Ok(Some(PagesClient {
                redirect_uri: id.redirect_uri(),
            }))
        } else {
            Ok(None)
        }
    }

    pub fn pages_resource(&self, id: PagesClientId<'_>) -> Option<String> {
        let resources = &self.core.network.resources;
        if resources.is_trusted_host(id.authority) {
            Some(format!("https://{}", id.authority))
        } else {
            resources
                .identifiers
                .iter()
                .find(|identifier| identifier.starts_with("https://"))
                .map(|identifier| identifier.to_string())
        }
    }

    pub async fn is_pages_identity_token(
        &self,
        external: ExternalSignIn<'_>,
        client: PagesClientId<'_>,
        token: &str,
    ) -> bool {
        if !self
            .visitor_directory(token)
            .is_some_and(|directory| ptr::eq(directory.as_ref(), external.directory))
        {
            return false;
        }
        let client_id = client.client_id();
        self.authenticate_external_token(external.directory, token)
            .await
            .is_ok_and(|token| {
                token.access == TokenAccess::Identity
                    && token
                        .pages_client
                        .is_some_and(|pages| pages.eq_ignore_ascii_case(&client_id))
            })
    }

    pub async fn is_pages_grant(&self, client_id: &str) -> trc::Result<bool> {
        match PagesClientId::parse(client_id) {
            Some(id) => self.is_pages_host(id.authority).await,
            None => Ok(false),
        }
    }

    pub async fn pages_client_document(
        &self,
        origin: RequestOrigin<'_>,
    ) -> trc::Result<Option<Vec<u8>>> {
        let Some(id) = PagesClientId::from_origin(origin) else {
            return Ok(None);
        };
        if !self.is_pages_host(id.authority).await? {
            return Ok(None);
        }
        let client_id = id.client_id();
        let redirect_uri = id.redirect_uri();
        Ok(Some(
            serde_json::to_vec(&PagesClientDocument {
                client_id: &client_id,
                client_name: PAGES_CLIENT_NAME,
                redirect_uris: [&redirect_uri],
                token_endpoint_auth_method: "none",
                grant_types: ["authorization_code"],
                response_types: ["code"],
            })
            .unwrap_or_default(),
        ))
    }

    pub async fn pages_sign_in(&self, domain: &str) -> trc::Result<PagesSignIn<'_>> {
        let Some(directory) = self.get_directory_for_domain(domain).await? else {
            return Ok(PagesSignIn::Local);
        };
        Ok(match directory.openid() {
            Some(openid) if openid.supports_client_metadata_documents() => {
                PagesSignIn::External(ExternalSignIn { directory, openid })
            }
            Some(_) => PagesSignIn::Unsupported,
            None if directory.has_bearer_token_support() => PagesSignIn::Unsupported,
            None => PagesSignIn::Local,
        })
    }
}
