/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::backend::oidc::{CLAIMS_MAX_SIZE, OidcError, OpenIdDirectory, read_body};
use reqwest::{
    Method, StatusCode,
    header::{ACCEPT, CONTENT_TYPE},
};
use serde::Deserialize;

pub struct CodeRequest<'x> {
    pub code: &'x str,
    pub code_verifier: &'x str,
    pub redirect_uri: &'x str,
    pub client_id: &'x str,
    pub resource: Option<&'x str>,
}

#[derive(Deserialize)]
pub struct CodeExchange {
    pub access_token: String,
    #[serde(default)]
    pub expires_in: Option<u64>,
}

impl OpenIdDirectory {
    pub fn supports_client_metadata_documents(&self) -> bool {
        self.discovery
            .document
            .client_id_metadata_document_supported
            .unwrap_or_default()
    }

    pub async fn exchange_code(
        &self,
        request: &CodeRequest<'_>,
    ) -> Result<CodeExchange, OidcError> {
        let body = form_urlencoded::Serializer::new(String::with_capacity(
            request.code.len()
                + request.code_verifier.len()
                + request.redirect_uri.len()
                + request.client_id.len()
                + request.resource.map_or(0, str::len)
                + 112,
        ))
        .append_pair("grant_type", "authorization_code")
        .append_pair("code", request.code)
        .append_pair("code_verifier", request.code_verifier)
        .append_pair("redirect_uri", request.redirect_uri)
        .append_pair("client_id", request.client_id)
        .extend_pairs(request.resource.map(|resource| ("resource", resource)))
        .finish();

        let response = self
            .http
            .request(Method::POST, &self.discovery.document.token_endpoint)
            .map_err(|err| OidcError::Config(format!("Invalid token endpoint URL: {err}")))?
            .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
            .header(ACCEPT, "application/json")
            .body(body)
            .send()
            .await
            .map_err(|err| OidcError::Network(format!("Token request failed: {err}")))?;

        let status = response.status();
        if status.is_server_error() || status == StatusCode::TOO_MANY_REQUESTS {
            return Err(OidcError::Provider(format!(
                "Token endpoint returned HTTP {status}"
            )));
        } else if !status.is_success() {
            return Err(OidcError::AuthorizationFailed(format!(
                "Token endpoint refused the authorization code with HTTP {status}"
            )));
        }

        let bytes = read_body(response, CLAIMS_MAX_SIZE, "Token").await?;
        serde_json::from_slice::<CodeExchange>(&bytes)
            .ok()
            .filter(|exchange| !exchange.access_token.is_empty())
            .ok_or_else(|| {
                OidcError::Provider("Token endpoint returned no access token".to_string())
            })
    }
}
