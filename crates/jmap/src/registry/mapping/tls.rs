/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::registry::{
    mapping::ObjectResponse,
    prepare::{PrepareContext, PrepareObject, PrepareResult},
};
use common::network::acme::{
    ParsedCert,
    account::{EabSettings, acme_create_account},
};
use jmap_proto::error::set::SetError;
use registry::{
    jmap::JmapValue,
    schema::{
        enums::{TlsKeyExchangeGroup, TlsVersion},
        prelude::Property,
        structs::{
            AcmeProvider, Certificate, Directory, MtaRoute, NetworkListener, TlsClientAuth,
            TlsClientSettings,
        },
    },
    types::{EnumImpl, map::Map},
};
use std::mem;
use utils::{outbound::OutboundTarget, tls::validate_client_auth};

trait CheckTlsSettings {
    fn check(&self) -> impl Future<Output = Result<(), SetError<Property>>> + Send;
}

impl PrepareObject for AcmeProvider {
    async fn prepare(&mut self, old: Option<&Self>, cx: &mut PrepareContext<'_>) -> PrepareResult {
        let access = cx
            .server
            .core
            .network
            .tenant_trusted_destinations
            .access_for(cx.outbound_policy, OutboundTarget::Url(&self.directory));
        access
            .parse_url(&self.directory)
            .map_err(|err| SetError::invalid_property(Property::Directory, err.as_str()))?;
        if old.is_some() {
            return Ok(ObjectResponse::default());
        }

        let mut eab_key_id = None;
        let mut eab_hmac_key = None;
        for (property, value) in mem::take(&mut cx.unpatched) {
            match (property, value) {
                (Property::EabKeyId, JmapValue::Str(value)) => eab_key_id = Some(value),
                (Property::EabHmacKey, JmapValue::Str(value)) => eab_hmac_key = Some(value),
                (_, JmapValue::Null) => {}
                _ => {
                    return Err(SetError::invalid_properties()
                        .with_property(property)
                        .into());
                }
            }
        }
        let eab = match (eab_key_id, eab_hmac_key) {
            (Some(key_id), Some(hmac_key)) => Some(
                EabSettings::new(key_id.into_owned(), hmac_key.as_ref()).map_err(|err| {
                    SetError::invalid_properties()
                        .with_property(Property::EabKeyId)
                        .with_property(Property::EabHmacKey)
                        .with_description(format!("Invalid EAB credentials: {err}"))
                })?,
            ),
            _ => None,
        };

        acme_create_account(self, eab, access)
            .await
            .map_err(|err| {
                SetError::invalid_property(
                    Property::Directory,
                    format!("Failed to create ACME account: {err}"),
                )
            })?;
        Ok(ObjectResponse::default())
    }
}

impl PrepareObject for Certificate {
    async fn prepare(&mut self, old: Option<&Self>, _cx: &mut PrepareContext<'_>) -> PrepareResult {
        if old.is_some_and(|old| old.certificate == self.certificate) {
            return Ok(ObjectResponse::default());
        }
        let invalid = |err: String| {
            SetError::invalid_property(
                Property::Certificate,
                format!("Failed to read certificate: {err}"),
            )
        };
        let pem = self.certificate.value().await.map_err(invalid)?;
        let parsed = ParsedCert::parse(pem.as_ref()).map_err(|err| invalid(err.to_string()))?;
        self.not_valid_after = parsed.valid_not_after;
        self.not_valid_before = parsed.valid_not_before;
        self.issuer = parsed.issuer;
        self.subject_alternative_names = Map::new(parsed.sans);
        Ok(ObjectResponse::default())
    }
}

impl PrepareObject for NetworkListener {
    async fn prepare(
        &mut self,
        _old: Option<&Self>,
        _cx: &mut PrepareContext<'_>,
    ) -> PrepareResult {
        if self.use_tls {
            let only_tls12 = self.tls_disable_protocols.as_slice() == [TlsVersion::Tls13];
            let post_quantum_disabled = self
                .tls_disable_groups
                .contains(&TlsKeyExchangeGroup::X25519mlkem768);
            let error = match TlsKeyExchangeGroup::COUNT - self.tls_disable_groups.len() {
                0 => Some("At least one key exchange group has to stay enabled"),
                1 if only_tls12 && !post_quantum_disabled => {
                    Some("TLS 1.2 needs a key exchange group other than x25519mlkem768")
                }
                _ => None,
            };
            if let Some(error) = error {
                return Err(SetError::invalid_property(Property::TlsDisableGroups, error).into());
            }
        }
        let TlsClientAuth::Required(required) = &self.tls_client_auth else {
            return Ok(ObjectResponse::default());
        };
        let result = if !self.use_tls || !self.implicit_tls {
            Err("Client certificates require TLS with implicit TLS enabled".to_string())
        } else {
            match (
                required.ca_certificates.value().await,
                required.revocation_lists.value().await,
            ) {
                (Ok(ca_certificates), Ok(revocation_lists)) => validate_client_auth(
                    ca_certificates.as_bytes(),
                    revocation_lists.as_ref().map(|crl| crl.as_bytes()),
                ),
                (Err(err), _) | (_, Err(err)) => Err(err),
            }
        };
        result.map_err(|err| SetError::invalid_property(Property::TlsClientAuth, err))?;
        Ok(ObjectResponse::default())
    }
}

impl PrepareObject for Directory {
    async fn prepare(
        &mut self,
        _old: Option<&Self>,
        _cx: &mut PrepareContext<'_>,
    ) -> PrepareResult {
        if let Directory::Ldap(ldap) = self {
            ldap.tls_settings.check().await?;
        }
        Ok(ObjectResponse::default())
    }
}

impl PrepareObject for MtaRoute {
    async fn prepare(
        &mut self,
        _old: Option<&Self>,
        _cx: &mut PrepareContext<'_>,
    ) -> PrepareResult {
        if let MtaRoute::Relay(relay) = self {
            relay.tls_settings.check().await?;
        }
        Ok(ObjectResponse::default())
    }
}

impl CheckTlsSettings for TlsClientSettings {
    async fn check(&self) -> Result<(), SetError<Property>> {
        if matches!(self, TlsClientSettings::Default) {
            return Ok(());
        }
        self.material()
            .await
            .and_then(|material| material.client_config(false))
            .map(|_| ())
            .map_err(|err| SetError::invalid_property(Property::TlsSettings, err))
    }
}
