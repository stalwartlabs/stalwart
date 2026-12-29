/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::registry::{
    mapping::ObjectResponse,
    prepare::{PrepareContext, PrepareObject, PrepareResult},
};
use common::{
    Server,
    storage::encryption::{PublicKeyParse, openpgp_key_for},
};
use crypto::{KeyCapability, KeyKind, KeyWarning, ParsedKeys};
use jmap_proto::error::set::SetError;
use registry::{
    jmap::{IntoValue, JmapValue},
    schema::{
        enums::{
            HeaderProtection, PublicKeyCapability, PublicKeyKind, PublicKeyWarning, StorageQuota,
        },
        prelude::{ObjectType, Property},
        structs::{EncryptionAtRest, PublicKey},
    },
    types::{EnumImpl, datetime::UTCDateTime, map::Map},
};
use std::future::Future;
use store::{
    ahash::AHashSet,
    registry::{RegistryObjectCounter, RegistryQuery},
    write::now,
};
use trc::AddContext;
use types::id::Id;
use utils::{DomainPart, map::vec_map::VecMap};

const MAX_PUBLISHED_KEY_SIZE: usize = 128 * 1024;
const MAX_PUBLISH_ATTEMPTS: usize = 8;

pub(crate) trait PublicKeyManagement: Sync + Send {
    fn is_publishable_key(
        &self,
        key: &PublicKey,
        parsed: &ParsedKeys,
    ) -> impl Future<Output = trc::Result<bool>> + Send;

    fn validate_encryption_at_rest(
        &self,
        account_id: Option<Id>,
        encryption: &EncryptionAtRest,
    ) -> impl Future<Output = trc::Result<Result<(), SetError<Property>>>> + Send;

    fn public_key_properties(
        &self,
        key: &PublicKey,
        properties: &AHashSet<Property>,
        extra_properties: &mut VecMap<Property, JmapValue<'static>>,
    ) -> impl Future<Output = trc::Result<()>> + Send;

    fn public_key_matches_account(
        &self,
        account_id: Id,
        parsed: &ParsedKeys,
    ) -> impl Future<Output = trc::Result<bool>> + Send;
}

impl PrepareObject for PublicKey {
    async fn prepare(&mut self, old: Option<&Self>, cx: &mut PrepareContext<'_>) -> PrepareResult {
        let mut response = ObjectResponse::default();
        if let Some(old) = old {
            if self.key == old.key && (!self.publish || old.publish) {
                return Ok(response);
            }
        } else {
            let num_keys = cx
                .server
                .registry()
                .query::<RegistryObjectCounter>(
                    RegistryQuery::new(ObjectType::PublicKey).with_account(cx.account_id),
                )
                .await?
                .0 as u32;
            let account = cx.server.account(cx.account_id).await?;
            let key_quota = cx
                .server
                .object_quota(account.object_quotas(), StorageQuota::MaxPublicKeys);
            if num_keys >= key_quota {
                return Err(SetError::over_quota()
                    .with_description(format!(
                        "You have exceeded your quota of {key_quota} public keys."
                    ))
                    .into());
            }
        }

        let parsed = self
            .parse_keys(now())
            .map_err(|err| SetError::invalid_property(Property::Key, err.description()))?;
        if self.publish {
            if self.key.len() > MAX_PUBLISHED_KEY_SIZE {
                return Err(SetError::invalid_property(
                    Property::Publish,
                    "Keys larger than 128 KB cannot be published.",
                )
                .into());
            }
            if !cx.server.is_publishable_key(self, &parsed).await? {
                return Err(SetError::invalid_property(
                    Property::Publish,
                    concat!(
                        "Only OpenPGP keys with a valid email address of this account ",
                        "can be published."
                    ),
                )
                .into());
            }
        }

        self.expires_at = parsed
            .expires_at
            .map(|expires_at| UTCDateTime::from_timestamp(expires_at as i64));
        self.email_addresses = Map::new(
            parsed
                .addresses
                .iter()
                .map(|address| address.to_string())
                .collect(),
        );
        response
            .object
            .insert_unchecked(Property::ExpiresAt, self.expires_at.into_value());
        response.object.insert_unchecked(
            Property::EmailAddresses,
            self.email_addresses.clone().into_value(),
        );
        Ok(response)
    }
}

impl PublicKeyManagement for Server {
    async fn public_key_properties(
        &self,
        key: &PublicKey,
        properties: &AHashSet<Property>,
        extra_properties: &mut VecMap<Property, JmapValue<'static>>,
    ) -> trc::Result<()> {
        let wants = |property: Property| properties.is_empty() || properties.contains(&property);
        if !wants(Property::Kind)
            && !wants(Property::KeyType)
            && !wants(Property::Fingerprints)
            && !wants(Property::Capabilities)
            && !wants(Property::Warnings)
        {
            return Ok(());
        }

        let parsed = key.parse_keys(now()).ok();

        if wants(Property::Kind) {
            extra_properties.append(
                Property::Kind,
                parsed
                    .as_ref()
                    .map(|parsed| match parsed.kind {
                        KeyKind::OpenPgp => PublicKeyKind::OpenPgp,
                        KeyKind::Smime => PublicKeyKind::Smime,
                    })
                    .into_value(),
            );
        }
        if wants(Property::KeyType) {
            extra_properties.append(
                Property::KeyType,
                parsed
                    .as_ref()
                    .map(|parsed| parsed.set.key_type())
                    .into_value(),
            );
        }
        if wants(Property::Fingerprints) {
            extra_properties.append(
                Property::Fingerprints,
                JmapValue::Array(
                    parsed
                        .iter()
                        .flat_map(|parsed| parsed.fingerprints.iter())
                        .map(|fingerprint| JmapValue::Str(fingerprint.to_hex().into()))
                        .collect(),
                ),
            );
        }
        if wants(Property::Capabilities) {
            extra_properties.append(
                Property::Capabilities,
                JmapValue::Array(
                    parsed
                        .iter()
                        .flat_map(|parsed| parsed.capabilities.iter())
                        .map(|capability| {
                            JmapValue::Str(
                                match capability {
                                    KeyCapability::Aead => PublicKeyCapability::Aead,
                                    KeyCapability::PostQuantum => PublicKeyCapability::PostQuantum,
                                }
                                .as_str()
                                .into(),
                            )
                        })
                        .collect(),
                ),
            );
        }
        if wants(Property::Warnings) {
            let warnings = match &parsed {
                Some(parsed) => {
                    let mut warnings = parsed
                        .warnings
                        .iter()
                        .map(|warning| match warning {
                            KeyWarning::WeakRsa => PublicKeyWarning::WeakRsa,
                            KeyWarning::NoKnownDecryptor => PublicKeyWarning::NoKnownDecryptor,
                            KeyWarning::PostQuantumOnly => PublicKeyWarning::PostQuantumOnly,
                            KeyWarning::ExpiresSoon => PublicKeyWarning::ExpiresSoon,
                        })
                        .collect::<Vec<_>>();
                    if !parsed.addresses.is_empty()
                        && !self
                            .public_key_matches_account(key.account_id, parsed)
                            .await?
                    {
                        warnings.push(PublicKeyWarning::AddressMismatch);
                    }
                    warnings
                }
                None => vec![PublicKeyWarning::Unusable],
            };
            extra_properties.append(
                Property::Warnings,
                JmapValue::Array(
                    warnings
                        .into_iter()
                        .map(|warning| JmapValue::Str(warning.as_str().into()))
                        .collect(),
                ),
            );
        }

        Ok(())
    }

    async fn public_key_matches_account(
        &self,
        account_id: Id,
        parsed: &ParsedKeys,
    ) -> trc::Result<bool> {
        let account = self.account_info(account_id.document_id()).await?;
        Ok(parsed.addresses.iter().any(|address| {
            account
                .addresses()
                .iter()
                .any(|account_address| account_address.eq_ignore_ascii_case(address))
        }))
    }

    async fn is_publishable_key(&self, key: &PublicKey, parsed: &ParsedKeys) -> trc::Result<bool> {
        if parsed.kind != KeyKind::OpenPgp {
            return Ok(false);
        }
        let account = self.account(key.account_id.document_id()).await?;
        let mut account_addresses = Vec::with_capacity(account.addresses.len());
        self.push_email_addresses(&account.addresses, &mut account_addresses)
            .await?;

        let now = now();
        let mut tried: Vec<&str> = Vec::with_capacity(MAX_PUBLISH_ATTEMPTS);
        for address in &parsed.addresses {
            let canonical = address.to_canonical_address();
            if account_addresses
                .iter()
                .any(|candidate| *candidate == canonical)
                && !tried
                    .iter()
                    .any(|candidate| candidate.eq_ignore_ascii_case(address))
            {
                if openpgp_key_for(&key.key, address, now).is_some() {
                    return Ok(true);
                }
                tried.push(address);
                if tried.len() == MAX_PUBLISH_ATTEMPTS {
                    break;
                }
            }
        }
        Ok(false)
    }

    async fn validate_encryption_at_rest(
        &self,
        account_id: Option<Id>,
        encryption: &EncryptionAtRest,
    ) -> trc::Result<Result<(), SetError<Property>>> {
        let EncryptionAtRest::Enabled(settings) = encryption else {
            return Ok(Ok(()));
        };
        let invalid = |description: String| {
            Ok(Err(SetError::invalid_properties()
                .with_property(Property::EncryptionAtRest)
                .with_description(description)))
        };

        if settings.header_protection == HeaderProtection::Baseline {
            return invalid(
                "Header protection with a hidden Subject is not available for encryption at rest."
                    .to_string(),
            );
        }
        let Some(account_id) = account_id else {
            return Ok(Ok(()));
        };
        let Some(public_key) = self
            .registry()
            .object::<PublicKey>(settings.public_key)
            .await
            .caused_by(trc::location!())?
            .filter(|key| key.account_id == account_id)
        else {
            return invalid("The selected public key does not exist.".to_string());
        };
        match public_key.parse_keys(now()) {
            Ok(_) => Ok(Ok(())),
            Err(err) => invalid(format!(
                "The selected public key cannot be used: {}",
                err.description()
            )),
        }
    }
}
