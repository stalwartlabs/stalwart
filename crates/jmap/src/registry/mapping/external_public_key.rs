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
    gateway::{
        discovery::DiscoveryMethod,
        store::{ExternalPublicKeyData, KeySourceKind, RegistryKeyCapabilities, RegistryKeyKind},
    },
    storage::encryption::PublicKeyParse,
};
use crypto::TrustAnchors;
use jmap_proto::error::set::SetError;
use registry::{
    schema::{
        enums::{ExternalPublicKeyStatus, KeyTrust},
        prelude::Property,
        structs::{
            ExternalPublicKey, KeySource, SmimeTrustAnchor, Task, TaskExternalPublicKeyMaintenance,
            TaskStatus,
        },
    },
    types::{datetime::UTCDateTime, map::Map},
};
use store::write::now;

trait KeyLifecycle {
    fn prepare_new(&mut self, now: u64) -> Result<(), SetError<Property>>;

    fn prepare_update(
        &mut self,
        current: &ExternalPublicKey,
        cx: &PrepareContext<'_>,
        now: u64,
    ) -> Result<(), SetError<Property>>;

    fn check_at(&mut self, at: UTCDateTime);
}

trait KeyMaterialUpdate {
    fn apply_key_data(&mut self, now: u64) -> Result<(), SetError<Property>>;

    fn copy_key_data(&mut self, current: &ExternalPublicKey);

    fn copy_server_data(&mut self, current: &ExternalPublicKey);

    fn apply_status(&mut self, current: &ExternalPublicKey);
}

impl PrepareObject for ExternalPublicKey {
    async fn prepare(&mut self, old: Option<&Self>, cx: &mut PrepareContext<'_>) -> PrepareResult {
        let now = now();
        if let Some(current) = old {
            self.prepare_update(current, cx, now)?;
        } else {
            self.prepare_new(now)?;
            if matches!(self.source, KeySource::Automatic(_)) {
                cx.tasks.push(Task::ExternalPublicKeyMaintenance(
                    TaskExternalPublicKeyMaintenance {
                        status: TaskStatus::now(),
                    },
                ));
            }
        }
        Ok(ObjectResponse::default())
    }
}

impl PrepareObject for SmimeTrustAnchor {
    async fn prepare(
        &mut self,
        _old: Option<&Self>,
        _cx: &mut PrepareContext<'_>,
    ) -> PrepareResult {
        let details = TrustAnchors::inspect(self.certificate.as_bytes()).map_err(|_| {
            SetError::invalid_property(Property::Certificate, "Must be a single CA certificate.")
        })?;
        self.subject = details.subject;
        self.expires_at = UTCDateTime::from_timestamp(details.expires_at as i64);
        Ok(ObjectResponse::default())
    }
}

impl KeyLifecycle for ExternalPublicKey {
    fn prepare_new(&mut self, now: u64) -> Result<(), SetError<Property>> {
        let date = UTCDateTime::from_timestamp(now as i64);
        self.first_seen = date;
        self.last_seen = date;
        if self.status != ExternalPublicKeyStatus::Disabled {
            self.status = ExternalPublicKeyStatus::Active;
        }
        match &self.source {
            KeySource::Manual => {
                self.apply_key_data(now)?;
                self.trust = KeyTrust::Manual;
            }
            KeySource::Automatic(source) => {
                let method = source.method;
                self.clear_key();
                self.trust = method.trust();
                self.check_at(date);
            }
            KeySource::HarvestedSmime | KeySource::HarvestedPgp | KeySource::Autocrypt => {
                return Err(SetError::invalid_property(
                    Property::Source,
                    "Harvested keys are created by the server.",
                ));
            }
        }
        Ok(())
    }

    fn prepare_update(
        &mut self,
        current: &ExternalPublicKey,
        cx: &PrepareContext<'_>,
        now: u64,
    ) -> Result<(), SetError<Property>> {
        if self.source != current.source {
            return Err(SetError::invalid_property(
                Property::Source,
                "The source of an external public key cannot be changed.",
            ));
        }
        let is_readdressed = self.email_address != current.email_address;
        if is_readdressed && self.source.harvested_kind().is_some() {
            return Err(SetError::invalid_property(
                Property::EmailAddress,
                "The address of a harvested key cannot be changed.",
            ));
        }
        self.copy_server_data(current);
        if !matches!(self.source, KeySource::Manual) || self.key == current.key {
            self.copy_key_data(current);
        } else {
            self.apply_key_data(now)?;
        }
        self.apply_status(current);

        let date = UTCDateTime::from_timestamp(now as i64);
        if is_readdressed && self.source.is_automatic() {
            self.clear_next_key();
            self.clear_key();
            self.check_at(date);
        } else if self.status != current.status || self.pinned != current.pinned {
            if self.status != ExternalPublicKeyStatus::Disabled
                && self.source.is_automatic()
                && current.status == ExternalPublicKeyStatus::Disabled
            {
                self.next_check_at = Some(date);
            } else if let Some(gateway) = cx.server.core.email.gateway.as_deref() {
                self.schedule_next_check(gateway, now);
            } else {
                self.check_at(date);
            }
        }
        Ok(())
    }

    fn check_at(&mut self, at: UTCDateTime) {
        self.next_check_at = (self.status != ExternalPublicKeyStatus::Disabled).then_some(at);
    }
}

impl KeyMaterialUpdate for ExternalPublicKey {
    fn apply_key_data(&mut self, now: u64) -> Result<(), SetError<Property>> {
        let parsed = self.parse_keys(now).map_err(|err| {
            SetError::invalid_properties()
                .with_property(Property::Key)
                .with_description(err.description())
        })?;
        let [fingerprint] = parsed.fingerprints.as_slice() else {
            return Err(SetError::invalid_properties()
                .with_property(Property::Key)
                .with_description(
                    "An external public key must hold a single key or certificate.",
                ));
        };
        let fingerprint = fingerprint.to_hex();
        if self.fingerprint.as_deref() != Some(fingerprint.as_str()) {
            self.smime_ciphers = Map::default();
            self.smime_oaep = false;
            self.smime_signed_at = None;
        }
        self.kind = Some(parsed.kind.registry_kind());
        self.key_type = Some(parsed.set.key_type());
        self.fingerprint = Some(fingerprint);
        self.capabilities = parsed.registry_capabilities();
        self.expires_at = parsed
            .expires_at
            .map(|at| UTCDateTime::from_timestamp(at as i64));
        Ok(())
    }

    fn copy_key_data(&mut self, current: &ExternalPublicKey) {
        self.key = current.key.clone();
        self.kind = current.kind;
        self.key_type = current.key_type.clone();
        self.fingerprint = current.fingerprint.clone();
        self.capabilities = current.capabilities.clone();
        self.expires_at = current.expires_at;
    }

    fn copy_server_data(&mut self, current: &ExternalPublicKey) {
        self.trust = current.trust;
        self.first_seen = current.first_seen;
        self.last_seen = current.last_seen;
        self.last_checked = current.last_checked;
        self.next_check_at = current.next_check_at;
        self.next_key = current.next_key.clone();
        self.next_key_type = current.next_key_type.clone();
        self.next_fingerprint = current.next_fingerprint.clone();
        self.next_capabilities = current.next_capabilities.clone();
        self.next_expires_at = current.next_expires_at;
        self.blocked_fingerprints = current.blocked_fingerprints.clone();
    }

    fn apply_status(&mut self, current: &ExternalPublicKey) {
        let pending = current.status == ExternalPublicKeyStatus::PendingApproval;
        match self.status {
            ExternalPublicKeyStatus::Active if pending => {
                self.promote_next_key();
                if !self.source.is_automatic() {
                    self.trust = KeyTrust::Manual;
                }
            }
            ExternalPublicKeyStatus::Rejected if pending => {
                if let Some(fingerprint) = current.next_fingerprint.as_deref() {
                    self.block_fingerprint(fingerprint);
                }
                self.clear_next_key();
                self.status = ExternalPublicKeyStatus::Active;
            }
            ExternalPublicKeyStatus::Disabled if pending => {
                self.clear_next_key();
                self.status = ExternalPublicKeyStatus::Disabled;
            }
            ExternalPublicKeyStatus::PendingApproval | ExternalPublicKeyStatus::Rejected => {
                self.status = current.status;
            }
            _ => {}
        }
    }
}
