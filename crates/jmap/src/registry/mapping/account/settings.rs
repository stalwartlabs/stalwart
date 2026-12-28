/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{
    api::set::{RecordOutcome, SetFailure},
    registry::{
        mapping::{RegistrySetResponse, public_key::PublicKeyManagement},
        patch::{PatchObject, PatchOptions},
    },
};
use compact_str::CompactString;
use directory::core::secret::{SecretVerificationResult, hash_secret, verify_mfa_secret_hash};
use jmap_proto::error::set::SetError;
use registry::{
    jmap::JmapValue,
    schema::{
        prelude::{MASKED_PASSWORD, Property},
        structs::{AccountPassword, OtpAuth, PasswordCredential, UserAccount},
    },
    types::datetime::UTCDateTime,
};
use std::mem;
use store::write::now;
use trc::AddContext;
use types::id::Id;

const SETTINGS: &[Property] = &[
    Property::EncryptionAtRest,
    Property::Locale,
    Property::Description,
    Property::TimeZone,
];

impl RegistrySetResponse<'_> {
    pub(super) async fn account_settings(&mut self, account: &mut UserAccount) -> trc::Result<()> {
        for (id, value) in mem::take(&mut self.update) {
            let result = self.changed_settings(account, value).await.map(|changed| {
                *account = changed;
                None
            });
            self.response.record_update(id, result)?;
        }
        Ok(())
    }

    async fn changed_settings(
        &self,
        account: &UserAccount,
        value: JmapValue<'_>,
    ) -> Result<UserAccount, SetFailure<Property>> {
        let mut changed = account.clone();
        changed.update_only(value, SETTINGS)?;
        if changed.encryption_at_rest != account.encryption_at_rest {
            self.server
                .validate_encryption_at_rest(
                    Some(Id::from(self.account_id)),
                    &changed.encryption_at_rest,
                )
                .await??;
        }
        Ok(changed)
    }

    pub(super) async fn account_password(&mut self, account: &mut UserAccount) -> trc::Result<()> {
        let domain_id = account.domain_id;
        let Some(credential) = account.password_credential_mut() else {
            self.fail_all(
                SetError::forbidden()
                    .with_description("Your account does not support password changes"),
            );
            return Ok(());
        };
        for (id, value) in mem::take(&mut self.update) {
            let result = self
                .change_password(credential, domain_id, value)
                .await
                .map(|_| None);
            self.response.record_update(id, result)?;
        }
        Ok(())
    }

    async fn change_password(
        &self,
        credential: &mut PasswordCredential,
        domain_id: Id,
        value: JmapValue<'_>,
    ) -> Result<(), SetFailure<Property>> {
        let mut requested = AccountPassword {
            secret: None,
            current_secret: None,
            otp_auth: OtpAuth {
                otp_code: None,
                otp_url: credential
                    .otp_url
                    .is_some()
                    .then(|| MASKED_PASSWORD.to_string()),
            },
        };
        requested.update_from(value, PatchOptions::REFUSING_UNPATCHED)?;

        let new_secret = requested
            .secret
            .filter(|secret| secret != MASKED_PASSWORD && *secret != credential.secret);
        let otp_url = requested.otp_auth.otp_url;
        let changes_otp =
            otp_url.as_deref() != Some(MASKED_PASSWORD) && otp_url != credential.otp_url;
        if new_secret.is_none() && !changes_otp {
            return Ok(());
        }

        if self
            .server
            .domain_by_id(domain_id.document_id())
            .await?
            .and_then(|domain| self.server.get_directory_for_cached_domain(&domain))
            .is_some()
        {
            return Err(SetError::forbidden()
                .with_description("Operation not allowed.")
                .into());
        }
        if credential.secret.is_empty() {
            return Err(SetError::forbidden()
                .with_description(
                    "Cannot set a password or OTP auth on an account that doesn't have one.",
                )
                .into());
        }
        let Some(current_secret) = requested.current_secret else {
            return Err(SetError::forbidden()
                .with_description(
                    "Current secret must be provided to change the password or OTP auth.",
                )
                .into());
        };
        self.verify_current_secret(
            credential,
            requested.otp_auth.otp_code.as_deref(),
            &current_secret,
        )
        .await?;

        if let Some(new_secret) = new_secret {
            self.replace_secret(credential, new_secret).await?;
        }
        if changes_otp {
            credential.otp_url = otp_url;
        }
        Ok(())
    }

    async fn verify_current_secret(
        &self,
        credential: &PasswordCredential,
        otp_code: Option<&str>,
        current_secret: &str,
    ) -> Result<(), SetFailure<Property>> {
        match verify_mfa_secret_hash(
            &self.server.inner.data.password_verifier,
            credential.otp_url.as_deref(),
            otp_code,
            &credential.secret,
            current_secret,
        )
        .await?
        {
            SecretVerificationResult::Valid => Ok(()),
            SecretVerificationResult::Invalid => {
                let account = self.server.account(self.account_id).await?;
                if self.server.has_auth_fail2ban()
                    && self
                        .server
                        .is_auth_fail2banned(self.remote_ip, account.name().into())
                        .await?
                {
                    Err(trc::SecurityEvent::AuthenticationBan
                        .into_err()
                        .details("Too many failed password change attempts.")
                        .ctx(trc::Key::RemoteIp, self.remote_ip)
                        .ctx(trc::Key::AccountName, CompactString::from(account.name()))
                        .into())
                } else {
                    Err(SetError::forbidden()
                        .with_description("Current secret is incorrect.")
                        .into())
                }
            }
            SecretVerificationResult::MissingMfaToken => Err(SetError::forbidden()
                .with_description(
                    "Current OTP code is required to change the password or OTP auth.",
                )
                .into()),
        }
    }

    async fn replace_secret(
        &self,
        credential: &mut PasswordCredential,
        secret: String,
    ) -> Result<(), SetFailure<Property>> {
        let security = &self.server.core.network.security;
        self.server
            .is_secure_password(&secret, &[])
            .map_err(|err| {
                SetError::invalid_properties()
                    .with_property(Property::Secret)
                    .with_description(err)
            })?;
        if let Some(expires_at) = security.password_default_expiration {
            credential.expires_at = Some(UTCDateTime::from_timestamp((now() + expires_at) as i64));
        } else if credential
            .expires_at
            .is_some_and(|expires_at| expires_at.timestamp() <= now() as i64)
        {
            credential.expires_at = None;
        }
        credential.secret = hash_secret(
            &self.server.inner.data.password_verifier,
            security.password_hash_algorithm,
            secret.into_bytes(),
        )
        .await
        .caused_by(trc::location!())?;
        Ok(())
    }
}
