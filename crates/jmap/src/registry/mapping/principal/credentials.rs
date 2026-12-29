/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::api::set::SetFailure;
use common::Server;
use directory::core::secret::{hash_secret, is_password_hash};
use jmap_proto::error::set::SetError;
use registry::{
    schema::{
        prelude::{MASKED_PASSWORD, Property},
        structs::{Credential, PasswordCredential, UserAccount},
    },
    types::datetime::UTCDateTime,
};
use std::mem;
use store::write::now;
use trc::AddContext;
use types::id::Id;

pub(super) struct CredentialPolicy<'x> {
    pub server: &'x Server,
    pub is_external_directory: bool,
}

impl CredentialPolicy<'_> {
    pub async fn create_all(&self, account: &mut UserAccount) -> Result<(), SetFailure<Property>> {
        for (index, credential) in account.credentials.values_mut().enumerate() {
            self.create(credential, index > 0).await?;
            credential.set_credential_id(Id::from(index as u64));
        }
        Ok(())
    }

    pub async fn update_all(
        &self,
        account: &mut UserAccount,
        old: &UserAccount,
    ) -> Result<(), SetFailure<Property>> {
        let has_password = account.credentials.values().any(|credential| {
            matches!(
                credential,
                Credential::Password(credential) if credential.credential_id.is_valid()
            )
        });
        let mut max_credential_id = 0;
        let mut has_new_credentials = false;
        for credential in account.credentials.values_mut() {
            let credential_id = credential.credential_id();
            if credential_id.is_valid() {
                max_credential_id = max_credential_id.max(credential_id.id());
            }

            match old
                .credentials
                .values()
                .find(|old| old.credential_id() == credential_id)
            {
                Some(old) if credential == old => {}
                Some(old) => self.update(credential, old).await?,
                None => {
                    self.create(credential, has_password).await?;
                    has_new_credentials = true;
                }
            }
        }

        if has_new_credentials {
            for credential in account.credentials.values_mut() {
                if !credential.credential_id().is_valid() {
                    max_credential_id += 1;
                    credential.set_credential_id(Id::from(max_credential_id));
                }
            }
        }
        Ok(())
    }

    async fn create(
        &self,
        credential: &mut Credential,
        has_password: bool,
    ) -> Result<(), SetFailure<Property>> {
        match credential {
            Credential::Password(credential) => {
                if self.is_external_directory {
                    return Err(SetError::forbidden()
                        .with_description(
                            "Cannot set credentials for accounts in an external directory.",
                        )
                        .into());
                }
                if has_password {
                    return Err(SetError::invalid_property(
                        Property::Credentials,
                        "Only one password credential is allowed.",
                    )
                    .into());
                }
                if credential.expires_at.is_none() {
                    credential.expires_at = self.default_expiration();
                }
                self.hash(&mut credential.secret).await
            }
            Credential::AppPassword(_) | Credential::ApiKey(_) => Err(SetError::invalid_property(
                Property::Credentials,
                "Secondary credentials cannot be set directly.",
            )
            .into()),
            Credential::Passkey(_) => Err(SetError::invalid_property(
                Property::Credentials,
                "Passkeys can only be registered by the account owner.",
            )
            .into()),
        }
    }

    async fn update(
        &self,
        credential: &mut Credential,
        old: &Credential,
    ) -> Result<(), SetFailure<Property>> {
        match (credential, old) {
            (Credential::Password(credential), Credential::Password(old)) => {
                self.update_password(credential, old).await
            }
            (Credential::AppPassword(credential), Credential::AppPassword(old))
            | (Credential::ApiKey(credential), Credential::ApiKey(old)) => {
                if credential.secret == MASKED_PASSWORD {
                    credential.secret.clone_from(&old.secret);
                }
                if credential.secret != old.secret {
                    return Err(SetError::forbidden()
                        .with_description(
                            "Cannot change app password or API credentials through this method.",
                        )
                        .into());
                }
                Ok(())
            }
            (Credential::Passkey(credential), Credential::Passkey(old)) => {
                if credential.key_id != old.key_id
                    || credential.public_key != old.public_key
                    || credential.algorithm != old.algorithm
                    || credential.created_at != old.created_at
                {
                    return Err(SetError::forbidden()
                        .with_description("Only the name of a passkey can be changed.")
                        .into());
                }
                Ok(())
            }
            _ => Err(SetError::invalid_property(
                Property::Credentials,
                "Credential type cannot be changed.",
            )
            .into()),
        }
    }

    async fn update_password(
        &self,
        credential: &mut PasswordCredential,
        old: &PasswordCredential,
    ) -> Result<(), SetFailure<Property>> {
        if self.is_external_directory {
            return Err(SetError::forbidden()
                .with_description(
                    "Cannot change credentials for accounts in an external directory.",
                )
                .into());
        }

        if credential.secret == MASKED_PASSWORD {
            credential.secret.clone_from(&old.secret);
        }
        if credential.otp_url.as_deref() == Some(MASKED_PASSWORD) {
            credential.otp_url.clone_from(&old.otp_url);
        }
        if credential.secret == old.secret {
            return Ok(());
        }
        if credential.expires_at == old.expires_at
            && credential
                .expires_at
                .is_some_and(|expires_at| expires_at.timestamp() <= now() as i64)
            && let Some(expires_at) = self.default_expiration()
        {
            credential.expires_at = Some(expires_at);
        }
        self.hash(&mut credential.secret).await
    }

    async fn hash(&self, secret: &mut String) -> Result<(), SetFailure<Property>> {
        if matches!(secret.as_bytes().first(), Some(b'$' | b'{')) && is_password_hash(secret) {
            return Ok(());
        }
        self.server
            .is_secure_password(secret, &[])
            .map_err(|err| SetError::invalid_property(Property::Secret, err))?;
        *secret = hash_secret(
            &self.server.inner.data.password_verifier,
            self.server.core.network.security.password_hash_algorithm,
            mem::take(secret).into_bytes(),
        )
        .await
        .caused_by(trc::location!())?;
        Ok(())
    }

    fn default_expiration(&self) -> Option<UTCDateTime> {
        self.server
            .core
            .network
            .security
            .password_default_expiration
            .map(|expires_in| UTCDateTime::from_timestamp((now() + expires_in) as i64))
    }
}
