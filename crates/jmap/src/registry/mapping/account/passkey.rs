/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::RemoveCredential;
use crate::{
    api::set::{RecordOutcome, SetFailure},
    registry::{
        mapping::{RegistryGetResponse, RegistrySetResponse},
        patch::{CheckObject, PatchObject, PatchOptions},
    },
};
use common::{
    Server,
    auth::passkey::{
        PASSKEY_ALGORITHMS, PASSKEY_TIMEOUT_MS, PasskeyCeremony, PasskeyRp, PasskeyUserHandle,
        registration::verify_registration,
    },
};
use compact_str::CompactString;
use directory::core::secret::{SecretVerificationResult, verify_mfa_secret_hash};
use encodify::base64::URL_SAFE_NO_PAD;
use jmap_proto::{
    error::set::SetError,
    method::passkey::{
        PasskeyAuthenticatorSelection, PasskeyCreationOptions, PasskeyCredentialDescriptor,
        PasskeyCredentialParameters, PasskeyRegistrationOptionsRequest,
        PasskeyRegistrationOptionsResponse, PasskeyRpEntity, PasskeyUserEntity,
    },
};
use registry::{
    jmap::{IntoValue, JmapValue},
    schema::{
        enums::StorageQuota,
        prelude::Property,
        structs::{Account, Credential, Passkey, PasskeyCredential, UserAccount},
    },
    types::datetime::UTCDateTime,
};
use std::{future::Future, mem, net::IpAddr};
use types::id::Id;

const PUBLIC_KEY_TYPE: &str = "public-key";

pub trait PasskeyRegistrationOptions: Sync + Send {
    fn passkey_registration_options(
        &self,
        request: PasskeyRegistrationOptionsRequest,
        remote_ip: IpAddr,
    ) -> impl Future<Output = trc::Result<PasskeyRegistrationOptionsResponse>> + Send;
}

impl PasskeyRegistrationOptions for Server {
    async fn passkey_registration_options(
        &self,
        request: PasskeyRegistrationOptionsRequest,
        remote_ip: IpAddr,
    ) -> trc::Result<PasskeyRegistrationOptionsResponse> {
        let account_id = request.account_id.document_id();
        let rp = PasskeyRp::from_issuer(&self.core.network.http.url_https)
            .ok_or_else(|| forbidden("Passkeys are not available on this server."))?;
        let account = self
            .registry()
            .object::<Account>(account_id.into())
            .await?
            .and_then(Account::into_user)
            .ok_or_else(|| forbidden("Account not found."))?;

        if self
            .domain_by_id(account.domain_id.document_id())
            .await?
            .is_none_or(|domain| self.get_directory_for_cached_domain(&domain).is_some())
        {
            return Err(forbidden(
                "Passkeys are not available for accounts in an external directory.",
            ));
        }

        let password = account
            .password_credential()
            .filter(|credential| !credential.secret.is_empty())
            .ok_or_else(|| forbidden("Passkeys require an account with a password."))?;
        let current_secret = request
            .current_secret
            .ok_or_else(|| forbidden("Current secret must be provided to create a passkey."))?;
        let account_cache = self.account(account_id).await?;

        match verify_mfa_secret_hash(
            &self.inner.data.password_verifier,
            password.otp_url.as_deref(),
            request.otp_code.as_deref(),
            &password.secret,
            current_secret.as_ref(),
        )
        .await?
        {
            SecretVerificationResult::Valid => {}
            SecretVerificationResult::Invalid => {
                return Err(
                    if self.has_auth_fail2ban()
                        && self
                            .is_auth_fail2banned(remote_ip, account_cache.name().into())
                            .await?
                    {
                        trc::SecurityEvent::AuthenticationBan
                            .into_err()
                            .details("Too many failed passkey registration attempts.")
                            .ctx(trc::Key::RemoteIp, remote_ip)
                            .ctx(
                                trc::Key::AccountName,
                                CompactString::from(account_cache.name()),
                            )
                    } else {
                        forbidden("Current secret is incorrect.")
                    },
                );
            }
            SecretVerificationResult::MissingMfaToken => {
                return Err(forbidden(
                    "Current OTP code is required to create a passkey.",
                ));
            }
        }

        let quota = self.object_quota(account_cache.object_quotas(), StorageQuota::MaxPasskeys);
        let exclude_credentials = account
            .credentials
            .into_iter()
            .filter_map(|credential| match credential {
                Credential::Passkey(passkey) => Some(PasskeyCredentialDescriptor {
                    typ: PUBLIC_KEY_TYPE,
                    id: passkey.key_id,
                }),
                _ => None,
            })
            .collect::<Vec<_>>();
        if exclude_credentials.len() >= quota as usize {
            return Err(forbidden(format!(
                "You have exceeded your quota of {quota} passkeys."
            )));
        }

        let challenge = self
            .issue_passkey_challenge(PasskeyCeremony::Registration { account_id })
            .await?;
        let name = account_cache.name();

        Ok(PasskeyRegistrationOptionsResponse {
            account_id: request.account_id,
            public_key: PasskeyCreationOptions {
                rp: PasskeyRpEntity {
                    name: rp.id.to_string(),
                    id: rp.id.into_owned(),
                },
                user: PasskeyUserEntity {
                    id: PasskeyUserHandle(account_id).encode(),
                    name: name.into(),
                    display_name: account_cache.description().unwrap_or(name).into(),
                },
                challenge: challenge.encode(),
                pub_key_cred_params: PASSKEY_ALGORITHMS
                    .iter()
                    .map(|&alg| PasskeyCredentialParameters {
                        typ: PUBLIC_KEY_TYPE,
                        alg,
                    })
                    .collect(),
                timeout: PASSKEY_TIMEOUT_MS,
                exclude_credentials,
                authenticator_selection: PasskeyAuthenticatorSelection {
                    resident_key: "required",
                    require_resident_key: true,
                    user_verification: "required",
                },
                attestation: "none",
            },
        })
    }
}

struct PasskeyRegistrar<'x> {
    rp: PasskeyRp<'x>,
    quota: usize,
}

trait UpdatePasskey {
    fn update_passkey(&mut self, value: JmapValue<'_>) -> Result<(), SetError<Property>>;
}

impl UpdatePasskey for PasskeyCredential {
    fn update_passkey(&mut self, value: JmapValue<'_>) -> Result<(), SetError<Property>> {
        let mut passkey = Passkey {
            registration: None,
            description: self.description.clone(),
            created_at: self.created_at,
        };
        passkey.update_from(value, PatchOptions::REFUSING_UNPATCHED)?;
        passkey.check()?;
        self.description = passkey.description;
        Ok(())
    }
}

impl RegistrySetResponse<'_> {
    pub(super) async fn passkeys(&mut self, account: &mut UserAccount) -> trc::Result<()> {
        if !self.create.is_empty() {
            match PasskeyRp::from_issuer(&self.server.core.network.http.url_https) {
                Some(rp) => {
                    let account_cache = self.server.account(self.account_id).await?;
                    let registrar = PasskeyRegistrar {
                        rp,
                        quota: self
                            .server
                            .object_quota(account_cache.object_quotas(), StorageQuota::MaxPasskeys)
                            as usize,
                    };
                    self.register_passkeys(&registrar, account).await?;
                }
                None => self.fail_all_create("Passkeys are not available on this server."),
            }
        }

        for (id, value) in mem::take(&mut self.update) {
            let result = account
                .credentials
                .values_mut()
                .find_map(|credential| match credential {
                    Credential::Passkey(credential) if credential.credential_id == id => {
                        Some(credential)
                    }
                    _ => None,
                })
                .ok_or_else(SetError::not_found)
                .and_then(|credential| credential.update_passkey(value));
            self.response
                .record_update(id, result.map(|_| None).map_err(Into::into))?;
        }

        for id in mem::take(&mut self.destroy) {
            let result = account.remove_credential(|credential| {
                matches!(credential, Credential::Passkey(passkey) if passkey.credential_id == id)
            });
            self.response.record_destroy(id, result)?;
        }

        Ok(())
    }

    async fn register_passkeys(
        &mut self,
        registrar: &PasskeyRegistrar<'_>,
        account: &mut UserAccount,
    ) -> trc::Result<()> {
        for (client_id, value) in mem::take(&mut self.create) {
            let result = self.register_passkey(registrar, account, value).await;
            if let Some((client_id, credential)) = self.response.record_create(client_id, result)? {
                self.response.created(client_id, credential.credential_id);
                account.credentials.push(Credential::Passkey(credential));
            }
        }
        Ok(())
    }

    async fn register_passkey(
        &self,
        registrar: &PasskeyRegistrar<'_>,
        account: &UserAccount,
        value: JmapValue<'_>,
    ) -> Result<PasskeyCredential, SetFailure<Property>> {
        let mut passkey = Passkey::default();
        passkey.set_from(value, PatchOptions::REFUSING_UNPATCHED)?;
        let Some(registration) = passkey.registration.take() else {
            return Err(invalid_registration("A passkey registration is required.").into());
        };
        passkey.check()?;
        if account.passkeys().count() >= registrar.quota {
            return Err(SetError::over_quota()
                .with_description(format!(
                    "You have exceeded your quota of {} passkeys.",
                    registrar.quota
                ))
                .into());
        }

        let registered = verify_registration(
            &registration.client_data_json,
            &registration.attestation_object,
            &registrar.rp,
        )
        .map_err(|err| invalid_registration(err.as_str()))?;
        if !self
            .server
            .consume_passkey_challenge(
                &registered.challenge,
                PasskeyCeremony::Registration {
                    account_id: self.account_id,
                },
            )
            .await?
        {
            return Err(invalid_registration("Passkey challenge expired or already used.").into());
        }

        let key_id = URL_SAFE_NO_PAD.encode(&registered.key_id);
        if account.passkeys().any(|passkey| passkey.key_id == key_id) {
            return Err(SetError::already_exists()
                .with_description("This passkey is already registered.")
                .into());
        }

        Ok(PasskeyCredential {
            credential_id: Id::from(account.next_credential_id()),
            key_id,
            public_key: URL_SAFE_NO_PAD.encode(&registered.public_key.key),
            algorithm: registered.public_key.algorithm,
            description: passkey.description,
            created_at: UTCDateTime::now(),
        })
    }
}

impl RegistryGetResponse<'_> {
    pub(super) fn passkeys(&mut self, account: UserAccount) {
        let mut ids = self.take_ids();
        for credential in account.credentials {
            if let Credential::Passkey(credential) = credential
                && ids.take(credential.credential_id)
            {
                self.insert(
                    credential.credential_id,
                    Passkey {
                        registration: None,
                        description: credential.description,
                        created_at: credential.created_at,
                    }
                    .into_value(),
                );
            }
        }
        self.not_found_ids(ids);
    }
}

#[cold]
fn invalid_registration(description: &'static str) -> SetError<Property> {
    SetError::invalid_properties()
        .with_property(Property::Registration)
        .with_description(description)
}

#[cold]
fn forbidden(details: impl Into<trc::Value>) -> trc::Error {
    trc::JmapEvent::Forbidden.into_err().details(details)
}
