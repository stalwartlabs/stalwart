/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::RemoveCredential;
use crate::{
    api::set::{RecordOutcome, SetFailure},
    registry::{
        error::IntoSetError,
        mapping::RegistrySetResponse,
        patch::{PatchObject, PatchOptions},
    },
};
use common::auth::{
    AccessToken, Permissions,
    credential::{ApiKey, AppPassword},
    permissions::BuildPermissions,
};
use directory::core::secret::hash_secret;
use jmap_proto::error::set::SetError;
use jmap_tools::{Key, Map, Value};
use registry::{
    jmap::{JmapValue, RegistryValue},
    schema::{
        enums::StorageQuota,
        prelude::{ObjectType, Property},
        structs::{Credential, CredentialPermissions, SecondaryCredential, UserAccount},
    },
};
use std::{borrow::Cow, mem};
use trc::AddContext;
use types::id::Id;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum SecondaryKind {
    AppPassword,
    ApiKey,
}

struct IssuedSecret {
    hashed: Vec<u8>,
    shown: String,
}

pub(super) trait SecondaryAccess {
    fn as_secondary(&self, kind: SecondaryKind) -> Option<&SecondaryCredential>;

    fn as_secondary_mut(&mut self, kind: SecondaryKind) -> Option<&mut SecondaryCredential>;
}

pub(super) trait GrantCredential {
    fn assert_can_grant(
        &self,
        owner_permissions: &Permissions,
        credential: &SecondaryCredential,
    ) -> Result<(), SetError<Property>>;
}

impl SecondaryKind {
    pub fn from_object(object_type: ObjectType) -> Option<Self> {
        match object_type {
            ObjectType::AppPassword => Some(SecondaryKind::AppPassword),
            ObjectType::ApiKey => Some(SecondaryKind::ApiKey),
            _ => None,
        }
    }

    fn quota(self) -> StorageQuota {
        match self {
            SecondaryKind::AppPassword => StorageQuota::MaxAppPasswords,
            SecondaryKind::ApiKey => StorageQuota::MaxApiKeys,
        }
    }

    fn plural(self) -> &'static str {
        match self {
            SecondaryKind::AppPassword => "app passwords",
            SecondaryKind::ApiKey => "API keys",
        }
    }

    fn issue(self, account_id: u32, credential_id: u32) -> IssuedSecret {
        match self {
            SecondaryKind::AppPassword => {
                let password = AppPassword::new(credential_id);
                IssuedSecret {
                    hashed: password.secret.to_vec(),
                    shown: password.build(),
                }
            }
            SecondaryKind::ApiKey => {
                let key = ApiKey::new(account_id, credential_id);
                IssuedSecret {
                    hashed: key.secret.to_vec(),
                    shown: key.build(),
                }
            }
        }
    }

    fn into_credential(self, credential: SecondaryCredential) -> Credential {
        match self {
            SecondaryKind::AppPassword => Credential::AppPassword(credential),
            SecondaryKind::ApiKey => Credential::ApiKey(credential),
        }
    }
}

impl SecondaryAccess for Credential {
    fn as_secondary(&self, kind: SecondaryKind) -> Option<&SecondaryCredential> {
        match (self, kind) {
            (Credential::AppPassword(credential), SecondaryKind::AppPassword)
            | (Credential::ApiKey(credential), SecondaryKind::ApiKey) => Some(credential),
            _ => None,
        }
    }

    fn as_secondary_mut(&mut self, kind: SecondaryKind) -> Option<&mut SecondaryCredential> {
        match (self, kind) {
            (Credential::AppPassword(credential), SecondaryKind::AppPassword)
            | (Credential::ApiKey(credential), SecondaryKind::ApiKey) => Some(credential),
            _ => None,
        }
    }
}

impl GrantCredential for AccessToken {
    fn assert_can_grant(
        &self,
        owner_permissions: &Permissions,
        credential: &SecondaryCredential,
    ) -> Result<(), SetError<Property>> {
        let effective = match &credential.permissions {
            CredentialPermissions::Inherit => owner_permissions.clone(),
            CredentialPermissions::Disable(list) => {
                let mut effective = owner_permissions.clone();
                effective.clear_many(&Permissions::from_permission(list.permissions.as_slice()));
                effective
            }
            CredentialPermissions::Replace(list) => {
                Permissions::from_permission(list.permissions.as_slice())
            }
        };

        self.can_grant_permissions(effective)
            .map_err(IntoSetError::into_set_error)
    }
}

impl RegistrySetResponse<'_> {
    pub(super) async fn secondary_credentials(
        &mut self,
        kind: SecondaryKind,
        account: &mut UserAccount,
    ) -> trc::Result<()> {
        if !self.create.is_empty() || !self.update.is_empty() {
            let owner_permissions = if self.account_id != self.access_token.account_id() {
                Cow::Owned(self.server.user_account_permissions(account).await?)
            } else {
                Cow::Borrowed(self.access_token.account_permissions())
            };
            self.create_credentials(kind, account, &owner_permissions)
                .await?;

            for (id, value) in mem::take(&mut self.update) {
                let result = account
                    .credentials
                    .values_mut()
                    .filter_map(|credential| credential.as_secondary_mut(kind))
                    .find(|credential| credential.credential_id == id)
                    .ok_or_else(SetError::not_found)
                    .and_then(|credential| {
                        self.update_credential(credential, &owner_permissions, value)
                    });
                self.response
                    .record_update(id, result.map(|_| None).map_err(Into::into))?;
            }
        }

        for id in mem::take(&mut self.destroy) {
            let result = account.remove_credential(|credential| {
                credential
                    .as_secondary(kind)
                    .is_some_and(|credential| credential.credential_id == id)
            });
            self.response.record_destroy(id, result)?;
        }
        Ok(())
    }

    async fn create_credentials(
        &mut self,
        kind: SecondaryKind,
        account: &mut UserAccount,
        owner_permissions: &Permissions,
    ) -> trc::Result<()> {
        if self.create.is_empty() {
            return Ok(());
        }
        let quota = self.server.object_quota(
            self.server.account(self.account_id).await?.object_quotas(),
            kind.quota(),
        );
        let mut total = account
            .credentials
            .iter()
            .filter_map(|credential| credential.as_secondary(kind))
            .count();
        let mut next_id = account.next_credential_id().max(1);

        for (client_id, value) in mem::take(&mut self.create) {
            let result = if total < quota as usize {
                self.issue_credential(kind, owner_permissions, next_id, value)
                    .await
            } else {
                Err(SetError::over_quota()
                    .with_description(format!(
                        "You have exceeded your quota of {quota} {}.",
                        kind.plural()
                    ))
                    .into())
            };
            if let Some((client_id, (credential, secret))) =
                self.response.record_create(client_id, result)?
            {
                let credential_id = credential.credential_id;
                account.credentials.push(kind.into_credential(credential));
                next_id += 1;
                total += 1;
                self.response.created.insert(
                    client_id,
                    Value::Object(Map::from(vec![
                        (
                            Key::Property(Property::Id),
                            Value::Element(RegistryValue::Id(credential_id)),
                        ),
                        (Key::Property(Property::Secret), Value::Str(secret.into())),
                    ])),
                );
            }
        }
        Ok(())
    }

    async fn issue_credential(
        &self,
        kind: SecondaryKind,
        owner_permissions: &Permissions,
        credential_id: u64,
        value: JmapValue<'_>,
    ) -> Result<(SecondaryCredential, String), SetFailure<Property>> {
        let mut credential = SecondaryCredential::default();
        credential.set_from(value, PatchOptions::REFUSING_UNPATCHED)?;
        self.access_token
            .assert_can_grant(owner_permissions, &credential)?;

        let secret = kind.issue(self.account_id, credential_id as u32);
        credential.credential_id = Id::from(credential_id);
        credential.secret = hash_secret(
            &self.server.inner.data.password_verifier,
            self.server.core.network.security.password_hash_algorithm,
            secret.hashed,
        )
        .await
        .caused_by(trc::location!())?;
        Ok((credential, secret.shown))
    }

    fn update_credential(
        &self,
        credential: &mut SecondaryCredential,
        owner_permissions: &Permissions,
        value: JmapValue<'_>,
    ) -> Result<(), SetError<Property>> {
        let mut changed = credential.clone();
        changed.update_from(value, PatchOptions::default())?;
        if changed.secret != credential.secret {
            return Err(SetError::forbidden()
                .with_description("Cannot change the value of an app password or API key."));
        }
        if changed.permissions != credential.permissions {
            self.access_token
                .assert_can_grant(owner_permissions, &changed)?;
        }
        *credential = changed;
        Ok(())
    }
}
