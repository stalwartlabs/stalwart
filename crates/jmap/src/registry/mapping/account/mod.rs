/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{
    api::set::SetFailure,
    registry::{
        error::IntoWritten,
        mapping::{RegistryGetResponse, RegistryQueryResponse, RegistrySetResponse},
        query::RegistryQueryFilters,
    },
};
use common::{cache::invalidate::CacheInvalidationBuilder, ipc::CacheInvalidation};
use jmap_proto::{error::set::SetError, method::query::QueryResponse};
use jmap_tools::{Key, Value};
use registry::{
    jmap::{IntoValue, ValueOptions},
    schema::{
        prelude::{Object, ObjectInner, ObjectType, Property},
        structs::{Account, AccountPassword, AccountSettings, Credential, OtpAuth, UserAccount},
    },
    types::{datetime::UTCDateTime, id::ObjectId},
};
use secondary::SecondaryKind;
use std::{cmp, str::FromStr};
use store::registry::{RegistryFilterOp, write::RegistryWrite};
use types::id::Id;

pub(crate) mod passkey;
mod secondary;
mod settings;

trait RemoveCredential {
    fn remove_credential(
        &mut self,
        matches: impl Fn(&Credential) -> bool,
    ) -> Result<(), SetFailure<Property>>;
}

impl RemoveCredential for UserAccount {
    fn remove_credential(
        &mut self,
        matches: impl Fn(&Credential) -> bool,
    ) -> Result<(), SetFailure<Property>> {
        let credentials = &mut self.credentials.inner_mut().inner;
        let idx = credentials
            .iter()
            .position(|credential| matches(&credential.value))
            .ok_or_else(SetError::not_found)?;
        credentials.remove(idx);
        Ok(())
    }
}

impl RegistrySetResponse<'_> {
    pub(crate) async fn account(mut self) -> trc::Result<Self> {
        let id = Id::from(self.account_id);
        let Some(object) = self
            .server
            .registry()
            .get(ObjectId::new(ObjectType::Account, id))
            .await?
        else {
            self.fail_all(SetError::not_found());
            return Ok(self);
        };
        let revision = object.revision;
        let old_account = match object.inner {
            ObjectInner::Account(account) => account.into_user(),
            _ => None,
        };
        let Some(old_account) = old_account else {
            self.fail_all(SetError::not_found());
            return Ok(self);
        };
        let mut account = old_account.clone();

        match self.object_type {
            ObjectType::AccountSettings => {
                self.fail_all_singleton_create();
                self.account_settings(&mut account).await?;
            }
            ObjectType::AccountPassword => {
                self.fail_all_singleton_create();
                self.account_password(&mut account).await?;
            }
            ObjectType::Passkey => self.passkeys(&mut account).await?,
            object_type => {
                if let Some(kind) = SecondaryKind::from_object(object_type) {
                    self.secondary_credentials(kind, &mut account).await?;
                }
            }
        }

        if account != old_account {
            self.write_account(id, revision, account, old_account)
                .await?;
        }
        Ok(self)
    }

    async fn write_account(
        &mut self,
        id: Id,
        revision: u64,
        account: UserAccount,
        old_account: UserAccount,
    ) -> trc::Result<()> {
        let mut cache_invalidator = CacheInvalidationBuilder::default();
        if account.encryption_at_rest != old_account.encryption_at_rest
            || account.description != old_account.description
            || account.locale != old_account.locale
        {
            cache_invalidator.invalidate(CacheInvalidation::Account(self.account_id));
        }
        if account.credentials != old_account.credentials {
            cache_invalidator.invalidate(CacheInvalidation::AccessToken(self.account_id));
            cache_invalidator.process_credentials_update(
                self.account_id,
                &old_account.credentials,
                &account.credentials,
            );
        }

        let object = Object::new(Account::User(account).into());
        let old_object = Object::with_revision(Account::User(old_account).into(), revision);
        match self
            .server
            .registry()
            .write(RegistryWrite::Update {
                object: &object,
                id,
                old_object: &old_object,
            })
            .await?
            .into_written()
        {
            Ok(_) => self.server.invalidate_caches(cache_invalidator).await,
            Err(err) => {
                self.fail_applied(err);
                Ok(())
            }
        }
    }
}

impl RegistryGetResponse<'_> {
    pub(crate) async fn account(mut self) -> trc::Result<Self> {
        let Some(Account::User(account)) = self
            .server
            .registry()
            .object::<Account>(self.account_id.into())
            .await?
        else {
            return Ok(self.not_found_any());
        };
        let value_options = ValueOptions {
            include_secrets: self.server.core.network.include_secrets,
        };

        match self.object_type {
            ObjectType::AccountSettings => {
                if self.wants_singleton() {
                    self.insert(
                        Id::singleton(),
                        AccountSettings {
                            encryption_at_rest: account.encryption_at_rest,
                            locale: account.locale,
                            description: account.description,
                            time_zone: account.time_zone,
                        }
                        .into_value(),
                    );
                }
            }
            ObjectType::AccountPassword => {
                if self.wants_singleton() {
                    match account.into_password_credential() {
                        Some(credential) => self.insert(
                            Id::singleton(),
                            AccountPassword {
                                current_secret: None,
                                otp_auth: OtpAuth {
                                    otp_code: None,
                                    otp_url: credential.otp_url,
                                },
                                secret: credential.secret.into(),
                            }
                            .into_value_with(value_options),
                        ),
                        None => self.not_found(Id::singleton()),
                    }
                }
            }
            ObjectType::Passkey => self.passkeys(account),
            object_type => {
                let mut ids = self.take_ids();
                for credential in account.credentials {
                    match (credential, object_type) {
                        (Credential::AppPassword(credential), ObjectType::AppPassword)
                        | (Credential::ApiKey(credential), ObjectType::ApiKey)
                            if ids.take(credential.credential_id) =>
                        {
                            let id = credential.credential_id;
                            let mut value = credential.into_value_with(value_options);
                            if let Value::Object(object) = &mut value {
                                object.remove(&Key::Property(Property::CredentialId));
                            }
                            self.insert(id, value);
                        }
                        _ => {}
                    }
                }
                self.not_found_ids(ids);
            }
        }

        Ok(self)
    }
}

impl RegistryQueryResponse<'_> {
    pub(crate) async fn credentials(mut self) -> trc::Result<QueryResponse> {
        let Some(Account::User(account)) = self
            .server
            .registry()
            .object::<Account>(self.request.account_id)
            .await?
        else {
            return Err(trc::JmapEvent::Forbidden
                .into_err()
                .details("Account not found."));
        };

        let date_property = match self.object_type {
            ObjectType::Passkey => Property::CreatedAt,
            _ => Property::ExpiresAt,
        };
        let mut date_filter = None;

        self.request.extract_filters(|property, op, value| {
            if property == date_property
                && let Some(value) = value
                    .as_str()
                    .and_then(|value| UTCDateTime::from_str(value).ok())
            {
                date_filter = Some((op, value));
                true
            } else {
                false
            }
        })?;

        let mut matches = Vec::new();
        for credential in account.credentials.iter() {
            let (credential_id, date) = match (credential, self.object_type) {
                (Credential::AppPassword(credential), ObjectType::AppPassword)
                | (Credential::ApiKey(credential), ObjectType::ApiKey) => {
                    (credential.credential_id, credential.expires_at)
                }
                (Credential::Passkey(credential), ObjectType::Passkey) => {
                    (credential.credential_id, Some(credential.created_at))
                }
                _ => continue,
            };
            if date_filter.is_none_or(|(op, filter_value)| {
                date.is_some_and(|date| match op {
                    RegistryFilterOp::Equal => date == filter_value,
                    RegistryFilterOp::GreaterThan => date > filter_value,
                    RegistryFilterOp::GreaterEqualThan => date >= filter_value,
                    RegistryFilterOp::LowerThan => date < filter_value,
                    RegistryFilterOp::LowerEqualThan => date <= filter_value,
                    RegistryFilterOp::TextMatch => false,
                })
            }) {
                matches.push((credential_id, date));
            }
        }

        let params = self
            .request
            .extract_parameters(self.server.core.jmap.query_max_results, None)?;

        match params.sort_by {
            property if property == date_property => {
                if params.sort_ascending {
                    matches.sort_by(|a, b| a.1.cmp(&b.1).then_with(|| a.0.cmp(&b.0)));
                } else {
                    matches.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
                }
            }
            Property::Id => {
                if params.sort_ascending {
                    matches.sort_by_key(|a| a.0);
                } else {
                    matches.sort_by_key(|b| cmp::Reverse(b.0));
                }
            }
            _ => return Err(params.unsupported_sort()),
        }

        self.respond(matches.into_iter().map(|(id, _)| id), None)
    }
}

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../../../../stalwart-tests/unit/jmap/src/registry/mapping/account/tests.rs"]
mod tests;
