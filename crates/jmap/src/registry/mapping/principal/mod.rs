/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{
    api::set::SetFailure,
    registry::{
        error::IntoSetError,
        mapping::{ObjectResponse, public_key::PublicKeyManagement},
        prepare::{PrepareContext, PrepareObject, PrepareResult},
    },
};
use common::{Server, auth::AccessToken};
use credentials::CredentialPolicy;
use jmap_proto::error::set::SetError;
use registry::{
    schema::{
        enums::AccountType,
        prelude::{ObjectType, Property},
        structs::{Account, Task, TaskDestroyAccount, TaskStatus},
    },
    types::EnumImpl,
};
use store::write::{BatchBuilder, RegistryClass, ValueClass};
use trc::AddContext;
use types::id::Id;

pub(crate) use delegates::ResourceDelegates;
// SPDX-SnippetBegin
// SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
// SPDX-License-Identifier: LicenseRef-SEL
#[cfg(feature = "enterprise")]
pub(crate) use tenant::{TenantObject, TenantQuota};
// SPDX-SnippetEnd

mod credentials;
mod delegates;
mod role;
// SPDX-SnippetBegin
// SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
// SPDX-License-Identifier: LicenseRef-SEL
#[cfg(feature = "enterprise")]
mod tenant;
// SPDX-SnippetEnd

#[derive(Clone, Copy)]
pub enum AccountUpdate<'x> {
    Update(&'x Account),
    Create(&'x str),
}

pub trait AccountManagement: Sync + Send {
    fn validate_account(
        &self,
        access_token: &AccessToken,
        account: &mut Account,
        update: AccountUpdate<'_>,
    ) -> impl Future<Output = Result<ObjectResponse, SetFailure<Property>>> + Send;

    fn validate_account_access(
        &self,
        access_token: &AccessToken,
        account: &Account,
    ) -> impl Future<Output = Result<(), SetFailure<Property>>> + Send;

    fn schedule_account_destruction(
        &self,
        account_id: Id,
        account: &Account,
    ) -> impl Future<Output = trc::Result<()>> + Send;
}

trait RestoreAccount {
    fn restore_account_id(&self, id: u32) -> impl Future<Output = trc::Result<()>> + Send;
}

impl PrepareObject for Account {
    async fn prepare(&mut self, old: Option<&Self>, cx: &mut PrepareContext<'_>) -> PrepareResult {
        let update = match old {
            Some(old) => AccountUpdate::Update(old),
            None => AccountUpdate::Create(cx.target.client_id().unwrap_or_default()),
        };
        let response = cx
            .server
            .validate_account(cx.access_token, self, update)
            .await?;
        if let Account::User(user) = self
            && !matches!(
                old,
                Some(Account::User(old)) if old.encryption_at_rest == user.encryption_at_rest
            )
        {
            cx.server
                .validate_encryption_at_rest(cx.target.id(), &user.encryption_at_rest)
                .await??;
        }
        Ok(response)
    }
}

impl AccountManagement for Server {
    async fn validate_account(
        &self,
        access_token: &AccessToken,
        account: &mut Account,
        update: AccountUpdate<'_>,
    ) -> Result<ObjectResponse, SetFailure<Property>> {
        // SPDX-SnippetBegin
        // SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
        // SPDX-License-Identifier: LicenseRef-SEL
        #[cfg(feature = "enterprise")]
        if self.core.is_enterprise_edition()
            && matches!(update, AccountUpdate::Create(_))
            && !self.can_create_account().await?
        {
            return Err(SetError::forbidden()
                .with_description(format!(
                    "Enterprise licensed account limit reached: {} accounts licensed.",
                    self.licensed_accounts()
                ))
                .into());
        }
        // SPDX-SnippetEnd

        let is_external_directory = if let Account::User(account) = account {
            self.domain_by_id(account.domain_id.document_id())
                .await?
                .and_then(|domain| self.get_directory_for_cached_domain(&domain))
                .is_some()
        } else {
            false
        };
        if let AccountUpdate::Update(old) = update {
            self.validate_account_access(access_token, old).await?;
        }
        if let Account::Resource(resource) = account
            && resource.delegate_ids.len() > self.core.groupware.max_shares_per_item
        {
            return Err(SetError::invalid_property(
                Property::DelegateIds,
                format!(
                    "A resource can have at most {} delegates.",
                    self.core.groupware.max_shares_per_item
                ),
            )
            .into());
        }

        let credentials = CredentialPolicy {
            server: self,
            is_external_directory,
        };
        let has_new_permissions = match (&mut *account, update) {
            (Account::User(account), AccountUpdate::Update(Account::User(old))) => {
                credentials.update_all(account, old).await?;
                account.permissions != old.permissions || account.roles != old.roles
            }
            (Account::Group(account), AccountUpdate::Update(Account::Group(old))) => {
                account.permissions != old.permissions || account.roles != old.roles
            }
            (Account::Resource(account), AccountUpdate::Update(Account::Resource(old))) => {
                account.permissions != old.permissions || account.roles != old.roles
            }
            (Account::User(account), AccountUpdate::Create(_)) => {
                credentials.create_all(account).await?;
                true
            }
            (Account::Group(_) | Account::Resource(_), AccountUpdate::Create(_)) => true,
            (_, AccountUpdate::Update(_)) => {
                return Err(SetError::invalid_property(
                    Property::Type,
                    "Cannot change the type of an existing account.",
                )
                .into());
            }
        };
        if has_new_permissions {
            self.validate_account_access(access_token, account).await?;
        }

        let mut response = ObjectResponse::default();
        if self.registry().is_recovery_mode()
            && let AccountUpdate::Create(client_id) = update
            && let Some(account_id) = client_id
                .strip_prefix("restore-")
                .and_then(|id| id.parse::<u32>().ok())
        {
            self.restore_account_id(account_id).await?;
            response.id = Some(account_id.into());
        }
        Ok(response)
    }

    async fn validate_account_access(
        &self,
        access_token: &AccessToken,
        account: &Account,
    ) -> Result<(), SetFailure<Property>> {
        self.can_set_permissions(access_token, account)
            .await?
            .map_err(IntoSetError::into_set_error)?;
        Ok(())
    }

    async fn schedule_account_destruction(
        &self,
        account_id: Id,
        account: &Account,
    ) -> trc::Result<()> {
        // SPDX-SnippetBegin
        // SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
        // SPDX-License-Identifier: LicenseRef-SEL
        #[cfg(feature = "enterprise")]
        let status = self
            .core
            .enterprise
            .as_ref()
            .and_then(|e| e.deleted_accounts_retention.as_ref())
            .map(|retention| {
                TaskStatus::at(store::write::now() as i64 + retention.as_secs() as i64)
            })
            .unwrap_or_else(TaskStatus::now);
        // SPDX-SnippetEnd

        #[cfg(not(feature = "enterprise"))]
        let status = TaskStatus::now();

        let (account_domain_id, account_name, account_type, member_group_ids) = match account {
            Account::User(account) => (
                account.domain_id,
                account.name.clone(),
                AccountType::User,
                account.member_group_ids.clone(),
            ),
            Account::Group(account) => (
                account.domain_id,
                account.name.clone(),
                AccountType::Group,
                Default::default(),
            ),
            Account::Resource(account) => (
                account.domain_id,
                account.name.clone(),
                AccountType::Resource,
                Default::default(),
            ),
        };

        let mut batch = BatchBuilder::new();
        batch.schedule_task(Task::DestroyAccount(TaskDestroyAccount {
            account_domain_id,
            account_id,
            account_name,
            account_type,
            member_group_ids,
            status,
        }));

        self.commit_batch(batch).await?;
        Ok(())
    }
}

impl RestoreAccount for Server {
    async fn restore_account_id(&self, id: u32) -> trc::Result<()> {
        let object_id = ObjectType::Account.to_id();
        let last_id = self
            .store()
            .get_counter(ValueClass::Registry(RegistryClass::IdCounter { object_id }))
            .await
            .caused_by(trc::location!())?
            .cast_unsigned() as u32;

        if last_id < id {
            let mut id_batch = BatchBuilder::new();
            id_batch.add_and_get(
                ValueClass::Registry(RegistryClass::IdCounter { object_id }),
                (id - last_id) as i64,
            );
            let last_id = self
                .store()
                .write_batch(&mut id_batch)
                .await?
                .last_counter_id();

            if last_id < id as i64 {
                return Err(trc::StoreEvent::UnexpectedError
                    .into_err()
                    .details("Failed to update id counter")
                    .caused_by(trc::location!()));
            }
        }

        Ok(())
    }
}
