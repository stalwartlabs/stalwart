/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: LicenseRef-SEL
 *
 * This file is subject to the Stalwart Enterprise License Agreement (SEL) and
 * is NOT open source software.
 *
 */

use super::TaskChanges;
use crate::{
    api::set::SetFailure,
    registry::{error::IntoWritten, mapping::RegistrySetResponse},
};
use common::{cache::invalidate::CacheInvalidationBuilder, ipc::CacheInvalidation};
use jmap_proto::error::set::SetError;
use registry::schema::{
    enums::{AccountType, TaskAccountMaintenanceType},
    prelude::Property,
    structs::{
        Account, GroupAccount, ResourceAccount, Task, TaskAccountMaintenance, TaskDestroyAccount,
        TaskStatus, UserAccount,
    },
};
use store::registry::write::RegistryWrite;

impl RegistrySetResponse<'_> {
    pub(super) async fn recover_account(
        &self,
        changes: &mut TaskChanges,
        task: TaskDestroyAccount,
    ) -> Result<(), SetFailure<Property>> {
        if !self.server.is_enterprise_edition() {
            return Err(SetError::forbidden()
                .with_description("Account recovery is not supported in this deployment")
                .into());
        }

        let object = match task.account_type {
            AccountType::User => Account::User(UserAccount {
                name: task.account_name,
                domain_id: task.account_domain_id,
                ..Default::default()
            }),
            AccountType::Group => Account::Group(GroupAccount {
                name: task.account_name,
                domain_id: task.account_domain_id,
                ..Default::default()
            }),
            AccountType::Resource => Account::Resource(ResourceAccount {
                name: task.account_name,
                domain_id: task.account_domain_id,
                ..Default::default()
            }),
        }
        .into();
        self.server
            .registry()
            .write(RegistryWrite::insert_with_id(task.account_id, &object))
            .await?
            .into_written()
            .map_err(|err| err.with_description("Account recovery failed"))?;
        changes.has_recovered_account = true;

        let mut invalidations = CacheInvalidationBuilder::default();
        invalidations.process_create(&object);
        invalidations.invalidate(CacheInvalidation::Account(task.account_id.document_id()));
        if let Err(err) = self.server.invalidate_caches(invalidations).await {
            trc::error!(err.caused_by(trc::location!()));
        }
        changes
            .batch
            .schedule_task(Task::AccountMaintenance(TaskAccountMaintenance {
                account_id: task.account_id,
                maintenance_type: TaskAccountMaintenanceType::RebuildShares,
                status: TaskStatus::now(),
            }));
        Ok(())
    }
}
