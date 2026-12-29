/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{
    api::set::{RecordOutcome, SetFailure},
    registry::{
        mapping::{RegistryGetResponse, RegistrySetResponse},
        patch::{CheckObject, PatchObject, PatchOptions},
    },
};
use common::Server;
use jmap_proto::error::set::{SetError, SetErrorType};
#[cfg(not(feature = "enterprise"))]
use registry::schema::structs::TaskDestroyAccount;
use registry::{
    jmap::{IntoValue, JmapValue},
    schema::{
        enums::TaskType,
        prelude::Property,
        structs::{CertificateManagement, DkimManagement, Domain, Task},
    },
    types::{
        EnumImpl, ObjectImpl,
        datetime::UTCDateTime,
        index::{IndexBuilder, IndexKey},
    },
};
use services::task_manager::{
    lock::{TaskLock, TaskLockManager},
    reconcile::schedule_replacing,
};
use std::mem;
use store::{
    IterateParams, ValueKey,
    ahash::AHashSet,
    write::{BatchBuilder, RegistryClass, TaskDue, TaskId, TaskQueueClass, ValueClass},
};
use trc::AddContext;
use types::id::Id;

mod query;
// SPDX-SnippetBegin
// SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
// SPDX-License-Identifier: LicenseRef-SEL
#[cfg(feature = "enterprise")]
mod recovery;
// SPDX-SnippetEnd

trait TaskStore: Sync + Send {
    fn assigned_task(&self, task_id: u64)
    -> impl Future<Output = trc::Result<Option<Task>>> + Send;

    fn task_ids(&self, max_results: usize) -> impl Future<Output = trc::Result<Vec<Id>>> + Send;

    fn managed_domain_task(
        &self,
        task: &Task,
    ) -> impl Future<Output = trc::Result<Option<&'static str>>> + Send;
}

trait ClientTask {
    fn is_client_task(&self) -> bool;
}

#[derive(Default)]
struct TaskChanges {
    batch: BatchBuilder,
    locks: Vec<TaskLock>,
    has_recovered_account: bool,
}

impl RegistrySetResponse<'_> {
    pub(crate) async fn tasks(mut self) -> trc::Result<Self> {
        let mut changes = TaskChanges::default();
        let mut result = self.apply_task_changes(&mut changes).await;
        if (result.is_ok() || changes.has_recovered_account) && !changes.batch.is_empty() {
            let committed = self
                .server
                .commit_batch(changes.batch)
                .await
                .caused_by(trc::location!());
            result = result.and(committed.map(|_| ()));
        }
        for lock in changes.locks {
            self.server.unlock_task(lock).await;
        }
        result.map(|_| self)
    }

    async fn apply_task_changes(&mut self, changes: &mut TaskChanges) -> trc::Result<()> {
        for (client_id, value) in mem::take(&mut self.create) {
            let result = self.create_task(changes, value).await;
            if let Some((client_id, task_id)) = self.response.record_create(client_id, result)? {
                self.response.created(client_id, task_id);
            }
        }
        for (id, value) in mem::take(&mut self.update) {
            let result = self.update_task(changes, id.id(), value).await;
            self.response.record_update(id, result.map(|_| None))?;
        }
        for id in mem::take(&mut self.destroy) {
            let result = self.destroy_task(changes, id.id()).await;
            self.response.record_destroy(id, result)?;
        }
        Ok(())
    }

    async fn create_task(
        &self,
        changes: &mut TaskChanges,
        value: JmapValue<'_>,
    ) -> Result<u64, SetFailure<Property>> {
        let mut task = Task::default();
        task.set_from(value, PatchOptions::default().with_can_set_account(true))?;
        task.check()?;
        self.assert_task_permission(&task, "create")?;
        if !task.object_type().is_client_task() {
            return Err(SetError::forbidden()
                .with_description(format!(
                    "{} is an internal task type that cannot be created by clients",
                    task.object_type().as_str()
                ))
                .into());
        }

        let mut index = IndexBuilder::default();
        task.index(&mut index);
        for key in index.keys {
            if let IndexKey::ForeignKey { object_id, .. } = key
                && !self
                    .server
                    .store()
                    .key_exists(ValueKey::from(ValueClass::Registry(
                        RegistryClass::IndexId {
                            object_id: object_id.object().to_id(),
                            item_id: object_id.id().id(),
                        },
                    )))
                    .await
                    .caused_by(trc::location!())?
            {
                return Err(SetError::new(SetErrorType::InvalidForeignKey)
                    .with_object_id(object_id)
                    .into());
            }
        }

        let batch = &mut changes.batch;
        let task_id = match TaskId::singleton_of(&task) {
            Some(task_id) => {
                schedule_replacing(self.server, batch, task).await?;
                task_id
            }
            None => {
                let task_id = self.server.registry().assign_id();
                batch.schedule_task_with_id(task_id, task);
                task_id
            }
        };
        batch.commit_point();
        Ok(task_id)
    }

    async fn update_task(
        &self,
        changes: &mut TaskChanges,
        task_id: u64,
        value: JmapValue<'_>,
    ) -> Result<(), SetFailure<Property>> {
        let mut task = self
            .server
            .assigned_task(task_id)
            .await?
            .ok_or_else(SetError::not_found)?;
        self.assert_task_permission(&task, "update")?;
        changes
            .locks
            .push(self.server.lock_task(task_id).await.ok_or_else(|| {
                SetError::forbidden()
                    .with_description("Task is currently being processed and cannot be updated")
            })?);

        let old_due = task.due_timestamp();
        let old_status = task.status().clone();
        task.update_from(value, PatchOptions::default().with_can_set_account(true))?;
        if task.status() != &old_status {
            let id = TaskId::Assigned(task_id);
            let typ = task.object_type();
            changes
                .batch
                .clear(ValueClass::TaskQueue(TaskQueueClass::Due {
                    id,
                    typ,
                    due: old_due,
                }))
                .set_task_due_marked(
                    id,
                    typ,
                    task.due_timestamp(),
                    TaskQueueClass::due_marker(task.status()),
                )
                .set(
                    ValueClass::TaskQueue(TaskQueueClass::Task { id }),
                    task.to_pickled_vec(),
                )
                .commit_point();
        }
        Ok(())
    }

    async fn destroy_task(
        &self,
        changes: &mut TaskChanges,
        task_id: u64,
    ) -> Result<(), SetFailure<Property>> {
        let task = self
            .server
            .assigned_task(task_id)
            .await?
            .ok_or_else(SetError::not_found)?;
        self.assert_task_permission(&task, "destroy")?;
        if let Some(reason) = self.server.managed_domain_task(&task).await? {
            return Err(SetError::forbidden().with_description(reason).into());
        }

        let id = TaskId::Assigned(task_id);
        let due = task.due_timestamp();
        let typ = task.object_type();
        if let Task::DestroyAccount(task) = task {
            changes
                .locks
                .push(self.server.lock_task(task_id).await.ok_or_else(|| {
                    SetError::forbidden().with_description(
                        "Task is currently being processed and cannot be destroyed",
                    )
                })?);
            self.recover_account(changes, task).await?;
        }

        changes
            .batch
            .clear(ValueClass::TaskQueue(TaskQueueClass::Task { id }))
            .clear(ValueClass::TaskQueue(TaskQueueClass::Due { id, typ, due }))
            .commit_point();
        Ok(())
    }

    fn assert_task_permission(
        &self,
        task: &Task,
        action: &'static str,
    ) -> Result<(), SetError<Property>> {
        if self.access_token.has_permission(task.permission()) {
            Ok(())
        } else {
            Err(SetError::forbidden().with_description(format!(
                "Insufficient permissions to {action} task of type {}",
                task.object_type().as_str()
            )))
        }
    }

    #[cfg(not(feature = "enterprise"))]
    async fn recover_account(
        &self,
        _changes: &mut TaskChanges,
        _task: TaskDestroyAccount,
    ) -> Result<(), SetFailure<Property>> {
        Err(SetError::forbidden()
            .with_description("Account recovery is not supported in this deployment")
            .into())
    }
}

impl RegistryGetResponse<'_> {
    pub(crate) async fn tasks(mut self) -> trc::Result<Self> {
        let ids = if let Some(ids) = self.ids.take() {
            ids
        } else {
            self.server
                .task_ids(self.server.core.jmap.get_max_objects)
                .await?
        };
        let has_due_field = self.wants(Property::Due);

        for id in ids {
            if let Some(task) = self.server.assigned_task(id.id()).await? {
                let due = task.due_timestamp();
                let mut task = task.into_value();
                if has_due_field
                    && due != u64::MAX
                    && let JmapValue::Object(task) = &mut task
                {
                    task.insert_unchecked(
                        Property::Due,
                        UTCDateTime::from_timestamp(due as i64).into_value(),
                    );
                }

                self.insert(id, task);
            } else {
                self.not_found(id);
            }
        }

        Ok(self)
    }
}

impl TaskStore for Server {
    async fn assigned_task(&self, task_id: u64) -> trc::Result<Option<Task>> {
        self.store()
            .get_value::<Task>(ValueKey::from(ValueClass::TaskQueue(
                TaskQueueClass::Task {
                    id: TaskId::Assigned(task_id),
                },
            )))
            .await
            .caused_by(trc::location!())
    }

    async fn task_ids(&self, max_results: usize) -> trc::Result<Vec<Id>> {
        let mut tasks = Vec::with_capacity(8);
        let mut seen = AHashSet::new();

        for typ in (0..TaskType::COUNT as u16).filter_map(TaskType::from_id) {
            if tasks.len() >= max_results {
                break;
            }
            let from_key = ValueKey::from(ValueClass::TaskQueue(TaskQueueClass::Due {
                id: TaskId::Assigned(0),
                typ,
                due: 0,
            }));
            let to_key = ValueKey::from(ValueClass::TaskQueue(TaskQueueClass::Due {
                id: TaskId::Assigned(u64::MAX),
                typ,
                due: u64::MAX,
            }));

            self.store()
                .iterate(
                    IterateParams::new(from_key, to_key)
                        .ascending()
                        .no_values()
                        .limit(max_results - tasks.len()),
                    |key, _| {
                        let id = TaskDue::deserialize(key)?.id;
                        if seen.insert(id) {
                            tasks.push(id.into());
                        }
                        Ok(tasks.len() < max_results)
                    },
                )
                .await
                .caused_by(trc::location!())?;
        }

        Ok(tasks)
    }

    async fn managed_domain_task(&self, task: &Task) -> trc::Result<Option<&'static str>> {
        match task {
            Task::AcmeRenewal(task) => self
                .registry()
                .object::<Domain>(task.domain_id)
                .await
                .caused_by(trc::location!())
                .map(|domain| {
                    domain
                        .is_some_and(|domain| {
                            matches!(
                                domain.certificate_management,
                                CertificateManagement::Automatic(_)
                            )
                        })
                        .then_some(
                            "The domain uses automatic certificate management; switch it to manual certificate management before destroying its ACME renewal task",
                        )
                }),
            Task::DkimManagement(task) => self
                .registry()
                .object::<Domain>(task.domain_id)
                .await
                .caused_by(trc::location!())
                .map(|domain| {
                    domain
                        .is_some_and(|domain| {
                            matches!(domain.dkim_management, DkimManagement::Automatic(_))
                        })
                        .then_some(
                            "The domain uses automatic DKIM management; switch it to manual DKIM management before destroying its DKIM management task",
                        )
                }),
            _ => Ok(None),
        }
    }
}

impl ClientTask for TaskType {
    fn is_client_task(&self) -> bool {
        match self {
            TaskType::AccountMaintenance
            | TaskType::StoreMaintenance
            | TaskType::BlobRecode
            | TaskType::SpamFilterMaintenance
            | TaskType::AcmeRenewal
            | TaskType::DkimManagement
            | TaskType::DnsManagement
            | TaskType::ExternalPublicKeyMaintenance => true,
            // SPDX-SnippetBegin
            // SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
            // SPDX-License-Identifier: LicenseRef-SEL
            #[cfg(feature = "enterprise")]
            TaskType::TenantMaintenance => true,
            // SPDX-SnippetEnd
            TaskType::CalendarAlarmEmail
            | TaskType::CalendarAlarmNotification
            | TaskType::CalendarItipMessage
            | TaskType::MergeThreads
            | TaskType::DmarcReport
            | TaskType::TlsReport
            | TaskType::DmarcReportWindow
            | TaskType::TlsReportWindow
            | TaskType::DestroyAccount
            | TaskType::ShareRevokeCleanup
            | TaskType::BookingMessage
            | TaskType::BookingTimeout
            | TaskType::PollMessage => false,
            // SPDX-SnippetBegin
            // SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
            // SPDX-License-Identifier: LicenseRef-SEL
            #[cfg(feature = "enterprise")]
            TaskType::RestoreArchivedItem => false,
            // SPDX-SnippetEnd
        }
    }
}
