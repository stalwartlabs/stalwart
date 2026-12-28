/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{
    api::set::{RecordOutcome, SetFailure},
    registry::{
        error::IntoSetError,
        mapping::RegistrySetResponse,
        patch::{CheckObject, PatchObject, PatchOptions},
    },
};
#[cfg(target_os = "linux")]
use common::manager::systemd::ServiceState;
use common::{
    Server,
    cache::reload::ReloadResult,
    ipc::{BroadcastEvent, QueueEvent, RegistryChange},
};
use jmap_proto::error::set::SetError;
use jmap_tools::{Key, Map, Value};
use registry::{
    jmap::{IntoValue, JmapValue, RegistryValue},
    schema::{
        prelude::{ObjectType, Property},
        structs::{Action, ReloadSettingsResult},
    },
    types::{EnumImpl, map},
};
use std::mem;
use store::{registry::bootstrap::Bootstrap, write::now};
use types::id::Id;

mod classify;
mod dmarc;
mod session;

trait Diagnose: Sized + IntoValue {
    const REQUEST_FIELDS: &[Property];

    fn diagnose(self, server: &Server) -> impl Future<Output = Option<Self>> + Send;

    fn parse_error() -> SetError<Property>;
}

trait ActionServer: Sync + Send {
    fn reload_objects(
        &self,
        object: ObjectType,
    ) -> impl Future<Output = Result<ReloadResult, SetFailure<Property>>> + Send;

    fn update_applications(&self) -> impl Future<Output = Result<(), SetFailure<Property>>> + Send;

    fn set_mta_queue_running(&self, is_running: bool) -> impl Future<Output = ()> + Send;
}

trait ActionResult: IntoValue {
    fn into_action_result(self, omitted: &[Property]) -> JmapValue<'static>;
}

impl RegistrySetResponse<'_> {
    pub(crate) async fn actions(mut self) -> trc::Result<Self> {
        self.fail_all_update("Actions cannot be updated");
        self.fail_all_destroy("Actions cannot be destroyed");

        for (client_id, value) in mem::take(&mut self.create) {
            let result = self.perform_action(value).await;
            if let Some((client_id, result)) = self.response.record_create(client_id, result)? {
                self.response.created.insert(client_id, result);
            }
        }

        Ok(self)
    }

    async fn perform_action(
        &self,
        value: JmapValue<'_>,
    ) -> Result<JmapValue<'static>, SetFailure<Property>> {
        let mut action = Action::default();
        action.set_from(value, PatchOptions::default())?;
        action.check()?;
        if !self.access_token.has_permission(action.permission()) {
            return Err(SetError::forbidden()
                .with_description(format!(
                    "Insufficient permissions to perform action of type {}",
                    action.object_type().as_str()
                ))
                .into());
        }

        match action {
            Action::ReloadSettings(_) => {
                let warnings = self
                    .server
                    .reload_objects(ObjectType::DataStore)
                    .await?
                    .warnings
                    .into_iter()
                    .map(|warning| {
                        format!(
                            "{}: {}",
                            warning.object_id.object().as_str(),
                            warning.message
                        )
                    })
                    .collect();
                return Ok(ReloadSettingsResult {
                    warnings: map::Map::new(warnings),
                }
                .into_action_result(&[]));
            }
            Action::ReloadTlsCertificates => {
                self.server.reload_objects(ObjectType::Certificate).await?;
            }
            Action::ReloadLookupStores => {
                self.server.reload_objects(ObjectType::StoreLookup).await?;
            }
            Action::ReloadBlockedIps => {
                self.server.reload_objects(ObjectType::BlockedIp).await?;
            }
            Action::InvalidateCaches => {
                self.server.invalidate_all_local_caches();
                self.server
                    .cluster_broadcast(BroadcastEvent::CacheInvalidateAll)
                    .await;
            }
            Action::InvalidateNegativeCaches => {
                self.server.invalidate_all_local_negative_caches();
                self.server
                    .cluster_broadcast(BroadcastEvent::CacheInvalidateNegative)
                    .await;
            }
            Action::PauseMtaQueue => self.server.set_mta_queue_running(false).await,
            Action::ResumeMtaQueue => self.server.set_mta_queue_running(true).await,
            Action::TroubleshootDmarc(request) => return self.diagnosis(request).await,
            Action::ClassifySpam(request) => return self.diagnosis(request).await,
            Action::UpdateApps => self.server.update_applications().await?,
        }

        Ok(Value::Object(Map::from(vec![(
            Key::Property(Property::Id),
            Value::Element(RegistryValue::Id(Id::from(now()))),
        )])))
    }

    async fn diagnosis<T: Diagnose>(
        &self,
        request: T,
    ) -> Result<JmapValue<'static>, SetFailure<Property>> {
        request
            .diagnose(self.server)
            .await
            .map(|result| result.into_action_result(T::REQUEST_FIELDS))
            .ok_or_else(|| T::parse_error().into())
    }
}

impl ActionServer for Server {
    async fn reload_objects(
        &self,
        object: ObjectType,
    ) -> Result<ReloadResult, SetFailure<Property>> {
        #[cfg(target_os = "linux")]
        ServiceState::Reloading.notify();
        let result = self.reload_registry(RegistryChange::Reload(object)).await;
        #[cfg(target_os = "linux")]
        ServiceState::Ready.notify();
        let mut result = result?;
        result.log();

        if let Some(err) = mem::take(&mut result.errors).into_iter().next() {
            return Err(err.into_set_error().into());
        }
        self.cluster_broadcast(BroadcastEvent::RegistryChange(RegistryChange::Reload(
            object,
        )))
        .await;
        Ok(result)
    }

    async fn update_applications(&self) -> Result<(), SetFailure<Property>> {
        let mut bp = Bootstrap::new_uninitialized(self.registry().clone());
        let applications = &self.inner.data.applications;
        applications.reload(&mut bp).await;
        if let Some(err) = bp.errors.into_iter().next() {
            return Err(err.into_set_error().into());
        }
        applications.unpack_all(self, true).await;
        self.cluster_broadcast(BroadcastEvent::RegistryChange(RegistryChange::Reload(
            ObjectType::Application,
        )))
        .await;
        Ok(())
    }

    async fn set_mta_queue_running(&self, is_running: bool) {
        let _ = self
            .inner
            .ipc
            .queue_tx
            .send(QueueEvent::Paused(!is_running))
            .await;
        self.cluster_broadcast(BroadcastEvent::MtaQueueStatus { is_running })
            .await;
    }
}

impl<T: IntoValue> ActionResult for T {
    fn into_action_result(self, omitted: &[Property]) -> JmapValue<'static> {
        let mut result = self.into_value();
        if let Value::Object(object) = &mut result {
            let fields = object.as_mut_vec();
            fields.retain(
                |(key, _)| !matches!(key, Key::Property(property) if omitted.contains(property)),
            );
            fields.push((
                Key::Property(Property::Id),
                Value::Element(RegistryValue::Id(Id::from(now()))),
            ));
        }
        result
    }
}
