/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use self::{
    activation::{Activation, ActiveState},
    script::{ParsedScript, ScriptBlob},
};
use crate::{
    api::{
        metadata::{
            MetadataAccess, MetadataPatches, MetadataTarget, MetadataType, MetadataWriter,
            ObjectMetadata,
        },
        set::{CommitOutcome, PendingCreates, RecordOutcome, SetFailure},
    },
    changes::state::StateManager,
};
use common::{
    Server,
    auth::{AccessToken, ChangedBy},
    ipc::CacheInvalidation,
    storage::{index::ObjectIndexBuilder, quota::DiskQuotaBudget},
};
use email::sieve::{
    SieveScript, delete::SieveScriptDelete, ingest::SieveScriptIngest, rules::is_managed_script,
};
use http_proto::HttpSessionData;
use jmap_proto::{
    error::set::{SetError, SetErrorType},
    method::set::{SetRequest, SetResponse},
    object::{
        JmapObject,
        sieve::{Sieve, SieveProperty, SieveValue},
    },
    request::{capability::CapabilityIds, reference::MaybeIdReference},
    types::state::State,
};
use jmap_tools::{Map, Value};
use registry::schema::enums::StorageQuota;
use std::future::Future;
use store::{
    ValueKey,
    ahash::AHashMap,
    roaring::RoaringBitmap,
    write::{Archive, ArchiveBytes, BatchBuilder, Slot},
};
use trc::AddContext;
use types::{
    collection::{Collection, SyncCollection},
    field::SieveField,
    id::Id,
    metadata::MetadataKinds,
};

mod activation;
mod script;

type ScriptFailure = SetFailure<SieveProperty>;

pub trait SieveScriptSet: Sync + Send {
    fn sieve_script_set(
        &self,
        request: SetRequest<'_, Sieve>,
        access_token: &AccessToken,
        session: &HttpSessionData,
        using: CapabilityIds,
    ) -> impl Future<Output = trc::Result<SetResponse<Sieve>>> + Send;
}

struct ScriptWriter<'x> {
    server: &'x Server,
    access_token: &'x AccessToken,
    session_id: u64,
    account_id: u32,
    changed_by: ChangedBy,
    disk_quota: DiskQuotaBudget,
    metadata: MetadataWriter,
    batch: BatchBuilder,
    active_states: Vec<ActiveState>,
    claimed_names: AHashMap<String, Option<u32>>,
}

impl SieveScriptSet for Server {
    async fn sieve_script_set(
        &self,
        mut request: SetRequest<'_, Sieve>,
        access_token: &AccessToken,
        session: &HttpSessionData,
        using: CapabilityIds,
    ) -> trc::Result<SetResponse<Sieve>> {
        let account_id = request.account_id.document_id();
        let object_metadata =
            ObjectMetadata::new(self, access_token, using, MetadataType::SieveScript);
        let sampled = object_metadata.viewer_change_id(self, account_id).await?;
        let script_ids = self
            .document_ids(account_id, Collection::SieveScript, SieveField::Name)
            .await?;
        let account = self.account(account_id).await.caused_by(trc::location!())?;
        let shared_state = self
            .get_state(account_id, SyncCollection::SieveScript)
            .await?;
        let disk_quota = if request.has_creates() || request.has_updates() {
            self.disk_quota_budget(&account)
                .await
                .caused_by(trc::location!())?
        } else {
            DiskQuotaBudget::unlimited()
        };
        let mut response = SetResponse::from_request(&request, self.core.jmap.set_max_objects)?
            .with_state(sampled.assert_state(shared_state, &request.if_in_state)?);
        let max_scripts =
            self.object_quota(account.object_quotas(), StorageQuota::MaxSieveScripts) as u64;
        let mut writer = ScriptWriter {
            server: self,
            access_token,
            session_id: session.session_id,
            account_id,
            changed_by: access_token.changed_by().charged_to(&account),
            disk_quota,
            metadata: MetadataWriter::new(object_metadata, account_id).with_owner(account),
            batch: BatchBuilder::new(),
            active_states: Vec::new(),
            claimed_names: AHashMap::new(),
        };
        writer
            .metadata
            .preload_updates(self, request.update.as_ref(), |_| Some(MetadataKinds::JMAP))
            .await?;
        let will_destroy = response.collect_will_destroy(request.unwrap_destroy());
        let mut activation = Activation::new(&request.arguments, |id| {
            script_ids.contains(id.document_id()) && !will_destroy.contains(id)
        });

        let mut created = PendingCreates::new();
        for (id, object) in request.unwrap_create() {
            let result = if script_ids.len() + (created.len() as u64) < max_scripts {
                writer.create(object, &response).await
            } else {
                Err(SetError::new(SetErrorType::OverQuota)
                    .with_description(concat!(
                        "There are too many sieve scripts, ",
                        "please delete some before adding a new one."
                    ))
                    .into())
            };
            if let Some((id, (slot, blob))) = response.record_create(id, result)? {
                if let Some(MaybeIdReference::Reference(id_ref)) =
                    &request.arguments.on_success_activate_script
                    && id_ref == &id
                {
                    activation.activate(slot);
                }
                created.push(id, slot, blob);
            }
        }

        for (id, object) in request.unwrap_update() {
            if let Some(id) = response.accept_update(id, &will_destroy) {
                let result = writer.update(id, object, &response).await;
                response.record_update(id, result)?;
            }
        }

        let active_id = self.sieve_script_get_active_id(account_id).await?;
        for id in will_destroy {
            let result = writer.destroy(id, &script_ids, active_id).await;
            response.record_destroy(id, result)?;
        }

        let ScriptWriter {
            mut metadata,
            mut batch,
            active_states,
            ..
        } = writer;
        let active_change = if response.has_failures() {
            None
        } else {
            activation
                .with_active_states(&active_states, active_id)
                .write(account_id, active_id, &mut batch)
        };

        if !batch.is_empty() {
            let outcome = CommitOutcome::new(metadata.commit(self, batch).await)
                .caused_by(trc::location!())?;
            let Some(assigned_ids) = created.settle(
                &mut response,
                outcome,
                "Another process modified this script, please try again.",
            ) else {
                return Ok(response);
            };
            if active_change.is_some() {
                self.invalidate_caches(CacheInvalidation::ActiveSieveScript(account_id).into())
                    .await
                    .caused_by(trc::location!())?;
            }

            for create in created {
                let document_id = assigned_ids.slot(create.slot);
                let mut result = Map::with_capacity(3)
                    .with_key_value(SieveProperty::Id, SieveValue::Id(document_id.into()))
                    .with_key_value(
                        SieveProperty::BlobId,
                        SieveValue::BlobId(Box::new(
                            create.values.into_blob_id(account_id, document_id),
                        )),
                    );
                if active_change.is_some_and(|change| change.activates(create.slot)) {
                    result.insert_unchecked(SieveProperty::IsActive, true);
                }
                response.created.insert(create.id, result.into());
            }
            if let Some(change) = active_change {
                change.report(&mut response);
            }

            if let Some(change_id) = assigned_ids.change_id(account_id, SyncCollection::SieveScript)
            {
                response.new_state = object_metadata
                    .viewer_change_id(self, account_id)
                    .await?
                    .state(State::Exact(change_id))
                    .into();
            }
        }

        Ok(response)
    }
}

impl ScriptWriter<'_> {
    async fn create(
        &mut self,
        mut object: Value<'_, SieveProperty, SieveValue>,
        response: &SetResponse<Sieve>,
    ) -> Result<(Slot, ScriptBlob), ScriptFailure> {
        let patches = self
            .metadata
            .extract(MetadataPatches::for_create(), &mut object)?;
        let ParsedScript {
            mut script,
            content,
            is_active,
            name_claim,
        } = self.parse(object, None, response).await?;
        let content = content
            .ok_or_else(|| SetError::invalid_property(SieveProperty::BlobId, "Missing blobId."))?;
        let prepared = self
            .metadata
            .prepare(
                self.server,
                patches,
                MetadataAccess::FULL,
                MetadataTarget::Create,
            )
            .await??;
        let (blob, blob_hold) = self.store_content(&mut script, &content).await?;

        let slot = self
            .batch
            .reserve_document_id(self.account_id, Collection::SieveScript);
        self.metadata
            .write_into(prepared, slot, &mut script, &mut self.batch)
            .caused_by(trc::location!())?;
        self.batch
            .with_account_id(self.account_id)
            .with_collection(Collection::SieveScript)
            .create_document(slot)
            .custom(
                ObjectIndexBuilder::<(), _>::new()
                    .with_changes(script)
                    .with_changed_by(self.changed_by),
            )
            .caused_by(trc::location!())?;
        blob_hold.release(&mut self.batch);
        self.batch.commit_point();
        self.active_states
            .extend(is_active.map(|is_active| ActiveState::new(slot, is_active)));
        self.claimed_names
            .extend(name_claim.map(|name| (name, None)));

        Ok((slot, blob))
    }

    async fn update(
        &mut self,
        id: Id,
        mut object: Value<'_, SieveProperty, SieveValue>,
        response: &SetResponse<Sieve>,
    ) -> Result<Option<Value<'static, SieveProperty, SieveValue>>, ScriptFailure> {
        let patches = self
            .metadata
            .extract(MetadataPatches::for_update(), &mut object)?;
        let document_id = id.document_id();
        let archive = self
            .server
            .store()
            .get_value::<Archive<ArchiveBytes>>(ValueKey::archive(
                self.account_id,
                Collection::SieveScript,
                document_id,
            ))
            .await?
            .ok_or_else(SetError::not_found)?;
        let current = archive
            .to_unarchived::<SieveScript>()
            .caused_by(trc::location!())?;
        let patches = match patches {
            Some(patches)
                if object
                    .as_object()
                    .is_some_and(|object| Sieve::is_empty_update(object, id)) =>
            {
                self.metadata
                    .write_metadata_only::<SieveScript, _>(
                        self.server,
                        patches,
                        MetadataAccess::FULL,
                        &current,
                        document_id,
                        &mut self.batch,
                    )
                    .await??;
                return Ok(None);
            }
            patches => patches,
        };
        if is_managed_script(&current.inner.name) {
            return Err(SetError::forbidden()
                .with_description(concat!(
                    "The 'managed' script cannot be modified, ",
                    "use VacationResponse/set or x:MailRule/set instead."
                ))
                .into());
        }

        let ParsedScript {
            mut script,
            content,
            is_active,
            name_claim,
        } = self.parse(object, Some((id, &current)), response).await?;
        let prepared = self
            .metadata
            .prepare(
                self.server,
                patches,
                MetadataAccess::FULL,
                MetadataTarget::Update { document_id },
            )
            .await??;
        let stored = match &content {
            Some(content) => Some(self.store_content(&mut script, content).await?),
            None => None,
        };

        self.metadata
            .write_into(prepared, document_id, &mut script, &mut self.batch)
            .caused_by(trc::location!())?;
        self.batch
            .with_account_id(self.account_id)
            .with_collection(Collection::SieveScript)
            .with_document(document_id)
            .custom(
                ObjectIndexBuilder::new()
                    .with_changes(script)
                    .with_current(current)
                    .with_changed_by(self.changed_by),
            )
            .caused_by(trc::location!())?;
        let server_set = stored.map(|(blob, blob_hold)| {
            blob_hold.release(&mut self.batch);
            Value::Object(Map::with_capacity(1).with_key_value(
                SieveProperty::BlobId,
                SieveValue::BlobId(Box::new(blob.into_blob_id(self.account_id, document_id))),
            ))
        });
        self.batch.commit_point();
        self.active_states
            .extend(is_active.map(|is_active| ActiveState::new(document_id, is_active)));
        self.claimed_names
            .extend(name_claim.map(|name| (name, Some(document_id))));

        Ok(server_set)
    }

    async fn destroy(
        &mut self,
        id: Id,
        script_ids: &RoaringBitmap,
        active_id: Option<u32>,
    ) -> Result<(), ScriptFailure> {
        let document_id = id.document_id();
        if !script_ids.contains(document_id) {
            return Err(SetError::not_found().into());
        }
        if active_id == Some(document_id) {
            return Err(SetError::new(SetErrorType::SieveIsActive)
                .with_description("Deactivate Sieve script before deletion.")
                .into());
        }
        if self
            .server
            .sieve_script_delete(
                self.account_id,
                document_id,
                self.access_token,
                &mut self.batch,
            )
            .await?
        {
            Ok(())
        } else {
            Err(SetError::not_found().into())
        }
    }
}
