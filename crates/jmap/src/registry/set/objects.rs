/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::effects::WriteEffects;
use crate::{
    api::set::{RecordOutcome, SetFailure},
    registry::{
        error::{IntoSetError, IntoWritten},
        mapping::{
            ObjectResponse, RegistrySetResponse, calendar_link::CalendarLinkUrl,
            principal::AccountManagement,
        },
        prepare::{PrepareContext, PrepareTarget},
    },
};
use common::{
    Server, expr::if_block::BootstrapExprExt, manager::application::WebApplicationManager,
};
use jmap_proto::{error::set::SetError, references::resolve::ResolveCreatedReference};
use jmap_tools::{JsonPointer, Key};
use registry::{
    jmap::{JmapValue, JsonPointerPatch, MaybeUnpatched},
    schema::{
        enums::Permission,
        prelude::{OBJ_FILTER_ACCOUNT, OBJ_SINGLETON, Object, ObjectInner, ObjectType, Property},
        structs::Task,
    },
    types::id::ObjectId,
};
use scheduling::{
    publish::{keep_last_use, link_after_use},
    registry::{
        SharedAccess, SharedAccessCache, after_create, after_destroy, after_update,
        is_scheduling_object, prepare_destroy, prepare_object, reminded_count,
    },
};
use services::task_manager::{
    reconcile::schedule_replacing, tasks::rebuild_shares::RevokeAccountGrants,
};
use std::mem;
use store::{
    registry::{bootstrap::Bootstrap, write::RegistryWrite},
    write::BatchBuilder,
};
use trc::AddContext;
use types::id::Id;
use utils::{map::vec_map::VecMap, outbound::OutboundPolicy};
// SPDX-SnippetBegin
// SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
// SPDX-License-Identifier: LicenseRef-SEL
#[cfg(feature = "enterprise")]
use crate::registry::mapping::principal::{TenantObject, TenantQuota};
#[cfg(feature = "enterprise")]
use jmap_proto::error::set::SetErrorType;
// SPDX-SnippetEnd

type ObjectFailure = SetFailure<Property>;
type Unpatched<'x> = VecMap<Property, JmapValue<'x>>;

const ACCOUNT_ORPHAN_TYPES: &[ObjectType] = &[
    ObjectType::PublicKey,
    ObjectType::MaskedEmail,
    ObjectType::OAuthGrant,
    ObjectType::BookingProfile,
    ObjectType::BookingPage,
    ObjectType::Booking,
    ObjectType::Poll,
    ObjectType::PollResponse,
    ObjectType::CalendarLink,
];

struct ObjectWriter<'x> {
    set: RegistrySetResponse<'x>,
    access: SharedAccessCache<'x>,
    effects: WriteEffects,
    is_singleton: bool,
    has_account_id: bool,
    can_set_account: bool,
    // SPDX-SnippetBegin
    // SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
    // SPDX-License-Identifier: LicenseRef-SEL
    #[cfg(feature = "enterprise")]
    can_set_tenant: bool,
    // SPDX-SnippetEnd
}

struct PreparedObject {
    response: ObjectResponse,
    tasks: Vec<Task>,
}

impl<'x> RegistrySetResponse<'x> {
    pub async fn set_objects(self) -> trc::Result<Self> {
        let mut writer = ObjectWriter::new(self);
        let result = writer.apply().await;
        let ObjectWriter { set, effects, .. } = writer;
        let finished = effects.finish(set.server, set.access_token).await;
        if let Err(err) = result {
            if let Err(err) = finished {
                trc::error!(err.caused_by(trc::location!()));
            }
            return Err(err);
        }
        finished?;

        Ok(set)
    }
}

impl<'x> ObjectWriter<'x> {
    fn new(set: RegistrySetResponse<'x>) -> Self {
        let object_flags = set.object_type.flags();
        ObjectWriter {
            access: SharedAccessCache::new(set.access_token),
            effects: WriteEffects::default(),
            is_singleton: (object_flags & OBJ_SINGLETON) != 0,
            has_account_id: (object_flags & OBJ_FILTER_ACCOUNT) != 0,
            can_set_account: set.access_token.has_permission(Permission::Impersonate),
            // SPDX-SnippetBegin
            // SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
            // SPDX-License-Identifier: LicenseRef-SEL
            #[cfg(feature = "enterprise")]
            can_set_tenant: set.access_token.tenant_id().is_none(),
            // SPDX-SnippetEnd
            set,
        }
    }

    async fn apply(&mut self) -> trc::Result<()> {
        for (client_id, value) in mem::take(&mut self.set.create) {
            let result = self.create(&client_id, value).await;
            if let Some((client_id, created)) =
                self.set.response.record_create(client_id, result)?
            {
                self.set.response.created.insert(client_id, created);
            }
        }
        for (id, value) in mem::take(&mut self.set.update) {
            let result = self.update(id, value).await;
            self.set.response.record_update(id, result)?;
        }
        for id in mem::take(&mut self.set.destroy) {
            let result = self.destroy(id).await;
            self.set.response.record_destroy(id, result)?;
        }
        Ok(())
    }

    async fn create(
        &mut self,
        client_id: &str,
        mut value: JmapValue<'x>,
    ) -> Result<JmapValue<'static>, ObjectFailure> {
        let current = if self.is_singleton {
            self.stored(Id::singleton()).await?
        } else {
            None
        };
        self.set
            .response
            .resolve_self_references(&mut value, 0, true)?;
        let sent = value
            .as_object()
            .into_iter()
            .flat_map(|object| object.keys())
            .filter_map(|key| key.as_property().copied())
            .collect::<Vec<_>>();
        let mut object = Object::from(self.set.object_type);
        let unpatched = self.replace(&mut object, value)?;
        let PreparedObject { response, tasks } = self
            .prepare(
                &mut object,
                current.as_ref().map(|current| &current.inner),
                PrepareTarget::Create(client_id),
                unpatched,
            )
            .await?;

        let write = match &current {
            Some(current) if current.inner == object.inner => {
                return Ok(self
                    .set
                    .created_value(Id::singleton(), object, &sent, response.object));
            }
            Some(current) => RegistryWrite::update(Id::singleton(), &object, current),
            None => RegistryWrite::Insert {
                object: &object,
                id: response.id,
            },
        };
        let server = self.set.server;
        let id = server.registry().write(write).await?.into_written()?;
        self.effects.invalidations.process_create(&object);
        if is_scheduling_object(&object.inner) {
            after_create(server, id, &object.inner).await;
        }
        self.effects.reconcile_delegates(id, &object.inner);
        self.schedule(tasks, id).await?;

        Ok(self.set.created_value(id, object, &sent, response.object))
    }

    async fn update(
        &mut self,
        id: Id,
        mut value: JmapValue<'x>,
    ) -> Result<Option<JmapValue<'static>>, ObjectFailure> {
        let current = match self.stored(id).await? {
            Some(current)
                if self
                    .can_access(&current.inner, SharedAccess::HostReply)
                    .await? =>
            {
                current
            }
            None if self.is_singleton => Object::from(self.set.object_type),
            _ => return Err(SetError::not_found().into()),
        };
        self.set
            .response
            .resolve_self_references(&mut value, 0, true)?;
        let Some(patch) = value.as_object() else {
            return Err(SetError::invalid_properties()
                .with_description("Expected a patch object.")
                .into());
        };
        let mut object = current.clone();
        let is_other_variant = patch
            .get(&Key::Property(Property::Type))
            .and_then(|variant| variant.as_str())
            .is_some_and(|variant| {
                object
                    .object_variant()
                    .is_some_and(|current| current != variant)
            });
        let unpatched = if is_other_variant {
            self.replace(&mut object, value)?
        } else {
            self.patch(&mut object, value)?
        };
        let PreparedObject { response, tasks } = self
            .prepare(
                &mut object,
                Some(&current.inner),
                PrepareTarget::Update(id),
                unpatched,
            )
            .await?;
        if current.inner == object.inner {
            return Ok(None);
        }

        self.write_update(id, &current, &mut object).await?;
        self.updated(id, &current, &object).await;
        self.schedule(tasks, id).await?;

        Ok((!response.object.is_empty()).then_some(JmapValue::Object(response.object)))
    }

    async fn write_update(
        &self,
        id: Id,
        current: &Object,
        object: &mut Object,
    ) -> Result<(), ObjectFailure> {
        let server = self.set.server;
        let registry = server.registry();
        if self.is_singleton && current.revision == 0 {
            registry
                .write(RegistryWrite::insert(object))
                .await?
                .into_written()?;
            return Ok(());
        }
        let result = match registry
            .write(RegistryWrite::update(id, object, current))
            .await
        {
            Err(err) if err.is_assertion_failure() => {
                let Some(current) = link_after_use(server, id, &current.inner).await? else {
                    return Err(err.into());
                };
                keep_last_use(&mut object.inner, &current.inner);
                registry
                    .write(RegistryWrite::update(id, object, &current))
                    .await?
            }
            result => result?,
        };
        result.into_written()?;
        Ok(())
    }

    async fn updated(&mut self, id: Id, old: &Object, new: &Object) {
        let server = self.set.server;
        self.effects.invalidations.process_update(id, old, new);
        if is_scheduling_object(&new.inner) {
            after_update(server, id, &old.inner, &new.inner).await;
        }
        self.effects.reconcile_delegates(id, &new.inner);
        match (&old.inner, &new.inner) {
            (ObjectInner::SystemSettings(old), ObjectInner::SystemSettings(new)) => {
                self.effects.republish_mx |= old.mail_exchangers != new.mail_exchangers;
            }
            (ObjectInner::Application(old), ObjectInner::Application(new))
                if old.resource_url != new.resource_url =>
            {
                server.delete_application_bundle(id).await;
            }
            _ => {}
        }
    }

    async fn destroy(&mut self, id: Id) -> Result<(), ObjectFailure> {
        let server = self.set.server;
        let current = match self.stored(id).await? {
            Some(current)
                if self
                    .can_access(&current.inner, SharedAccess::Destroy)
                    .await? =>
            {
                current
            }
            _ => return Err(SetError::not_found().into()),
        };
        if let ObjectInner::Account(account) = &current.inner {
            server
                .validate_account_access(self.set.access_token, account)
                .await?;
        }
        let is_scheduling = is_scheduling_object(&current.inner);
        if is_scheduling {
            prepare_destroy(server, id, &current.inner).await??;
        }

        let object_id = ObjectId::new(self.set.object_type, id);
        let allowed_orphan_types = match self.set.object_type {
            ObjectType::Account => ACCOUNT_ORPHAN_TYPES,
            ObjectType::Poll => &[ObjectType::PollResponse],
            _ => &[],
        };
        let registry = server.registry();
        let result = match registry
            .write(RegistryWrite::Delete {
                object_id,
                object: Some(&current),
                allowed_orphan_types,
            })
            .await
        {
            Err(err) if err.is_assertion_failure() => {
                let Some(current) = link_after_use(server, id, &current.inner).await? else {
                    return Err(err.into());
                };
                registry
                    .write(RegistryWrite::Delete {
                        object_id,
                        object: Some(&current),
                        allowed_orphan_types,
                    })
                    .await?
            }
            result => result?,
        };
        result.into_written()?;

        self.effects.invalidations.process_delete(id, &current);
        match &current.inner {
            ObjectInner::Account(account) => {
                let revoked = server
                    .revoke_account_grants(id.document_id())
                    .await
                    .caused_by(trc::location!());
                for &sharee_id in revoked.iter().flatten() {
                    server
                        .invalidate_grantee(&mut self.effects.invalidations, sharee_id)
                        .await;
                }
                server.schedule_account_destruction(id, account).await?;
                revoked?;
            }
            ObjectInner::Application(_) => server.delete_application_bundle(id).await,
            _ => {}
        }
        if is_scheduling {
            after_destroy(server, id, &current.inner).await;
        }
        Ok(())
    }

    async fn stored(&self, id: Id) -> trc::Result<Option<Object>> {
        self.set
            .server
            .registry()
            .get(ObjectId::new(self.set.object_type, id))
            .await
            .caused_by(trc::location!())
    }

    async fn can_access(
        &mut self,
        object: &ObjectInner,
        required: SharedAccess,
    ) -> trc::Result<bool> {
        // SPDX-SnippetBegin
        // SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
        // SPDX-License-Identifier: LicenseRef-SEL
        #[cfg(feature = "enterprise")]
        if self.set.is_tenant_filtered
            && self.set.access_token.tenant_id().map(Id::from) != object.member_tenant_id()
        {
            return Ok(false);
        }
        // SPDX-SnippetEnd
        if !self.set.is_account_filtered {
            return Ok(true);
        }
        let account_id = self.set.account_id;
        if object.account_id() == Some(Id::from(account_id))
            && self.set.access_token.is_member(account_id)
        {
            return Ok(true);
        }
        Ok(is_scheduling_object(object)
            && self.access.shared_access(self.set.server, object).await? >= required)
    }

    fn replace(
        &self,
        object: &mut Object,
        value: JmapValue<'x>,
    ) -> Result<Unpatched<'x>, ObjectFailure> {
        let mut unpatched = VecMap::new();
        self.patch_value(
            object,
            JsonPointerPatch::new(&JsonPointer::new(vec![])).with_create(true),
            value,
            &mut unpatched,
        )?;

        // SPDX-SnippetBegin
        // SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
        // SPDX-License-Identifier: LicenseRef-SEL
        #[cfg(feature = "enterprise")]
        if self.set.is_tenant_filtered
            && let Some(tenant_id) = self.set.access_token.tenant_id()
        {
            object.inner.set_member_tenant_id(tenant_id.into());
        }
        // SPDX-SnippetEnd
        if self.has_account_id {
            object.inner.set_account_id(self.set.account_id.into());
        }
        Ok(unpatched)
    }

    fn patch(
        &self,
        object: &mut Object,
        value: JmapValue<'x>,
    ) -> Result<Unpatched<'x>, ObjectFailure> {
        let mut unpatched = VecMap::new();
        for (key, value) in value.into_expanded_object() {
            if matches!(key, Key::Property(Property::Type)) {
                continue;
            }
            self.patch_value(
                object,
                JsonPointerPatch::new(&JsonPointer::from(key)).with_create(false),
                value,
                &mut unpatched,
            )?;
        }
        Ok(unpatched)
    }

    fn patch_value(
        &self,
        object: &mut Object,
        patch: JsonPointerPatch<'_>,
        value: JmapValue<'x>,
        unpatched: &mut Unpatched<'x>,
    ) -> Result<(), ObjectFailure> {
        // SPDX-SnippetBegin
        // SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
        // SPDX-License-Identifier: LicenseRef-SEL
        #[cfg(feature = "enterprise")]
        let patch = patch.with_can_set_tenant(self.can_set_tenant);
        // SPDX-SnippetEnd
        match object
            .patch(patch.with_can_set_account(self.can_set_account), value)
            .map_err(SetError::from)?
        {
            MaybeUnpatched::Patched => {}
            MaybeUnpatched::Unpatched { property, value } => unpatched.append(property, value),
            MaybeUnpatched::UnpatchedMany { properties } => unpatched.extend(properties),
        }
        Ok(())
    }

    async fn prepare(
        &mut self,
        object: &mut Object,
        old: Option<&ObjectInner>,
        target: PrepareTarget<'_>,
        unpatched: Unpatched<'_>,
    ) -> Result<PreparedObject, ObjectFailure> {
        let server = self.set.server;
        // SPDX-SnippetBegin
        // SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
        // SPDX-License-Identifier: LicenseRef-SEL
        #[cfg(feature = "enterprise")]
        let outbound_policy = self.check_tenant(object, old).await?;
        // SPDX-SnippetEnd
        #[cfg(not(feature = "enterprise"))]
        let outbound_policy = OutboundPolicy::Trusted;

        let mut cx = PrepareContext {
            server,
            access_token: self.set.access_token,
            account_id: self.set.account_id,
            target,
            outbound_policy,
            unpatched,
            tasks: Vec::new(),
        };
        let response = if is_scheduling_object(&object.inner) {
            self.prepare_scheduling(&mut object.inner, old, &mut cx)
                .await?
        } else {
            cx.prepare(&mut object.inner, old).await?
        };
        server.check_expressions(self.set.object_type, &object.inner)?;

        Ok(PreparedObject {
            response,
            tasks: cx.tasks,
        })
    }

    async fn prepare_scheduling(
        &mut self,
        object: &mut ObjectInner,
        old: Option<&ObjectInner>,
        cx: &mut PrepareContext<'_>,
    ) -> Result<ObjectResponse, ObjectFailure> {
        let is_reminding = matches!(&*object, ObjectInner::Poll(poll) if poll.remind);
        prepare_object(
            cx.server,
            cx.access_token,
            &mut self.access,
            cx.account_id,
            object,
            cx.target.id().zip(old),
        )
        .await??;
        if let ObjectInner::CalendarLink(link) = object {
            return link.prepare_url(cx).await;
        }
        let mut response = ObjectResponse::default();
        if is_reminding && let Some(count) = reminded_count(object) {
            response
                .object
                .insert(Property::RemindedCount, JmapValue::Number(count.into()));
        }
        Ok(response)
    }

    // SPDX-SnippetBegin
    // SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
    // SPDX-License-Identifier: LicenseRef-SEL
    #[cfg(feature = "enterprise")]
    async fn check_tenant(
        &self,
        object: &Object,
        old: Option<&ObjectInner>,
    ) -> Result<OutboundPolicy, ObjectFailure> {
        let tenant_id = object.inner.member_tenant_id();
        let outbound_policy = OutboundPolicy::for_tenant(tenant_id);
        if outbound_policy == OutboundPolicy::PublicOnly || object.inner.account_id().is_some() {
            let mut errors = Vec::new();
            object.validate_inline_secrets(&mut errors);
            if !errors.is_empty() {
                return Err(SetError::new(SetErrorType::ValidationFailed)
                    .with_description(concat!(
                        "Objects owned by a tenant or an account cannot read secrets from files ",
                        "or environment variables; provide the secret as a Value"
                    ))
                    .with_validation_errors(errors)
                    .into());
            }
        }
        if let Some(tenant_id) = tenant_id
            && let Some(quota) = object.inner.tenant_quota()
            && old.is_none_or(|old| old.member_tenant_id() != Some(tenant_id))
        {
            self.set
                .server
                .validate_tenant_quota(tenant_id.document_id(), quota)
                .await?;
        }
        Ok(outbound_policy)
    }
    // SPDX-SnippetEnd

    async fn schedule(&self, tasks: Vec<Task>, object_id: Id) -> trc::Result<()> {
        if tasks.is_empty() {
            return Ok(());
        }
        let mut batch = BatchBuilder::new();
        for mut task in tasks {
            match &mut task {
                Task::AcmeRenewal(task) | Task::DkimManagement(task) => task.domain_id = object_id,
                Task::DnsManagement(task) => task.domain_id = object_id,
                _ => {}
            }
            schedule_replacing(self.set.server, &mut batch, task).await?;
        }
        self.set.server.commit_batch(batch).await?;
        Ok(())
    }
}

trait ObjectChecks {
    fn check_expressions(
        &self,
        object_type: ObjectType,
        object: &ObjectInner,
    ) -> Result<(), SetError<Property>>;

    fn delete_application_bundle(&self, id: Id) -> impl Future<Output = ()> + Send;
}

impl ObjectChecks for Server {
    fn check_expressions(
        &self,
        object_type: ObjectType,
        object: &ObjectInner,
    ) -> Result<(), SetError<Property>> {
        let Some(expressions) = object.expression_ctxs() else {
            return Ok(());
        };
        let mut bootstrap = Bootstrap::new_uninitialized(self.registry().clone());
        for expression in expressions {
            bootstrap.compile_expr(ObjectId::new(object_type, 0u64.into()), &expression);
            if let Some(err) = bootstrap.errors.drain(..).next() {
                return Err(err
                    .into_set_error()
                    .with_object_id_opt(None)
                    .with_property(expression.property));
            }
        }
        Ok(())
    }

    async fn delete_application_bundle(&self, id: Id) {
        if let Err(err) = WebApplicationManager::delete_bundle(self, id).await {
            trc::error!(err.details("Failed to delete cached application bundle"));
        }
    }
}
