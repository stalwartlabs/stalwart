/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::{StoredIdentities, get::IdentityGet};
use crate::{
    api::set::{PatchObject, PatchTarget, PendingCreates, RecordOutcome, SetFailure},
    changes::state::StateManager,
};
use common::{Server, auth::AccountInfo, storage::index::ObjectIndexBuilder};
use email::identity::Identity;
use jmap_proto::{
    error::set::{SetError, SetErrorType},
    method::set::{SetRequest, SetResponse},
    object::identity::{self, IdentityProperty, IdentityValue},
    types::state::State,
};
use jmap_tools::{Key, Value};
use registry::schema::enums::StorageQuota;
use std::future::Future;
use store::{
    ValueKey,
    write::{Archive, ArchiveBytes, BatchBuilder, Slot},
};
use trc::AddContext;
use types::{
    collection::{Collection, SyncCollection},
    id::Id,
};

mod patch;

type IdentityFailure = SetFailure<IdentityProperty>;
type CreatedValue = Value<'static, IdentityProperty, IdentityValue>;

const DEFAULTED: [IdentityProperty; 5] = [
    IdentityProperty::Name,
    IdentityProperty::ReplyTo,
    IdentityProperty::Bcc,
    IdentityProperty::TextSignature,
    IdentityProperty::HtmlSignature,
];

#[derive(Clone, Copy)]
struct Omitted([bool; DEFAULTED.len()]);

impl Omitted {
    fn from_create(object: &Value<'_, IdentityProperty, IdentityValue>) -> Self {
        Omitted(
            DEFAULTED.map(|property| object.as_object_and_get(&Key::Property(property)).is_none()),
        )
    }

    fn server_set(self) -> impl Iterator<Item = (IdentityProperty, CreatedValue)> {
        [
            (IdentityProperty::Name, Value::Str("".into())),
            (IdentityProperty::ReplyTo, Value::Null),
            (IdentityProperty::Bcc, Value::Null),
            (IdentityProperty::TextSignature, Value::Str("".into())),
            (IdentityProperty::HtmlSignature, Value::Str("".into())),
        ]
        .into_iter()
        .zip(self.0)
        .filter_map(|(entry, is_omitted)| is_omitted.then_some(entry))
        .chain([(IdentityProperty::MayDelete, Value::Bool(true))])
    }
}

struct IdentityWriter<'x> {
    server: &'x Server,
    account_id: u32,
    account: AccountInfo,
    identities: StoredIdentities,
    max_signature_size: usize,
    batch: BatchBuilder,
}

pub trait IdentitySet: Sync + Send {
    fn identity_set(
        &self,
        request: SetRequest<'_, identity::Identity>,
    ) -> impl Future<Output = trc::Result<SetResponse<identity::Identity>>> + Send;
}

impl IdentitySet for Server {
    async fn identity_set(
        &self,
        mut request: SetRequest<'_, identity::Identity>,
    ) -> trc::Result<SetResponse<identity::Identity>> {
        let account_id = request.account_id.document_id();
        let mut response = SetResponse::from_request(&request, self.core.jmap.set_max_objects)?
            .with_state(
                self.assert_state(account_id, SyncCollection::Identity, &request.if_in_state)
                    .await?,
            );
        let will_destroy = response.collect_will_destroy(request.unwrap_destroy());
        let mut writer = IdentityWriter {
            server: self,
            account_id,
            identities: if request.has_creates() || !will_destroy.is_empty() {
                self.identities(account_id).await?
            } else {
                StoredIdentities::default()
            },
            account: self
                .account_info(account_id)
                .await
                .caused_by(trc::location!())?,
            max_signature_size: self.core.jmap.identity_max_signature_size,
            batch: BatchBuilder::new(),
        };
        let mut created = PendingCreates::new();

        for (id, object) in request.unwrap_create() {
            let result = writer.create(object, created.len(), &response).await;
            if let Some((id, (slot, omitted))) = response.record_create(id, result)? {
                created.push(id, slot, omitted);
            }
        }

        for (id, object) in request.unwrap_update() {
            if let Some(id) = response.accept_update(id, &will_destroy) {
                let result = writer.update(id, object, &response).await.map(|()| None);
                response.record_update(id, result)?;
            }
        }

        for id in will_destroy {
            let result = writer.destroy(id);
            response.record_destroy(id, result)?;
        }

        if !writer.batch.is_empty() {
            let assigned_ids = self
                .commit_batch(writer.batch)
                .await
                .caused_by(trc::location!())?;

            response.new_state =
                State::Exact(assigned_ids.last_change_id(account_id, SyncCollection::Identity))
                    .into();
            for create in created {
                response.created_with_properties(
                    create.id,
                    assigned_ids.slot(create.slot),
                    create.values.server_set(),
                );
            }
        }

        Ok(response)
    }
}

impl IdentityWriter<'_> {
    async fn create(
        &mut self,
        object: Value<'_, IdentityProperty, IdentityValue>,
        num_created: usize,
        response: &SetResponse<identity::Identity>,
    ) -> Result<(Slot, Omitted), IdentityFailure> {
        let omitted = Omitted::from_create(&object);
        let mut identity = Identity::default();
        identity.apply_patch(
            PatchTarget::Create,
            object,
            response,
            self.max_signature_size,
        )?;

        if identity.email.is_empty() {
            return Err(SetError::invalid_property(
                IdentityProperty::Email,
                "Missing e-mail address.",
            )
            .into());
        }
        if !self.is_own_address(&identity.email).await? {
            return Err(SetError::invalid_property(
                IdentityProperty::Email,
                "E-mail address not configured for this account.",
            )
            .into());
        }
        if self.identities.len() + num_created
            >= self.server.object_quota(
                self.account.object_quotas(),
                StorageQuota::MaxEmailIdentities,
            ) as usize
        {
            return Err(SetError::new(SetErrorType::OverQuota)
                .with_description(concat!(
                    "There are too many identities, ",
                    "please delete some before adding a new one."
                ))
                .into());
        }

        let slot = self
            .batch
            .reserve_document_id(self.account_id, Collection::Identity);
        self.batch
            .with_account_id(self.account_id)
            .with_collection(Collection::Identity)
            .create_document(slot)
            .custom(ObjectIndexBuilder::<(), _>::new().with_changes(identity))
            .caused_by(trc::location!())?
            .commit_point();
        Ok((slot, omitted))
    }

    async fn update(
        &mut self,
        id: Id,
        object: Value<'_, IdentityProperty, IdentityValue>,
        response: &SetResponse<identity::Identity>,
    ) -> Result<(), IdentityFailure> {
        let document_id = id.document_id();
        let archive = self
            .server
            .store()
            .get_value::<Archive<ArchiveBytes>>(ValueKey::archive(
                self.account_id,
                Collection::Identity,
                document_id,
            ))
            .await?
            .ok_or_else(SetError::not_found)?;
        let current = archive
            .to_unarchived::<Identity>()
            .caused_by(trc::location!())?;
        let mut identity = current
            .deserialize::<Identity>()
            .caused_by(trc::location!())?;
        identity.apply_patch(
            PatchTarget::Update(id),
            object,
            response,
            self.max_signature_size,
        )?;

        self.batch
            .with_account_id(self.account_id)
            .with_collection(Collection::Identity)
            .with_document(document_id)
            .custom(
                ObjectIndexBuilder::new()
                    .with_current(current)
                    .with_changes(identity),
            )
            .caused_by(trc::location!())?
            .commit_point();
        Ok(())
    }

    fn destroy(&mut self, id: Id) -> Result<(), IdentityFailure> {
        let document_id = id.document_id();
        let current = self
            .identities
            .get(document_id)
            .ok_or_else(SetError::not_found)?
            .to_unarchived::<Identity>()
            .caused_by(trc::location!())?;

        self.batch
            .with_account_id(self.account_id)
            .with_collection(Collection::Identity)
            .with_document(document_id)
            .custom(ObjectIndexBuilder::<_, ()>::new().with_current(current))
            .caused_by(trc::location!())?
            .commit_point();
        Ok(())
    }

    async fn is_own_address(&self, address: &str) -> trc::Result<bool> {
        let is_own = |address: &str| self.account.addresses().iter().any(|own| own == address);

        Ok(is_own(address)
            || self
                .server
                .sub_address_base(address, 0)
                .await
                .caused_by(trc::location!())?
                .is_some_and(|base| is_own(&base)))
    }
}
