/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use self::patch::AddressBookPatch;
use crate::{
    api::{
        acl::{JmapAcl, JmapRights},
        default_container::DefaultContainer,
        metadata::{
            MetadataAccess, MetadataPatches, MetadataTarget, MetadataType, MetadataWriter,
            ObjectMetadata,
        },
        set::{CommitOutcome, PendingCreates, RecordOutcome, SetFailure},
    },
    changes::state::JmapCacheState,
};
use common::{
    GroupwareResources, Server,
    auth::{AccessToken, ChangedBy},
    sharing::{
        EffectiveAcl,
        grants::{AclGrantLookup, ShareUpdate},
    },
    storage::quota::ObjectQuotaUsage,
};
use groupware::{
    cache::GroupwareCache,
    contact::{AddressBook, AddressBookPreferences},
};
use http_proto::HttpSessionData;
use jmap_proto::{
    error::set::SetError,
    method::set::{SetRequest, SetResponse},
    object::{
        JmapObject,
        addressbook::{self, AddressBookProperty, AddressBookValue},
    },
    request::{capability::CapabilityIds, reference::MaybeIdReference},
    types::state::State,
};
use jmap_tools::{Key, Value};
use rand::{RngExt, distr::Alphanumeric};
use registry::schema::enums::StorageQuota;
use store::{
    ValueKey,
    write::{Archive, ArchiveBytes, BatchBuilder, PendingId, Slot},
};
use trc::AddContext;
use types::{
    acl::{Acl, AclGrant},
    collection::{Collection, SyncCollection},
    id::Id,
};
use utils::map::bitmap::Bitmap;

mod destroy;
mod patch;

const DEFAULT_NAME: &str = "Address Book";

type BookFailure = SetFailure<AddressBookProperty>;
type CreatedValue = Value<'static, AddressBookProperty, AddressBookValue>;

const DEFAULTED: [AddressBookProperty; 5] = [
    AddressBookProperty::Name,
    AddressBookProperty::Description,
    AddressBookProperty::SortOrder,
    AddressBookProperty::IsSubscribed,
    AddressBookProperty::ShareWith,
];

#[derive(Clone, Copy)]
struct Omitted([bool; DEFAULTED.len()]);

impl Omitted {
    fn from_create(object: &Value<'_, AddressBookProperty, AddressBookValue>) -> Self {
        Omitted(
            DEFAULTED.map(|property| object.as_object_and_get(&Key::Property(property)).is_none()),
        )
    }

    fn server_set(
        self,
        is_default: bool,
    ) -> impl Iterator<Item = (AddressBookProperty, CreatedValue)> {
        [
            (AddressBookProperty::Name, Value::Str(DEFAULT_NAME.into())),
            (AddressBookProperty::Description, Value::Null),
            (AddressBookProperty::SortOrder, Value::Number(0u64.into())),
            (AddressBookProperty::IsSubscribed, Value::Bool(false)),
            (AddressBookProperty::ShareWith, Value::Null),
        ]
        .into_iter()
        .zip(self.0)
        .filter_map(|(entry, is_omitted)| is_omitted.then_some(entry))
        .chain([
            (
                AddressBookProperty::MyRights,
                JmapRights::all_rights::<addressbook::AddressBook>(),
            ),
            (AddressBookProperty::IsDefault, Value::Bool(is_default)),
        ])
    }
}

struct BookWriter<'x> {
    server: &'x Server,
    access_token: &'x AccessToken,
    account_id: u32,
    personal_id: u32,
    is_shared: bool,
    changed_by: ChangedBy,
    cache: &'x GroupwareResources,
    metadata: MetadataWriter,
    batch: BatchBuilder,
}

pub trait AddressBookSet: Sync + Send {
    fn address_book_set(
        &self,
        request: SetRequest<'_, addressbook::AddressBook>,
        access_token: &AccessToken,
        session: &HttpSessionData,
        using: CapabilityIds,
    ) -> impl Future<Output = trc::Result<SetResponse<addressbook::AddressBook>>> + Send;
}

impl AddressBookSet for Server {
    async fn address_book_set(
        &self,
        mut request: SetRequest<'_, addressbook::AddressBook>,
        access_token: &AccessToken,
        _session: &HttpSessionData,
        using: CapabilityIds,
    ) -> trc::Result<SetResponse<addressbook::AddressBook>> {
        let account_id = request.account_id.document_id();
        let metadata = ObjectMetadata::new(self, access_token, using, MetadataType::AddressBook);
        let sampled = metadata.viewer_change_id(self, account_id).await?;
        let cache = self
            .fetch_groupware_resources(
                access_token.account_id(),
                account_id,
                SyncCollection::AddressBook,
            )
            .await?;
        let mut response = SetResponse::from_request(&request, self.core.jmap.set_max_objects)?
            .with_state(sampled.assert_state(cache.get_state(true), &request.if_in_state)?);
        let will_destroy = response.collect_will_destroy(request.unwrap_destroy());
        let is_shared = access_token.is_shared(account_id);
        let mut writer = BookWriter {
            server: self,
            access_token,
            account_id,
            personal_id: access_token.personal_id(account_id, Collection::AddressBook),
            is_shared,
            changed_by: self
                .charged_to(access_token.changed_by(), account_id)
                .await
                .caused_by(trc::location!())?,
            cache: &cache,
            metadata: MetadataWriter::new(metadata, account_id),
            batch: BatchBuilder::new(),
        };
        let quota = if request.has_creates() && !is_shared {
            let account = self.account(account_id).await.caused_by(trc::location!())?;
            self.object_quota_usage(&account, StorageQuota::MaxAddressBooks, || {
                cache.resources.count(true)
            })
        } else {
            ObjectQuotaUsage::unlimited()
        };
        let mut new_default: Option<PendingId> = None;
        let mut created = PendingCreates::new();

        for (id, object) in request.unwrap_create() {
            let result = if quota.has_room(created.len()) {
                writer.create(object).await
            } else {
                Err(SetError::over_quota()
                    .with_description(concat!(
                        "There are too many address books, ",
                        "please delete some before adding a new one."
                    ))
                    .into())
            };
            if let Some((id, (slot, omitted))) = response.record_create(id, result)? {
                if let Some(MaybeIdReference::Reference(reference)) =
                    &request.arguments.on_success_set_is_default
                    && reference == &id
                {
                    new_default = Some(PendingId::Slot(slot));
                }
                created.push(id, slot, omitted);
            }
        }

        writer
            .metadata
            .preload_updates(self, request.update.as_ref(), |document_id| {
                cache
                    .container_resource_by_id(document_id)
                    .map(|resource| resource.metadata_kinds())
            })
            .await?;
        for (id, object) in request.unwrap_update() {
            if let Some(id) = response.accept_update(id, &will_destroy) {
                let result = writer.update(id, object).await.map(|()| None);
                response.record_update(id, result)?;
            }
        }

        let destroyed = writer
            .destroy(
                will_destroy,
                request
                    .arguments
                    .on_destroy_remove_contents
                    .unwrap_or(false),
                &mut response,
            )
            .await?;
        let BookWriter {
            mut metadata,
            mut batch,
            ..
        } = writer;

        if let Some(MaybeIdReference::Id(id)) = &request.arguments.on_success_set_is_default {
            let document_id = id.document_id();
            if cache.has_container_id(&document_id) && !destroyed.contains(&document_id) {
                new_default = Some(PendingId::Assigned(document_id));
            }
        }
        let default = DefaultContainer::address_book(account_id);
        let mut changed_default = None;
        if let Some(new_default) = new_default.filter(|_| !is_shared && !response.has_failures()) {
            changed_default = default
                .change(self, &cache, new_default, &destroyed, &mut batch)
                .await?;
        } else {
            default.clear_destroyed(&destroyed, &mut batch);
        }

        if !batch.is_empty() {
            let outcome = CommitOutcome::new(metadata.commit(self, batch).await)
                .caused_by(trc::location!())?;
            let Some(assigned_ids) = created.settle(
                &mut response,
                outcome,
                "Another process modified this address book, please try again.",
            ) else {
                return Ok(response);
            };

            let default_id = if created.is_empty() {
                None
            } else {
                default.stored(self).await?.or_else(|| {
                    cache
                        .document_ids(true)
                        .filter(|document_id| !destroyed.contains(document_id))
                        .chain(created.iter().map(|create| assigned_ids.slot(create.slot)))
                        .min()
                })
            };
            for create in created {
                let document_id = assigned_ids.slot(create.slot);
                response.created_with_properties(
                    create.id,
                    document_id,
                    create.values.server_set(default_id == Some(document_id)),
                );
            }
            if let Some(changed_default) = changed_default {
                changed_default.report(
                    &assigned_ids,
                    AddressBookProperty::IsDefault,
                    &mut response,
                );
            }
            if let Some(change_id) = assigned_ids.change_id(account_id, SyncCollection::AddressBook)
            {
                response.new_state = State::Exact(change_id).into();
            }
        }

        Ok(response)
    }
}

impl BookWriter<'_> {
    async fn create(
        &mut self,
        mut object: Value<'_, AddressBookProperty, AddressBookValue>,
    ) -> Result<(Slot, Omitted), BookFailure> {
        if self.is_shared {
            return Err(SetError::forbidden()
                .with_description("Cannot create address books in a shared account.")
                .into());
        }

        let mut book = AddressBook {
            name: rand::rng()
                .sample_iter(Alphanumeric)
                .take(10)
                .map(char::from)
                .collect::<String>(),
            preferences: vec![AddressBookPreferences {
                account_id: self.account_id,
                name: DEFAULT_NAME.to_string(),
                ..Default::default()
            }],
            ..Default::default()
        };
        let patches = self
            .metadata
            .extract(MetadataPatches::for_create(), &mut object)?;
        let omitted = Omitted::from_create(&object);
        book.apply_patch(None, object, self.personal_id)?;
        book.sync_owner_preferences(self.account_id, self.personal_id);
        if !book.acls.is_empty() {
            self.validate_sharing(&book.acls, None, &[] as &[AclGrant])
                .await?;
        }
        let prepared = self
            .metadata
            .prepare(
                self.server,
                patches,
                MetadataAccess::FULL,
                MetadataTarget::Create,
            )
            .await??;

        let slot = self
            .batch
            .reserve_document_id(self.account_id, Collection::AddressBook);
        self.metadata
            .write_into(prepared, slot, &mut book, &mut self.batch)?;
        book.insert(self.changed_by, self.account_id, slot, &mut self.batch)
            .caused_by(trc::location!())?;
        Ok((slot, omitted))
    }

    async fn update(
        &mut self,
        id: Id,
        mut object: Value<'_, AddressBookProperty, AddressBookValue>,
    ) -> Result<(), BookFailure> {
        let patches = self
            .metadata
            .extract(MetadataPatches::for_update(), &mut object)?;
        let document_id = id.document_id();
        let archive = self
            .server
            .store()
            .get_value::<Archive<ArchiveBytes>>(ValueKey::archive(
                self.account_id,
                Collection::AddressBook,
                document_id,
            ))
            .await?
            .ok_or_else(SetError::not_found)?;
        let current = archive
            .to_unarchived::<AddressBook>()
            .caused_by(trc::location!())?;

        let acl = self
            .is_shared
            .then(|| current.inner.acls.effective_acl(self.access_token));
        if acl.is_some_and(|acl| !acl.contains_any([Acl::Read, Acl::ReadItems].into_iter())) {
            return Err(SetError::not_found().into());
        }
        let access = MetadataAccess {
            may_write_shared: acl.is_none_or(|acl| acl.contains(Acl::ModifyMetadata)),
            may_read: true,
        };
        let patches = match patches {
            Some(patches)
                if object.as_object().is_some_and(|object| {
                    addressbook::AddressBook::is_empty_update(object, id)
                }) =>
            {
                self.metadata
                    .write_metadata_only::<AddressBook, _>(
                        self.server,
                        patches,
                        access,
                        &current,
                        document_id,
                        &mut self.batch,
                    )
                    .await??;
                return Ok(());
            }
            patches => patches,
        };

        let mut book = current
            .deserialize::<AddressBook>()
            .caused_by(trc::location!())?;
        if !self.is_shared {
            book.inherit_owner_preferences(self.account_id, self.personal_id);
        }
        let has_acl_changes = book.apply_patch(Some(id), object, self.personal_id)?;
        if !self.is_shared {
            book.sync_owner_preferences(self.account_id, self.personal_id);
        }
        if has_acl_changes {
            if acl.is_some_and(|acl| !acl.contains(Acl::Share)) {
                return Err(SetError::forbidden()
                    .with_description("You are not allowed to share this address book.")
                    .into());
            }
            self.validate_sharing(&book.acls, acl, &current.inner.acls)
                .await?;
        }
        let prepared = self
            .metadata
            .prepare(
                self.server,
                patches,
                access,
                MetadataTarget::Update { document_id },
            )
            .await??;

        self.metadata
            .write_into(prepared, document_id, &mut book, &mut self.batch)?;
        book.update(
            self.changed_by,
            current,
            self.account_id,
            document_id,
            &mut self.batch,
        )
        .caused_by(trc::location!())?;
        Ok(())
    }

    async fn validate_sharing<G: AclGrantLookup + Sync + ?Sized>(
        &self,
        acls: &[AclGrant],
        actor: Option<Bitmap<Acl>>,
        current: &G,
    ) -> Result<(), SetError<AddressBookProperty>> {
        self.server
            .validate_sharing::<addressbook::AddressBook, _>(
                self.access_token,
                ShareUpdate {
                    collection: Collection::AddressBook,
                    owner_id: self.account_id,
                    actor,
                    current,
                    max_shares: self.server.core.groupware.max_shares_per_item,
                },
                acls,
            )
            .await
    }
}
