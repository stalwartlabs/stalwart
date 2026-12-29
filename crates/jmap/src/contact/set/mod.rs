/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use self::patch::CardPatch;
use crate::{
    RandomUuid,
    api::{
        metadata::{
            MetadataAccess, MetadataPatches, MetadataType, MetadataWriter, NewMetadata,
            ObjectMetadata,
        },
        set::{PendingCreates, RecordOutcome, SetAttempt, SetFailure},
    },
    blob::{download::SharedItems, embedded::EmbeddedExport},
    changes::state::JmapCacheState,
    contact::{CreatedUids, error::ContactRejection},
};
use calcard::{
    jscontact::{JSCONTACT_VERSION, JSContact, JSContactProperty, JSContactType, JSContactValue},
    vcard::VCard,
};
use common::{
    GroupwareResources, Server,
    auth::{AccessToken, AccountCache, ChangedBy},
    storage::quota::{DiskQuotaBudget, ObjectQuotaUsage},
};
use groupware::{
    SizeWriter,
    cache::GroupwareCache,
    contact::{ContactCard, ContactCardContent},
    write::ItemWrite,
};
use http_proto::HttpSessionData;
use jmap_proto::{
    error::set::SetError,
    method::set::{SetRequest, SetResponse},
    object::contact,
    request::capability::CapabilityIds,
    types::state::State,
};
use jmap_tools::{Key, Value};
use registry::schema::enums::StorageQuota;
use store::{
    roaring::RoaringBitmap,
    write::{BatchBuilder, Slot},
};
use trc::AddContext;
use types::{
    acl::Acl,
    blob::BlobId,
    collection::{Collection, SyncCollection},
    id::Id,
};

mod destroy;
mod patch;
mod update;

pub(super) type CardFailure = SetFailure<JSContactProperty<Id>>;
type CardObject<'x> = Value<'x, JSContactProperty<Id>, JSContactValue<Id, BlobId>>;

pub(super) struct CardSet<'x> {
    server: &'x Server,
    access_token: &'x AccessToken,
    account_id: u32,
    changed_by: ChangedBy,
    cache: &'x GroupwareResources,
    can_add: Option<RoaringBitmap>,
    can_remove: Option<RoaringBitmap>,
    can_modify: Option<RoaringBitmap>,
    uids: CreatedUids,
    disk_quota: DiskQuotaBudget,
    pub(super) metadata: MetadataWriter,
    pub(super) batch: BatchBuilder,
}

struct Omitted {
    kind: bool,
    version: bool,
    uid: Option<String>,
}

impl Omitted {
    fn from_create(object: &mut CardObject<'_>) -> Self {
        let is_omitted = |property| object.as_object_and_get(&Key::Property(property)).is_none();
        let kind = is_omitted(JSContactProperty::Type);
        let version = is_omitted(JSContactProperty::Version);
        let uid = match object {
            Value::Object(properties)
                if matches!(
                    properties.get(&Key::Property(JSContactProperty::Uid)),
                    None | Some(Value::Null)
                ) =>
            {
                let uid = format!("urn:uuid:{}", RandomUuid::generate());
                properties.insert(
                    Key::Property(JSContactProperty::Uid),
                    Value::Str(uid.clone().into()),
                );
                Some(uid)
            }
            _ => None,
        };
        Omitted { kind, version, uid }
    }

    fn server_set(self) -> impl Iterator<Item = (JSContactProperty<Id>, CardObject<'static>)> {
        [
            self.kind.then_some((
                JSContactProperty::Type,
                Value::Element(JSContactValue::Type(JSContactType::Card)),
            )),
            self.version.then_some((
                JSContactProperty::Version,
                Value::Str(JSCONTACT_VERSION.into()),
            )),
            self.uid
                .map(|uid| (JSContactProperty::Uid, Value::Str(uid.into()))),
        ]
        .into_iter()
        .flatten()
    }
}

pub trait ContactCardSet: Sync + Send {
    fn contact_card_set(
        &self,
        request: SetRequest<'_, contact::ContactCard>,
        access_token: &AccessToken,
        session: &HttpSessionData,
        using: CapabilityIds,
    ) -> impl Future<Output = trc::Result<SetResponse<contact::ContactCard>>> + Send;

    fn apply_contact_card_set(
        &self,
        request: SetRequest<'_, contact::ContactCard>,
        access_token: &AccessToken,
        using: CapabilityIds,
        attempt: SetAttempt,
    ) -> impl Future<Output = trc::Result<SetResponse<contact::ContactCard>>> + Send;
}

impl ContactCardSet for Server {
    async fn contact_card_set(
        &self,
        request: SetRequest<'_, contact::ContactCard>,
        access_token: &AccessToken,
        _session: &HttpSessionData,
        using: CapabilityIds,
    ) -> trc::Result<SetResponse<contact::ContactCard>> {
        let has_client_uids = request
            .create
            .iter()
            .flat_map(|create| create.values())
            .chain(request.update.iter().flat_map(|update| update.values()))
            .any(|object| {
                matches!(
                    object.as_object_and_get(&Key::Property(JSContactProperty::Uid)),
                    Some(Value::Str(_))
                )
            });
        SetAttempt::run(has_client_uids, request, |request, attempt| {
            self.apply_contact_card_set(request, access_token, using, attempt)
        })
        .await
    }

    async fn apply_contact_card_set(
        &self,
        mut request: SetRequest<'_, contact::ContactCard>,
        access_token: &AccessToken,
        using: CapabilityIds,
        attempt: SetAttempt,
    ) -> trc::Result<SetResponse<contact::ContactCard>> {
        let account_id = request.account_id.document_id();
        let metadata = ObjectMetadata::new(self, access_token, using, MetadataType::ContactCard);
        let sampled = metadata.viewer_change_id(self, account_id).await?;
        let account = self.account(account_id).await.caused_by(trc::location!())?;
        let cache = if attempt.reads_current() {
            self.fetch_current_groupware_resources(
                access_token.account_id(),
                account_id,
                SyncCollection::AddressBook,
            )
            .await?
        } else {
            self.fetch_groupware_resources(
                access_token.account_id(),
                account_id,
                SyncCollection::AddressBook,
            )
            .await?
        };
        let mut response = SetResponse::from_request(&request, self.core.jmap.set_max_objects)?
            .with_state(sampled.assert_state(cache.get_state(false), &request.if_in_state)?);
        let will_destroy = response.collect_will_destroy(request.unwrap_destroy());
        let quota = if request.has_creates() {
            self.object_quota_usage(&account, StorageQuota::MaxContactCards, || {
                cache.resources.count(false)
            })
        } else {
            ObjectQuotaUsage::unlimited()
        };
        let disk_quota = if request.has_creates() || request.has_updates() {
            self.disk_quota_budget(&account)
                .await
                .caused_by(trc::location!())?
        } else {
            DiskQuotaBudget::unlimited()
        };
        let mut cards = CardSet::new(
            self,
            access_token,
            &account,
            &cache,
            MetadataWriter::new(metadata, account_id),
            disk_quota,
        )
        .with_changes_to_stored();
        let mut created = PendingCreates::new();

        for (id, object) in request.unwrap_create() {
            let result = if quota.has_room(created.len()) {
                cards.create(object).await
            } else {
                Err(ContactRejection::TooManyContacts.into())
            };
            if let Some((id, (slot, omitted))) = response.record_create(id, result)? {
                created.push(id, slot, omitted);
            }
        }

        cards
            .metadata
            .preload_updates(self, request.update.as_ref(), |document_id| {
                cache
                    .item_by_id(document_id)
                    .map(|resource| resource.metadata_kinds())
            })
            .await?;
        for (id, object) in request.unwrap_update() {
            if let Some(id) = response.accept_update(id, &will_destroy) {
                let result = cards.update(id, object).await;
                response.record_update(id, result)?;
            }
        }

        cards.destroy(will_destroy, &mut response).await?;

        let CardSet {
            mut metadata,
            batch,
            ..
        } = cards;
        if !batch.is_empty() {
            let atomic = !batch.has_commit_points();
            let outcome = attempt
                .outcome(metadata.commit(self, batch).await, atomic)
                .caused_by(trc::location!())?;
            let Some(assigned_ids) = created.settle(
                &mut response,
                outcome,
                "Another process modified this contact card, please try again.",
            ) else {
                return Ok(response);
            };

            for create in created {
                response.created_with_properties(
                    create.id,
                    assigned_ids.slot(create.slot),
                    create.values.server_set(),
                );
            }
            response.new_state =
                State::Exact(assigned_ids.last_change_id(account_id, SyncCollection::AddressBook))
                    .into();
        }

        Ok(response)
    }
}

impl<'x> CardSet<'x> {
    pub fn new(
        server: &'x Server,
        access_token: &'x AccessToken,
        account: &'x AccountCache,
        cache: &'x GroupwareResources,
        metadata: MetadataWriter,
        disk_quota: DiskQuotaBudget,
    ) -> Self {
        CardSet {
            server,
            access_token,
            account_id: account.account_id(),
            changed_by: access_token.changed_by().charged_to(account),
            cache,
            can_add: access_token
                .is_shared(account.account_id())
                .then(|| cache.shared_containers(access_token, [Acl::AddItems], true)),
            can_remove: None,
            can_modify: None,
            uids: CreatedUids::default(),
            disk_quota,
            metadata,
            batch: BatchBuilder::new(),
        }
    }

    fn with_changes_to_stored(mut self) -> Self {
        if self.can_add.is_some() {
            self.can_remove = Some(self.cache.shared_containers(
                self.access_token,
                [Acl::RemoveItems],
                true,
            ));
            self.can_modify = Some(self.cache.shared_containers(
                self.access_token,
                [Acl::ModifyItems],
                true,
            ));
        }
        self
    }

    async fn create(&mut self, mut object: CardObject<'_>) -> Result<(Slot, Omitted), CardFailure> {
        let metadata = self
            .metadata
            .extract(MetadataPatches::for_create(), &mut object)?
            .map(NewMetadata::Create);
        let omitted = Omitted::from_create(&mut object);
        let (slot, _) = self.insert(JSContact::default(), object, metadata).await?;
        Ok((slot, omitted))
    }

    pub async fn insert<'y>(
        &mut self,
        mut js_contact: JSContact<'y, Id, BlobId>,
        updates: CardObject<'y>,
        metadata: Option<NewMetadata>,
    ) -> Result<(Slot, MetadataAccess), CardFailure> {
        let mut names = Vec::new();
        (CardPatch { id: None }).apply(updates, &mut names, &mut js_contact)?;
        let max = self.server.core.groupware.max_address_books_per_card;
        if names.len() > max {
            return Err(ContactRejection::TooManyAddressBooks { max }.into());
        }
        for name in &names {
            self.assert_can_add(name.parent_id)?;
        }

        let card = self
            .server
            .export_vcard(self.access_token, js_contact)
            .await??;
        if let Some(uid) = card.uid() {
            self.uids.assert_unique(self.cache, &names, uid)?;
        }
        let bytes = self.assert_fits(&card, 0)?;
        let access = if metadata.is_some() && self.can_add.is_some() {
            MetadataAccess::from_container_acls(
                names
                    .iter()
                    .map(|name| self.cache.container_acl(self.access_token, name.parent_id)),
            )
        } else {
            MetadataAccess::FULL
        };
        let prepared = self
            .metadata
            .prepare_new(self.server, metadata, access)
            .await??;

        self.disk_quota.reserve(bytes);
        let slot = self
            .batch
            .reserve_document_id(self.account_id, Collection::ContactCard);
        let mut contact_card = ContactCard {
            names,
            ..Default::default()
        };
        self.metadata
            .write_into(prepared, slot, &mut contact_card, &mut self.batch)?;
        self.uids.record(&contact_card.names, card.uid());
        contact_card
            .insert(
                ContactCardContent { card },
                self.server.core.groupware.vcard_version,
                ItemWrite::new(self.changed_by, self.account_id, slot),
                &mut self.batch,
            )
            .caused_by(trc::location!())?;
        Ok((slot, access))
    }

    fn assert_readable(&self, document_id: u32) -> Result<(), CardFailure> {
        self.cache
            .item_by_id(document_id)
            .filter(|item| {
                self.can_add.is_none()
                    || self.cache.is_shared_item_readable(*item, self.access_token)
            })
            .map(|_| ())
            .ok_or_else(|| SetError::not_found().into())
    }

    fn assert_can_add(&self, address_book_id: u32) -> Result<(), ContactRejection> {
        if !self.cache.has_container_id(&address_book_id) {
            Err(ContactRejection::UnknownAddressBook(address_book_id))
        } else if self
            .can_add
            .as_ref()
            .is_some_and(|ids| !ids.contains(address_book_id))
        {
            Err(ContactRejection::AddNotAllowed(address_book_id))
        } else {
            Ok(())
        }
    }

    fn assert_fits(&self, card: &VCard, stored_size: u64) -> Result<u64, CardFailure> {
        let limits = &self.server.core.groupware;
        let size = SizeWriter::vcard(card, limits.vcard_version);
        if size > limits.max_vcard_size {
            return Err(ContactRejection::TooLarge {
                size,
                max: limits.max_vcard_size,
            }
            .into());
        }
        let added = (size as u64).saturating_sub(stored_size);
        if self.disk_quota.check(added).is_err() {
            return Err(SetError::over_quota().into());
        }
        Ok(added)
    }
}
