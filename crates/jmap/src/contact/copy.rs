/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{
    api::{
        copy::{Copied, CopyContext},
        metadata::{
            MetadataPatches, MetadataPreload, MetadataType, MetadataWriter, NewMetadata,
            ObjectMetadata,
        },
        set::{PendingCreates, SetAttempt, SetFailure},
    },
    changes::state::JmapCacheState,
    contact::{error::ContactRejection, set::CardSet},
};
use calcard::jscontact::JSContactProperty;
use common::{Server, auth::AccessToken};
use groupware::{cache::GroupwareCache, contact::ContactCardContent};
use http_proto::HttpSessionData;
use jmap_proto::{
    method::copy::{CopyRequest, CopyResponse, CopySourceId},
    object::contact,
    request::{
        Call, RequestMethod, SetRequestMethod, capability::CapabilityIds, method::MethodObject,
    },
    types::state::State,
};
use registry::schema::enums::StorageQuota;
use store::{
    ValueKey,
    write::{Archive, ArchiveBytes},
};
use trc::AddContext;
use types::{
    acl::Acl,
    collection::{Collection, SyncCollection},
    field::ContactField,
    metadata::MetadataKinds,
};

pub trait JmapContactCardCopy: Sync + Send {
    fn contact_card_copy<'x>(
        &self,
        request: CopyRequest<'x, contact::ContactCard>,
        access_token: &AccessToken,
        next_call: &mut Option<Call<RequestMethod<'x>>>,
        session: &HttpSessionData,
        using: CapabilityIds,
    ) -> impl Future<Output = trc::Result<CopyResponse<contact::ContactCard>>> + Send;

    fn apply_contact_card_copy<'x>(
        &self,
        request: CopyRequest<'x, contact::ContactCard>,
        access_token: &AccessToken,
        using: CapabilityIds,
        attempt: SetAttempt,
    ) -> impl Future<Output = trc::Result<Copied<'x, contact::ContactCard>>> + Send;
}

impl JmapContactCardCopy for Server {
    async fn contact_card_copy<'x>(
        &self,
        request: CopyRequest<'x, contact::ContactCard>,
        access_token: &AccessToken,
        next_call: &mut Option<Call<RequestMethod<'x>>>,
        _session: &HttpSessionData,
        using: CapabilityIds,
    ) -> trc::Result<CopyResponse<contact::ContactCard>> {
        let (response, destroy_originals) = SetAttempt::run(true, request, |request, attempt| {
            self.apply_contact_card_copy(request, access_token, using, attempt)
        })
        .await?;
        *next_call = destroy_originals;
        Ok(response)
    }

    async fn apply_contact_card_copy<'x>(
        &self,
        mut request: CopyRequest<'x, contact::ContactCard>,
        access_token: &AccessToken,
        using: CapabilityIds,
        attempt: SetAttempt,
    ) -> trc::Result<Copied<'x, contact::ContactCard>> {
        let account_id = request.account_id.document_id();
        let from_account_id = request.from_account_id.document_id();
        let account = self.account(account_id).await.caused_by(trc::location!())?;

        request.assert_accounts_differ()?;
        let metadata = ObjectMetadata::new(self, access_token, using, MetadataType::ContactCard);
        let sampled = metadata.viewer_change_id(self, account_id).await?;
        let cache = if attempt.reads_current() {
            self.fetch_current_groupware_resources(
                access_token.account_id(),
                account_id,
                SyncCollection::AddressBook,
            )
            .await
        } else {
            self.fetch_groupware_resources(
                access_token.account_id(),
                account_id,
                SyncCollection::AddressBook,
            )
            .await
        }
        .caused_by(trc::location!())?;
        let old_state = sampled.assert_state(cache.get_state(false), &request.if_in_state)?;
        let mut copy = CopyContext::new(&mut request, old_state);

        let from_sampled = metadata.viewer_change_id(self, from_account_id).await?;
        let from_cache = self
            .fetch_groupware_resources(
                access_token.account_id(),
                from_account_id,
                SyncCollection::AddressBook,
            )
            .await
            .caused_by(trc::location!())?;
        from_sampled.assert_state(from_cache.get_state(false), &request.if_from_in_state)?;
        let shared_from_contact_ids = (!access_token.is_member(from_account_id))
            .then(|| from_cache.shared_items(access_token, [Acl::ReadItems], true));
        let is_readable_source = |document_id: u32| match &shared_from_contact_ids {
            Some(ids) => ids.contains(document_id),
            None => from_cache.has_item_id(&document_id),
        };

        let mut created_slots = PendingCreates::new();

        let quota = self.object_quota_usage(&account, StorageQuota::MaxContactCards, || {
            cache.resources.count(false)
        });
        let disk_quota = self
            .disk_quota_budget(&account)
            .await
            .caused_by(trc::location!())?;
        let viewer = metadata.viewer();
        let mut metadata_writer = MetadataWriter::new(metadata, account_id);
        let mut preload = MetadataPreload::default();
        for document_id in request
            .create
            .values()
            .filter_map(|create| create.source_id(JSContactProperty::Id))
            .map(|source_id| source_id.document_id())
            .filter(|document_id| is_readable_source(*document_id))
        {
            let kinds = from_cache
                .item_by_id(document_id)
                .map_or(MetadataKinds::NONE, |resource| resource.metadata_kinds());
            if viewer.is_some() || !kinds.is_empty() {
                preload.insert_source(document_id, kinds);
            }
        }
        metadata_writer
            .preload(self, from_account_id, preload)
            .await?;
        let mut cards = CardSet::new(
            self,
            access_token,
            &account,
            &cache,
            metadata_writer,
            disk_quota,
        );

        for (create_id, mut create) in request.create {
            if !quota.has_room(created_slots.len()) {
                copy.reject(create_id, ContactRejection::TooManyContacts.into());
                continue;
            }

            let source_id = match create.take_source_id(JSContactProperty::Id) {
                Ok(source_id) => source_id,
                Err(err) => {
                    copy.reject(create_id, err);
                    continue;
                }
            };
            let patches = match cards
                .metadata
                .extract(MetadataPatches::for_create(), &mut create)
            {
                Ok(patches) => patches,
                Err(err) => {
                    copy.reject(create_id, err);
                    continue;
                }
            };
            let from_contact_id = source_id.document_id();
            if !is_readable_source(from_contact_id) {
                copy.reject_missing_source(create_id, source_id);
                continue;
            }

            let Some(_contact) = self
                .store()
                .get_value::<Archive<ArchiveBytes>>(ValueKey::property(
                    from_account_id,
                    Collection::ContactCard,
                    from_contact_id,
                    ContactField::Content,
                ))
                .await?
            else {
                copy.reject_missing_source(create_id, source_id);
                continue;
            };

            let contact = _contact
                .deserialize::<ContactCardContent>()
                .caused_by(trc::location!())?;

            match cards
                .insert(
                    contact.card.into_jscontact(),
                    create,
                    Some(NewMetadata::Copy {
                        patches,
                        source_id: from_contact_id,
                    }),
                )
                .await
            {
                Ok((slot, access)) => {
                    let omitted = cards.metadata.metadata().omitted_from_copy(access);
                    created_slots.push(create_id, slot, omitted);
                    copy.copied(source_id);
                }
                Err(SetFailure::Rejected(err)) => copy.reject(create_id, err),
                Err(SetFailure::Internal(err)) => return Err(err),
            }
        }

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
            let Some(assigned_ids) = created_slots.settle(
                &mut copy.response,
                outcome,
                "Another process modified this contact card, please try again.",
            ) else {
                return Ok((copy.response, None));
            };

            for create in created_slots {
                copy.response.created_with_properties(
                    create.id,
                    assigned_ids.slot(create.slot),
                    create.values,
                );
            }

            copy.response.new_state =
                State::Exact(assigned_ids.last_change_id(account_id, SyncCollection::AddressBook));
        }

        Ok(copy.finish(MethodObject::ContactCard, SetRequestMethod::ContactCard))
    }
}
