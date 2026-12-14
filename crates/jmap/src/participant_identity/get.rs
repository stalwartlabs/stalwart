/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::participant_identity::set::IdentityView;
use common::{
    Server,
    auth::{AccessToken, AccountInfo},
    ipc::PushNotification,
};
use groupware::{
    cache::GroupwareCache,
    calendar::{ParticipantIdentities, ParticipantIdentity, identity::CalendarAddresses},
};
use jmap_proto::{
    method::get::{GetRequest, GetResponse, all_ids},
    object::participant_identity::{self, ParticipantIdentityProperty, ParticipantIdentityValue},
    types::state::State,
};
use jmap_tools::{Map, Value};
use store::{
    Serialize, ValueKey,
    write::{Archive, ArchiveBytes, Archiver, BatchBuilder},
};
use trc::{AddContext, EventType, StoreEvent};
use types::{
    acl::Acl,
    collection::{Collection, SyncCollection},
    field::PrincipalField,
    id::Id,
    type_state::{DataType, StateChange},
};

pub trait ParticipantIdentityGet: Sync + Send {
    fn participant_identity_get(
        &self,
        request: GetRequest<participant_identity::ParticipantIdentity>,
        access_token: &AccessToken,
    ) -> impl Future<Output = trc::Result<GetResponse<participant_identity::ParticipantIdentity>>> + Send;

    fn participant_identity_view(
        &self,
        access_token: &AccessToken,
        account_id: u32,
    ) -> impl Future<Output = trc::Result<IdentityView>> + Send;

    fn participant_identity_get_or_create(
        &self,
        account_id: u32,
        account_info: &AccountInfo,
    ) -> impl Future<Output = trc::Result<Option<Archive<ArchiveBytes>>>> + Send;

    fn participant_identity_refresh(
        &self,
        account_id: u32,
        archive: Archive<ArchiveBytes>,
        addresses: &[String],
    ) -> impl Future<Output = trc::Result<Option<Archive<ArchiveBytes>>>> + Send;
}

impl ParticipantIdentityGet for Server {
    async fn participant_identity_get(
        &self,
        mut request: GetRequest<participant_identity::ParticipantIdentity>,
        access_token: &AccessToken,
    ) -> trc::Result<GetResponse<participant_identity::ParticipantIdentity>> {
        let (ids, not_found_ids) = request.unwrap_ids(self.core.jmap.get_max_objects)?;
        let properties = request.unwrap_properties(&[
            ParticipantIdentityProperty::Id,
            ParticipantIdentityProperty::Name,
            ParticipantIdentityProperty::CalendarAddress,
            ParticipantIdentityProperty::IsDefault,
        ]);
        let view = self
            .participant_identity_view(access_token, request.account_id.document_id())
            .await?;
        let account_id = view.account_id();
        let account_info = self
            .account_info(account_id)
            .await
            .caused_by(trc::location!())?;
        let identities = self
            .participant_identity_get_or_create(account_id, &account_info)
            .await?;

        let mut response = GetResponse {
            account_id: request.account_id.into(),
            state: Some(State::Initial),
            list: Vec::new(),
            not_found: not_found_ids,
        };

        let Some(identities) = identities else {
            for id in ids.unwrap_or_default() {
                response.push_not_found(id);
            }
            return Ok(response);
        };

        let identities = identities
            .unarchive::<ParticipantIdentities>()
            .caused_by(trc::location!())?;
        response.state = Some(view.state(identities.change_id.to_native()));

        let ids = if let Some(ids) = ids {
            ids
        } else {
            all_ids(
                identities
                    .identities
                    .iter()
                    .map(|i| Id::from(i.id.to_native())),
                self.core.jmap.get_max_objects,
            )?
        };

        for id in ids {
            // Obtain the identity object
            let document_id = id.document_id();
            let Some(identity) = identities.identities.iter().find(|i| i.id == document_id) else {
                response.push_not_found(id);
                continue;
            };

            let mut result = Map::with_capacity(properties.len());
            for property in &properties {
                let value = match &property {
                    ParticipantIdentityProperty::Id => {
                        Value::Element(ParticipantIdentityValue::Id(id))
                    }
                    ParticipantIdentityProperty::Name => Value::Str(
                        identity
                            .name
                            .as_ref()
                            .map(|n| n.as_str())
                            .unwrap_or(identities.default_name.as_str())
                            .to_string()
                            .into(),
                    ),
                    ParticipantIdentityProperty::CalendarAddress => {
                        Value::Str(identity.calendar_address.to_string().into())
                    }
                    ParticipantIdentityProperty::IsDefault => {
                        Value::Bool(identities.default == document_id)
                    }
                };
                result.insert_unchecked(property.clone(), value);
            }
            response.list.push(result.into());
        }

        Ok(response)
    }

    async fn participant_identity_view(
        &self,
        access_token: &AccessToken,
        account_id: u32,
    ) -> trc::Result<IdentityView> {
        let own = IdentityView::Own(access_token.account_id());
        if access_token.is_account_id(account_id) || !access_token.is_shared(account_id) {
            return Ok(own);
        }
        let acts_for_owner = self
            .fetch_groupware_resources(
                access_token.account_id(),
                account_id,
                SyncCollection::Calendar,
            )
            .await
            .caused_by(trc::location!())?
            .has_container_grant(access_token, Acl::SchedulingReply);
        Ok(if acts_for_owner {
            IdentityView::Owner(account_id)
        } else {
            own
        })
    }

    async fn participant_identity_get_or_create(
        &self,
        account_id: u32,
        account_info: &AccountInfo,
    ) -> trc::Result<Option<Archive<ArchiveBytes>>> {
        if let Some(archive) = self
            .store()
            .get_value::<Archive<ArchiveBytes>>(ValueKey::property(
                account_id,
                Collection::Principal,
                0,
                PrincipalField::ParticipantIdentities,
            ))
            .await?
        {
            return self
                .participant_identity_refresh(account_id, archive, account_info.addresses())
                .await;
        }
        let name = account_info.description().unwrap_or(account_info.name());

        // Build identities
        let identities = ParticipantIdentities {
            identities: account_info
                .addresses()
                .iter()
                .enumerate()
                .map(|(id, email)| ParticipantIdentity {
                    id: id as u32,
                    name: None,
                    calendar_address: format!("mailto:{email}"),
                })
                .collect(),
            default: 0,
            default_name: name.to_string(),
            ..Default::default()
        };

        let mut batch = BatchBuilder::new();
        batch
            .with_account_id(account_id)
            .with_collection(Collection::Principal)
            .with_document(0)
            .set(
                PrincipalField::ParticipantIdentities,
                Archiver::new(identities)
                    .serialize()
                    .caused_by(trc::location!())?,
            );

        self.commit_batch(batch).await.caused_by(trc::location!())?;

        self.store()
            .get_value::<Archive<ArchiveBytes>>(ValueKey::property(
                account_id,
                Collection::Principal,
                0,
                PrincipalField::ParticipantIdentities,
            ))
            .await
    }

    async fn participant_identity_refresh(
        &self,
        account_id: u32,
        archive: Archive<ArchiveBytes>,
        addresses: &[String],
    ) -> trc::Result<Option<Archive<ArchiveBytes>>> {
        let allowed = CalendarAddresses::from_emails(addresses.iter().map(String::as_str));
        if !archive
            .unarchive::<ParticipantIdentities>()
            .caused_by(trc::location!())?
            .has_stale_addresses(&allowed)
        {
            return Ok(Some(archive));
        }

        let mut identities = archive
            .deserialize::<ParticipantIdentities>()
            .caused_by(trc::location!())?;
        identities.remove_stale_addresses(&allowed, addresses);
        let change_id = identities.change_id;

        let mut batch = BatchBuilder::new();
        batch
            .with_account_id(account_id)
            .with_collection(Collection::Principal)
            .with_document(0)
            .assert_value(PrincipalField::ParticipantIdentities, archive)
            .set(
                PrincipalField::ParticipantIdentities,
                Archiver::new(identities)
                    .serialize()
                    .caused_by(trc::location!())?,
            );

        match self.commit_batch(batch).await {
            Ok(_) => {
                self.broadcast_push_notification(PushNotification::StateChange(
                    StateChange::new(account_id)
                        .with_change_id(change_id as u64)
                        .with_change(DataType::ParticipantIdentity),
                ))
                .await;
            }
            Err(err) if err.matches(EventType::Store(StoreEvent::AssertValueFailed)) => {}
            Err(err) => return Err(err.caused_by(trc::location!())),
        }

        self.store()
            .get_value::<Archive<ArchiveBytes>>(ValueKey::property(
                account_id,
                Collection::Principal,
                0,
                PrincipalField::ParticipantIdentities,
            ))
            .await
    }
}
