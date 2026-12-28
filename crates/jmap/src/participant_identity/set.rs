/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{
    api::set::RecordOutcome,
    participant_identity::{
        edit::{IdentityEditor, IdentityRejection},
        get::ParticipantIdentityGet,
    },
};
use common::{Server, auth::AccessToken, ipc::PushNotification};
use groupware::calendar::ParticipantIdentities;
use jmap_proto::{
    method::set::{SetRequest, SetResponse},
    object::participant_identity,
    request::reference::MaybeIdReference,
    types::state::State,
};
use registry::schema::prelude::StorageQuota;
use store::{
    Serialize, ValueKey,
    write::{Archive, ArchiveBytes, Archiver, BatchBuilder},
};
use trc::AddContext;
use types::{
    collection::Collection,
    field::PrincipalField,
    id::Id,
    type_state::{DataType, StateChange},
};

pub trait ParticipantIdentitySet: Sync + Send {
    fn participant_identity_set(
        &self,
        request: SetRequest<'_, participant_identity::ParticipantIdentity>,
        access_token: &AccessToken,
    ) -> impl Future<Output = trc::Result<SetResponse<participant_identity::ParticipantIdentity>>> + Send;

    fn reject_participant_identity_set(
        &self,
        request: SetRequest<'_, participant_identity::ParticipantIdentity>,
        response: SetResponse<participant_identity::ParticipantIdentity>,
        will_destroy: Vec<Id>,
        access_token: &AccessToken,
    ) -> impl Future<Output = trc::Result<SetResponse<participant_identity::ParticipantIdentity>>> + Send;
}

impl ParticipantIdentitySet for Server {
    async fn participant_identity_set(
        &self,
        mut request: SetRequest<'_, participant_identity::ParticipantIdentity>,
        access_token: &AccessToken,
    ) -> trc::Result<SetResponse<participant_identity::ParticipantIdentity>> {
        let account_id = request.account_id.document_id();
        let mut response = SetResponse::from_request(&request, self.core.jmap.set_max_objects)?;
        let will_destroy = response.collect_will_destroy(request.unwrap_destroy());
        if !access_token.is_account_id(account_id) {
            return self
                .reject_participant_identity_set(request, response, will_destroy, access_token)
                .await;
        }
        let account_info = self
            .account_info(account_id)
            .await
            .caused_by(trc::location!())?;
        let (identity_archive, identities) = match self
            .participant_identity_get_or_create(account_id, &account_info)
            .await?
        {
            Some(archive) => {
                let identities = archive
                    .deserialize::<ParticipantIdentities>()
                    .caused_by(trc::location!())?;

                (Some(archive), identities)
            }
            None => (None, ParticipantIdentities::default()),
        };

        let old_state = IdentityView::Own(account_id).state(identities.change_id);
        if request
            .if_in_state
            .as_ref()
            .is_some_and(|if_in_state| if_in_state != &old_state)
        {
            return Err(trc::JmapEvent::StateMismatch.into_err());
        }
        response = response.with_state(old_state);

        let mut editor = IdentityEditor::new(
            identities,
            account_info.addresses(),
            self.object_quota(
                account_info.object_quotas(),
                StorageQuota::MaxParticipantIdentities,
            ) as usize,
        );
        let mut new_default = None;

        for (id, object) in request.unwrap_create() {
            match editor.create(object) {
                Ok((document_id, server_set)) => {
                    if let Some(MaybeIdReference::Reference(reference)) =
                        &request.arguments.on_success_set_is_default
                        && reference == &id
                    {
                        new_default = Some(document_id);
                    }
                    response.created_with_properties(id, document_id, server_set.into_properties());
                }
                Err(err) => response.not_created.append(id, err),
            }
        }

        for (id, object) in request.unwrap_update() {
            let Some(id) = response.accept_update(id, &will_destroy) else {
                continue;
            };
            match editor.update(id, object) {
                Ok(server_set) => {
                    response.updated.append(id, None);
                    response.add_server_set_properties(id, server_set.into_properties());
                }
                Err(err) => response.not_updated.append(id, err),
            }
        }

        editor.destroy(will_destroy, &mut response);

        if let Some(MaybeIdReference::Id(id)) = request.arguments.on_success_set_is_default {
            new_default = Some(id.document_id());
        }
        editor.set_default(new_default, &mut response);

        if response.has_changes() {
            let identities = editor.into_changed(&response);
            let change_id = identities.change_id;
            let mut batch = BatchBuilder::new();
            batch
                .with_account_id(account_id)
                .with_collection(Collection::Principal)
                .with_document(0);
            if let Some(archive) = identity_archive {
                batch.assert_value(PrincipalField::ParticipantIdentities, archive);
            }
            batch.set(
                PrincipalField::ParticipantIdentities,
                Archiver::new(identities)
                    .serialize()
                    .caused_by(trc::location!())?,
            );

            self.commit_batch(batch).await.caused_by(trc::location!())?;
            response.new_state = Some(IdentityView::Own(account_id).state(change_id));
            self.broadcast_push_notification(PushNotification::StateChange(
                StateChange::new(account_id)
                    .with_change_id(change_id as u64)
                    .with_change(DataType::ParticipantIdentity),
            ))
            .await;
        }

        Ok(response)
    }

    async fn reject_participant_identity_set(
        &self,
        mut request: SetRequest<'_, participant_identity::ParticipantIdentity>,
        response: SetResponse<participant_identity::ParticipantIdentity>,
        will_destroy: Vec<Id>,
        access_token: &AccessToken,
    ) -> trc::Result<SetResponse<participant_identity::ParticipantIdentity>> {
        let view = self
            .participant_identity_view(access_token, request.account_id.document_id())
            .await?;
        let change_id = match self
            .store()
            .get_value::<Archive<ArchiveBytes>>(ValueKey::property(
                view.account_id(),
                Collection::Principal,
                0,
                PrincipalField::ParticipantIdentities,
            ))
            .await
            .caused_by(trc::location!())?
        {
            Some(archive) => archive
                .unarchive::<ParticipantIdentities>()
                .caused_by(trc::location!())?
                .change_id
                .to_native(),
            None => 0,
        };
        let state = view.state(change_id);
        if request
            .if_in_state
            .as_ref()
            .is_some_and(|if_in_state| if_in_state != &state)
        {
            return Err(trc::JmapEvent::StateMismatch.into_err());
        }
        let mut response = response.with_state(state);
        for (id, _) in request.unwrap_create() {
            response
                .not_created
                .append(id, IdentityRejection::NotShared.into());
        }
        for (id, _) in request.unwrap_update() {
            response
                .not_updated
                .append(id, IdentityRejection::NotShared.into());
        }
        for id in will_destroy {
            response
                .not_destroyed
                .append(id, IdentityRejection::NotShared.into());
        }
        Ok(response)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IdentityView {
    Own(u32),
    Owner(u32),
}

impl IdentityView {
    const OWNER_SHIFT: u32 = u32::BITS;

    pub fn account_id(self) -> u32 {
        match self {
            IdentityView::Own(account_id) | IdentityView::Owner(account_id) => account_id,
        }
    }

    fn owner_tag(self) -> u64 {
        match self {
            IdentityView::Own(_) => 0,
            IdentityView::Owner(account_id) => u64::from(account_id) + 1,
        }
    }

    pub fn state(self, change_id: u32) -> State {
        match self {
            IdentityView::Own(_) => State::from((change_id != 0).then_some(u64::from(change_id))),
            IdentityView::Owner(_) => {
                State::Exact(self.owner_tag() << Self::OWNER_SHIFT | u64::from(change_id))
            }
        }
    }

    pub fn change_id_since(self, state: &State) -> Option<u32> {
        match state {
            State::Initial => Some(0),
            State::Exact(state) if state >> Self::OWNER_SHIFT == self.owner_tag() => {
                Some(*state as u32)
            }
            _ => None,
        }
    }
}

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../../stalwart-tests/unit/jmap/src/participant_identity/set/tests.rs"]
mod tests;
