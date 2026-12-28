/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::participant_identity::get::ParticipantIdentityGet;
use common::{Server, auth::AccessToken};
use groupware::calendar::ParticipantIdentities;
use jmap_proto::{
    method::changes::{ChangesRequest, ChangesResponse},
    object::participant_identity::ParticipantIdentity,
};
use store::{
    ValueKey,
    write::{Archive, ArchiveBytes},
};
use trc::AddContext;
use types::{collection::Collection, field::PrincipalField, id::Id};

pub trait ParticipantIdentityChanges: Sync + Send {
    fn participant_identity_changes(
        &self,
        request: ChangesRequest,
        access_token: &AccessToken,
    ) -> impl Future<Output = trc::Result<ChangesResponse<ParticipantIdentity>>> + Send;
}

impl ParticipantIdentityChanges for Server {
    async fn participant_identity_changes(
        &self,
        request: ChangesRequest,
        access_token: &AccessToken,
    ) -> trc::Result<ChangesResponse<ParticipantIdentity>> {
        let view = self
            .participant_identity_view(access_token, request.account_id.document_id())
            .await?;
        let identities = self
            .store()
            .get_value::<Archive<ArchiveBytes>>(ValueKey::property(
                view.account_id(),
                Collection::Principal,
                0,
                PrincipalField::ParticipantIdentities,
            ))
            .await
            .caused_by(trc::location!())?
            .map(|archive| archive.deserialize::<ParticipantIdentities>())
            .transpose()
            .caused_by(trc::location!())?
            .unwrap_or_default();
        let since = view
            .change_id_since(&request.since_state)
            .ok_or_else(|| trc::JmapEvent::CannotCalculateChanges.into_err())?;
        let max_changes = request.page_size(self.core.jmap.changes_max_results)?;

        let changes = identities
            .changes_since(since, max_changes)
            .ok_or_else(|| trc::JmapEvent::CannotCalculateChanges.into_err())?;

        Ok(ChangesResponse {
            account_id: request.account_id,
            old_state: request.since_state,
            new_state: view.state(changes.new_change_id),
            has_more_changes: changes.has_more_changes,
            created: changes.created.into_iter().map(Id::from).collect(),
            updated: changes.updated.into_iter().map(Id::from).collect(),
            destroyed: changes.destroyed.into_iter().map(Id::from).collect(),
            updated_properties: None,
        })
    }
}
