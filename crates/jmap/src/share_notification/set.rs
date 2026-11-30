/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::changes::state::StateManager;
use common::Server;
use jmap_proto::{
    error::set::SetError,
    method::set::{SetRequest, SetResponse},
    object::share_notification::ShareNotification,
    types::state::State,
};
use store::{
    LogKey,
    write::{BatchBuilder, ValueClass},
};
use trc::AddContext;
use types::collection::SyncCollection;

pub trait ShareNotificationSet: Sync + Send {
    fn share_notification_set(
        &self,
        request: SetRequest<'_, ShareNotification>,
    ) -> impl Future<Output = trc::Result<SetResponse<ShareNotification>>> + Send;
}

impl ShareNotificationSet for Server {
    async fn share_notification_set(
        &self,
        mut request: SetRequest<'_, ShareNotification>,
    ) -> trc::Result<SetResponse<ShareNotification>> {
        let account_id = request.account_id.document_id();
        let mut response = SetResponse::from_request(&request, self.core.jmap.set_max_objects)?
            .with_state(
                self.assert_state(
                    account_id,
                    SyncCollection::ShareNotification,
                    &request.if_in_state,
                )
                .await?,
            );

        for (id, _) in request.unwrap_create() {
            response.not_created.append(
                id,
                SetError::forbidden().with_description("Cannot create share notifications."),
            );
        }

        // Process updates
        for (id, _) in request.unwrap_update() {
            response.not_updated.append(
                id,
                SetError::forbidden().with_description("Cannot update share notifications."),
            );
        }

        // Process deletions
        let mut batch = BatchBuilder::new();
        batch.with_account_id(account_id);
        for id in response.collect_will_destroy(request.unwrap_destroy()) {
            if !self
                .store()
                .key_exists(LogKey {
                    account_id,
                    collection: SyncCollection::ShareNotification.into(),
                    change_id: id.id(),
                })
                .await
                .caused_by(trc::location!())?
            {
                response.not_destroyed.append(id, SetError::not_found());
                continue;
            }
            batch.clear(ValueClass::ShareNotification {
                notification_id: id.id(),
                notify_account_id: account_id,
            });
            response.destroyed.push(id);
        }

        // Write changes
        if !batch.is_empty() {
            self.commit_batch(batch).await.caused_by(trc::location!())?;
            if let Some(State::Exact(newest_id)) = response.old_state
                && response.destroyed.iter().any(|id| id.id() == newest_id)
            {
                response.new_state = self
                    .get_state(account_id, SyncCollection::ShareNotification)
                    .await?
                    .into();
            }
        }

        Ok(response)
    }
}
