/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use common::{Server, ipc::PushEvent};
use email::push::PushSubscriptions;
use std::future::Future;
use store::{
    Serialize, ValueKey,
    write::{Archive, ArchiveBytes, Archiver, BatchBuilder},
};
use trc::{AddContext, ServerEvent};
use types::{collection::Collection, field::PrincipalField};

pub(super) trait StoredPushSubscriptions: Sized {
    fn archive(
        server: &Server,
        account_id: u32,
    ) -> impl Future<Output = trc::Result<Option<Archive<ArchiveBytes>>>> + Send;

    fn replace(
        self,
        server: &Server,
        account_id: u32,
        previous: Option<Archive<ArchiveBytes>>,
    ) -> impl Future<Output = trc::Result<()>> + Send;
}

impl StoredPushSubscriptions for PushSubscriptions {
    async fn archive(
        server: &Server,
        account_id: u32,
    ) -> trc::Result<Option<Archive<ArchiveBytes>>> {
        server
            .store()
            .get_value::<Archive<ArchiveBytes>>(ValueKey::property(
                account_id,
                Collection::Principal,
                0,
                PrincipalField::PushSubscriptions,
            ))
            .await
    }

    async fn replace(
        self,
        server: &Server,
        account_id: u32,
        previous: Option<Archive<ArchiveBytes>>,
    ) -> trc::Result<()> {
        let mut batch = BatchBuilder::new();
        if previous.is_none() {
            batch
                .with_account_id(u32::MAX)
                .with_collection(Collection::Principal)
                .with_document(account_id)
                .tag(PrincipalField::PushSubscriptions);
        } else if self.subscriptions.is_empty() {
            batch
                .with_account_id(u32::MAX)
                .with_collection(Collection::Principal)
                .with_document(account_id)
                .untag(PrincipalField::PushSubscriptions);
        }

        batch
            .with_account_id(account_id)
            .with_collection(Collection::Principal)
            .with_document(0);
        if let Some(previous) = previous {
            batch.assert_value(PrincipalField::PushSubscriptions, previous);
        }
        if self.subscriptions.is_empty() {
            batch.clear(PrincipalField::PushSubscriptions);
        } else {
            batch.set(
                PrincipalField::PushSubscriptions,
                Archiver::new(self)
                    .serialize()
                    .caused_by(trc::location!())?,
            );
        }
        server
            .commit_batch(batch)
            .await
            .caused_by(trc::location!())?;

        if server
            .inner
            .ipc
            .push_tx
            .send(PushEvent::PushServerUpdate {
                account_id,
                broadcast: true,
            })
            .await
            .is_err()
        {
            trc::event!(
                Server(ServerEvent::ThreadError),
                Details = "Error sending push updates.",
                CausedBy = trc::location!()
            );
        }

        Ok(())
    }
}
