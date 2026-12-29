/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::{CONFLICT, writer::EmailWriter};
use crate::api::set::CommitOutcome;
use email::{cache::email::MessageCacheAccess, message::delete::EmailDeletion};
use jmap_proto::{error::set::SetError, method::set::SetResponse, object::email::Email};
use store::{roaring::RoaringBitmap, write::BatchBuilder};
use trc::AddContext;
use types::{collection::SyncCollection, id::Id};

impl EmailWriter<'_> {
    pub async fn destroy(
        &mut self,
        ids: Vec<Id>,
        response: &mut SetResponse<Email>,
    ) -> trc::Result<()> {
        let mut document_ids = RoaringBitmap::new();
        let mut destroyed = Vec::with_capacity(ids.len());
        for id in ids {
            match self
                .cache
                .email_by_jmap_id(id)
                .filter(|message| self.can_read.allows(*message))
            {
                Some(message) if self.can_remove.allows_all(message) => {
                    document_ids.insert(id.document_id());
                    destroyed.push(id);
                }
                Some(_) => response.not_destroyed.append(
                    id,
                    SetError::forbidden()
                        .with_description("You are not allowed to delete this message."),
                ),
                None => response.not_destroyed.append(id, SetError::not_found()),
            }
        }
        if destroyed.is_empty() {
            return Ok(());
        }

        let mut batch = BatchBuilder::new();
        let not_destroyed = self
            .server
            .emails_delete(
                self.account_id,
                self.access_token.changed_by(),
                &mut batch,
                document_ids,
            )
            .await?;
        if !batch.is_empty() {
            match CommitOutcome::new(self.server.commit_batch(batch).await)
                .caused_by(trc::location!())?
            {
                CommitOutcome::Written(assigned_ids) => {
                    self.last_change_id =
                        Some(assigned_ids.last_change_id(self.account_id, SyncCollection::Email));
                }
                CommitOutcome::Conflict => {
                    for id in destroyed {
                        response
                            .not_destroyed
                            .append(id, SetError::forbidden().with_description(CONFLICT));
                    }
                    return Ok(());
                }
            }
        }

        for id in destroyed {
            if not_destroyed.contains(id.document_id()) {
                response.not_destroyed.append(id, SetError::not_found());
            } else {
                response.destroyed.push(id);
            }
        }
        Ok(())
    }
}
