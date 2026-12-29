/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{
    api::set::{RecordOutcome, SetFailure},
    registry::{
        mapping::{RegistryGetResponse, RegistrySetResponse},
        patch::{PatchObject, PatchOptions},
    },
};
use common::{
    config::smtp::queue::QueueName,
    ipc::{QueueEvent, QueueNames, QueueRefresh},
};
use edit::EditMessage;
use jmap_proto::error::set::SetError;
use query::QueueListing;
use registry::{
    jmap::{IntoValue, JmapValue},
    schema::prelude::Property,
};
use smtp::queue::{Message, MessageWrapper, Status, spool::SmtpSpool};
use std::mem;
use types::id::Id;
use view::QueuedView;

mod edit;
mod query;
mod view;

impl RegistrySetResponse<'_> {
    pub(crate) async fn queued_messages(mut self) -> trc::Result<Self> {
        self.fail_all_create("Queued messages cannot be created");

        let mut refresh_queues = QueueNames::default();
        let updated = self.update_queued_messages(&mut refresh_queues).await;
        if !refresh_queues.is_empty() {
            let _ = self
                .server
                .inner
                .ipc
                .queue_tx
                .send(QueueEvent::Refresh(QueueRefresh::Queues(refresh_queues)))
                .await;
        }
        updated?;

        for id in mem::take(&mut self.destroy) {
            let result = self.destroy_queued_message(id.id()).await;
            self.response.record_destroy(id, result)?;
        }

        Ok(self)
    }

    async fn update_queued_messages(&mut self, refresh_queues: &mut QueueNames) -> trc::Result<()> {
        for (id, value) in mem::take(&mut self.update) {
            let result = self
                .update_queued_message(id.id(), value)
                .await
                .map(|queues| {
                    refresh_queues.merge(&queues);
                    None
                });
            self.response.record_update(id, result)?;
        }
        Ok(())
    }

    async fn update_queued_message(
        &self,
        queue_id: u64,
        value: JmapValue<'_>,
    ) -> Result<QueueNames, SetFailure<Property>> {
        let archive = self
            .server
            .read_message_archive(queue_id)
            .await?
            .ok_or_else(SetError::not_found)?;
        let archived_message = archive.to_unarchived::<Message>()?;
        // SPDX-SnippetBegin
        // SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
        // SPDX-License-Identifier: LicenseRef-SEL
        #[cfg(feature = "enterprise")]
        if self
            .access_token
            .tenant_id()
            .is_some_and(|tenant_id| !archived_message.inner.has_tenant(tenant_id))
        {
            return Err(SetError::not_found().into());
        }
        // SPDX-SnippetEnd

        let mut requested = archived_message.inner.queued_message(queue_id);
        requested.next_retry = None;
        requested.update_from(value, PatchOptions::default())?;

        let mut message = archived_message.deserialize()?;
        let prev_events = message.next_events();
        let Some(modified_rcpts) = message.apply_request(requested)? else {
            return Ok(QueueNames::default());
        };

        let queues = message
            .recipients
            .iter()
            .map(|rcpt| rcpt.queue)
            .collect::<QueueNames>();
        let has_pending = message.recipients.iter().any(|recipient| {
            matches!(
                recipient.status,
                Status::TemporaryFailure(_) | Status::Scheduled
            )
        });
        let message = MessageWrapper::new(message, queue_id, QueueName::default());
        let status = if has_pending {
            message
                .save_registry_changes(self.server, prev_events, modified_rcpts)
                .await
        } else {
            message
                .remove_registry(self.server, prev_events, archive.version)
                .await
        };
        match status.failure("Queue update operation failed") {
            Some(description) => Err(SetError::forbidden().with_description(description).into()),
            None => Ok(queues),
        }
    }

    async fn destroy_queued_message(&self, queue_id: u64) -> Result<(), SetFailure<Property>> {
        let (message, version) = self
            .server
            .read_message_versioned(queue_id, QueueName::default())
            .await
            .ok_or_else(SetError::not_found)?;
        // SPDX-SnippetBegin
        // SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
        // SPDX-License-Identifier: LicenseRef-SEL
        #[cfg(feature = "enterprise")]
        if self
            .access_token
            .tenant_id()
            .is_some_and(|tenant_id| !message.message.has_tenant(tenant_id))
        {
            return Err(SetError::not_found().into());
        }
        // SPDX-SnippetEnd

        let prev_events = message.message.next_events();
        match message
            .remove_registry(self.server, prev_events, version)
            .await
            .failure("Queue delete operation failed")
        {
            Some(description) => Err(SetError::forbidden().with_description(description).into()),
            None => Ok(()),
        }
    }
}

impl RegistryGetResponse<'_> {
    pub(crate) async fn queued_messages(mut self) -> trc::Result<Self> {
        let client_ids = self.ids.is_some();
        let ids = if let Some(ids) = self.ids.take() {
            ids
        } else {
            self.server
                .queued_ids(self.server.core.jmap.get_max_objects)
                .await?
                .into_iter()
                .map(Id::from)
                .collect()
        };

        // SPDX-SnippetBegin
        // SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
        // SPDX-License-Identifier: LicenseRef-SEL
        #[cfg(feature = "enterprise")]
        let tenant_id = self.access_token.tenant_id();
        // SPDX-SnippetEnd

        for id in ids {
            let Some(message_archive) = self.server.read_message_archive(id.id()).await? else {
                if client_ids {
                    self.not_found(id);
                }
                continue;
            };
            let message_in = message_archive.unarchive::<Message>()?;
            // SPDX-SnippetBegin
            // SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
            // SPDX-License-Identifier: LicenseRef-SEL
            #[cfg(feature = "enterprise")]
            if tenant_id.is_some_and(|tenant_id| !message_in.has_tenant(tenant_id)) {
                if client_ids {
                    self.not_found(id);
                }
                continue;
            }
            // SPDX-SnippetEnd
            self.insert(id, message_in.queued_message(id.id()).into_value());
        }

        Ok(self)
    }
}
