/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use common::config::smtp::queue::QueueExpiry as StoredExpiry;
use jmap_proto::error::set::SetError;
use registry::{
    schema::{
        prelude::Property,
        structs::{QueueExpiry, QueuedMessage, QueuedRecipient, RecipientStatus},
    },
    types::datetime::UTCDateTime,
};
use smtp::queue::{self, ErrorDetails, Message, Recipient, Schedule, Status};
use store::ahash::AHashSet;

pub(super) trait EditMessage {
    fn apply_request(
        &mut self,
        requested: QueuedMessage,
    ) -> Result<Option<AHashSet<usize>>, SetError<Property>>;
}

trait EditRecipient {
    fn apply_request(
        &mut self,
        requested: &QueuedRecipient,
        created: u64,
        next_retry: Option<UTCDateTime>,
    ) -> bool;
}

impl EditMessage for Message {
    fn apply_request(
        &mut self,
        requested: QueuedMessage,
    ) -> Result<Option<AHashSet<usize>>, SetError<Property>> {
        let mut modified_rcpts = AHashSet::new();
        let mut has_changes = false;
        if self.env_id.as_deref() != requested.env_id.as_deref() {
            self.env_id = requested.env_id.map(Into::into);
            has_changes = true;
        }
        if self.priority as i64 != requested.priority {
            self.priority = requested.priority as i16;
            has_changes = true;
        }

        for (idx, rcpt) in self.recipients.iter_mut().enumerate() {
            if !requested
                .recipients
                .iter()
                .any(|(address, _)| address.as_str() == rcpt.address.as_ref())
            {
                rcpt.status = Status::PermanentFailure(Box::new(ErrorDetails {
                    entity: "localhost".into(),
                    details: queue::Error::Io("Delivery canceled.".into()),
                }));
                modified_rcpts.insert(idx);
            }
        }

        for (address, requested_rcpt) in &requested.recipients {
            let (idx, rcpt) = self
                .recipients
                .iter_mut()
                .enumerate()
                .find(|(_, rcpt)| rcpt.address.as_ref() == address.as_str())
                .ok_or_else(|| {
                    SetError::invalid_properties()
                        .with_description(format!("Recipient '{address}' does not exist"))
                })?;
            if rcpt.apply_request(requested_rcpt, self.created, requested.next_retry) {
                modified_rcpts.insert(idx);
            }
        }

        Ok((has_changes || !modified_rcpts.is_empty()).then_some(modified_rcpts))
    }
}

impl EditRecipient for Recipient {
    fn apply_request(
        &mut self,
        requested: &QueuedRecipient,
        created: u64,
        next_retry: Option<UTCDateTime>,
    ) -> bool {
        let mut has_changes = false;
        if requested.orcpt.as_deref() != self.orcpt.as_deref() {
            self.orcpt = requested.orcpt.as_deref().map(Into::into);
            has_changes = true;
        }

        let expires = match &requested.expires {
            QueueExpiry::Ttl(ttl) => {
                StoredExpiry::Ttl((ttl.expires_at.timestamp() as u64).saturating_sub(created))
            }
            QueueExpiry::Attempts(attempts) => {
                StoredExpiry::Attempts(attempts.expires_attempts as u32)
            }
        };
        if expires != self.expires {
            self.expires = expires;
            has_changes = true;
        }

        for (due, count, schedule) in [
            (requested.retry_due, requested.retry_count, &mut self.retry),
            (
                requested.notify_due,
                requested.notify_count,
                &mut self.notify,
            ),
        ] {
            let requested = Schedule {
                due: due.timestamp() as u64,
                inner: count as u32,
            };
            if requested != *schedule {
                *schedule = requested;
                has_changes = true;
            }
        }

        if let Some(next_retry) = next_retry
            && !matches!(self.status, Status::PermanentFailure(_))
        {
            let due = next_retry.timestamp() as u64;
            if self.retry.due != due {
                self.retry.due = due;
                has_changes = true;
            }
        }

        if matches!(requested.status, RecipientStatus::Scheduled)
            && !matches!(self.status, Status::Scheduled)
        {
            self.status = Status::Scheduled;
            has_changes = true;
        }

        has_changes
    }
}
