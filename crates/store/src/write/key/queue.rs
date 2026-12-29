/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::{CounterKind, KeySerializer};
use crate::{
    Subspace, U64_LEN,
    write::{QueueClass, QueueEvent},
};
use utils::hash128::Hash128;

impl QueueClass {
    pub(super) fn write_key(&self, serializer: &mut KeySerializer<&mut Vec<u8>>) {
        match self {
            QueueClass::Message(queue_id) => serializer.write(*queue_id),
            QueueClass::MessageEvent(event) => serializer
                .write(event.queue_name.as_slice())
                .write(event.due)
                .write(event.queue_id),
            // SPDX-SnippetBegin
            // SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
            // SPDX-License-Identifier: LicenseRef-SEL
            #[cfg(feature = "enterprise")]
            QueueClass::TenantMessage {
                tenant_id,
                queue_id,
            } => serializer
                .write(QueueEvent::TENANT_INDEX_QUEUE.as_slice())
                .write(u64::from(*tenant_id))
                .write(*queue_id),
            // SPDX-SnippetEnd
            QueueClass::QuotaCount(key) => serializer
                .write(CounterKind::QueueQuotaCount.byte())
                .write(*key),
            QueueClass::QuotaSize(key) => serializer
                .write(CounterKind::QueueQuotaSize.byte())
                .write(*key),
        };
    }

    pub(super) fn key_len(&self) -> usize {
        match self {
            QueueClass::Message(_) => U64_LEN,
            QueueClass::MessageEvent(_) => QueueEvent::KEY_LEN,
            // SPDX-SnippetBegin
            // SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
            // SPDX-License-Identifier: LicenseRef-SEL
            #[cfg(feature = "enterprise")]
            QueueClass::TenantMessage { .. } => QueueEvent::KEY_LEN,
            // SPDX-SnippetEnd
            QueueClass::QuotaCount(_) | QueueClass::QuotaSize(_) => Hash128::LEN + 1,
        }
    }

    pub(super) fn subspace(&self) -> Subspace {
        match self {
            QueueClass::Message(_) => Subspace::QueueMessage,
            QueueClass::MessageEvent(_) => Subspace::QueueEvent,
            // SPDX-SnippetBegin
            // SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
            // SPDX-License-Identifier: LicenseRef-SEL
            #[cfg(feature = "enterprise")]
            QueueClass::TenantMessage { .. } => Subspace::QueueEvent,
            // SPDX-SnippetEnd
            QueueClass::QuotaCount(_) | QueueClass::QuotaSize(_) => Subspace::Counter,
        }
    }
}

impl QueueEvent {
    pub const KEY_LEN: usize = U64_LEN * 3;
    pub const TENANT_INDEX_QUEUE: [u8; 8] = [u8::MAX; 8];
    pub const LAST_QUEUE: [u8; 8] = (u64::MAX - 1).to_be_bytes();

    pub fn deserialize(key: &[u8]) -> trc::Result<Self> {
        if let Some((queue_name, rest)) = key.split_first_chunk::<U64_LEN>()
            && let Some((due, rest)) = rest.split_first_chunk::<U64_LEN>()
            && let Some((queue_id, [])) = rest.split_first_chunk::<U64_LEN>()
        {
            Ok(QueueEvent {
                due: u64::from_be_bytes(*due),
                queue_id: u64::from_be_bytes(*queue_id),
                queue_name: *queue_name,
            })
        } else {
            Err(trc::Error::corrupted_key(key, None, trc::location!()))
        }
    }
}
