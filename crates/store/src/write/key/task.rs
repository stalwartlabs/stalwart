/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::KeySerializer;
use crate::{
    U16_LEN, U64_LEN,
    write::{TaskDue, TaskQueueClass},
};
use registry::{
    schema::{enums::TaskType, structs::TaskStatus},
    types::EnumImpl,
};

impl TaskQueueClass {
    pub const KIND_TASK: u8 = 0x00;
    pub const KIND_DUE: u8 = 0x01;
    pub const DUE_RETRY: u8 = 0x01;
    pub const DUE_STALLED: u8 = 0x02;

    pub(super) fn write_key(
        &self,
        serializer: &mut KeySerializer<&mut Vec<u8>>,
        account_id: u32,
        document_id: u32,
    ) {
        match self {
            TaskQueueClass::Task { id } => serializer
                .write(TaskQueueClass::KIND_TASK)
                .write(id.resolve(account_id, document_id)),
            TaskQueueClass::Due { id, typ, due } => serializer
                .write(TaskQueueClass::KIND_DUE)
                .write(*typ as u16)
                .write(*due)
                .write(id.resolve(account_id, document_id)),
        };
    }

    pub(super) fn key_len(&self) -> usize {
        match self {
            TaskQueueClass::Task { .. } => U64_LEN + 1,
            TaskQueueClass::Due { .. } => (U64_LEN * 2) + U16_LEN + 1,
        }
    }

    pub fn due_marker(status: &TaskStatus) -> Option<u8> {
        match status {
            TaskStatus::Retry(_) => Some(Self::DUE_RETRY),
            TaskStatus::Stalled(_) => Some(Self::DUE_STALLED),
            TaskStatus::Pending(_) | TaskStatus::Failed(_) => None,
        }
    }

    #[inline]
    pub fn due_marker_of(value: &[u8]) -> Option<u8> {
        value.first().copied()
    }
}

impl TaskDue {
    pub fn deserialize(key: &[u8]) -> trc::Result<Self> {
        if let Some((&TaskQueueClass::KIND_DUE, rest)) = key.split_first()
            && let Some((typ, rest)) = rest.split_first_chunk::<U16_LEN>()
            && let Some((due, id)) = rest.split_first_chunk::<U64_LEN>()
            && let Ok(id) = <[u8; U64_LEN]>::try_from(id)
            && let Some(typ) = TaskType::from_id(u16::from_be_bytes(*typ))
        {
            Ok(TaskDue {
                typ,
                due: u64::from_be_bytes(*due),
                id: u64::from_be_bytes(id),
            })
        } else {
            Err(trc::Error::corrupted_key(key, None, trc::location!()))
        }
    }
}
