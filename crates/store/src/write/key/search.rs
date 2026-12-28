/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::KeySerializer;
use crate::{
    Subspace, U16_LEN, U32_LEN, U64_LEN, ValueKey,
    search::{GLOBAL_BUCKET_SHIFT, SearchField},
    write::{AnyKey, QueueDocumentId, SearchIndex, SearchIndexClass, ValueClass},
};

impl SearchIndexClass {
    pub const QUEUE_CONTROL: u8 = u8::MAX;
    pub const CONTROL_INDEX: u8 = 0x00;
    pub const CONTROL_STATUS: u8 = 0x01;

    pub(super) fn write_key(&self, serializer: &mut KeySerializer<&mut Vec<u8>>, document_id: u32) {
        match self {
            SearchIndexClass::Term {
                index,
                account_id,
                field,
                term,
                block_id,
            } => serializer
                .write(index.to_u8())
                .write(*account_id)
                .write(index.term_group(*field))
                .write(term.as_key())
                .write(term.len() as u8)
                .write(*field)
                .write(*block_id),
            SearchIndexClass::Document {
                index,
                account_id,
                document_id,
            } => serializer
                .write(index.to_u8())
                .write(*account_id)
                .write(*document_id),
            SearchIndexClass::GlobalTerm {
                index,
                field,
                term,
                block_id,
            } => serializer
                .write(index.to_u8())
                .write(*field)
                .write(term.as_key())
                .write(term.len() as u8)
                .write(*block_id),
            SearchIndexClass::GlobalDocument { index, document_id } => {
                serializer.write(index.to_u8()).write(*document_id)
            }
            SearchIndexClass::GlobalDocumentId { index, block_id } => serializer
                .write(index.to_u8())
                .write(SearchField::Id.u8_id())
                .write(*block_id),
            SearchIndexClass::Queue {
                index,
                id_prefix,
                id_suffix,
                created_at,
            } => serializer
                .write(index.to_u8())
                .write(*id_prefix)
                .write(id_suffix.resolve(document_id))
                .write(*created_at),
            SearchIndexClass::QueueIndex { index, partition } => serializer
                .write(SearchIndexClass::QUEUE_CONTROL)
                .write(index.to_u8())
                .write(*partition)
                .write(SearchIndexClass::CONTROL_INDEX),
            SearchIndexClass::QueueStatus { index, partition } => serializer
                .write(SearchIndexClass::QUEUE_CONTROL)
                .write(index.to_u8())
                .write(*partition)
                .write(SearchIndexClass::CONTROL_STATUS),
        };
    }

    pub(super) fn key_len(&self) -> usize {
        match self {
            SearchIndexClass::Term { term, .. } => U32_LEN + term.key_len() + U16_LEN + 4,
            SearchIndexClass::Document { .. } => (U32_LEN * 2) + 1,
            SearchIndexClass::GlobalTerm { term, .. } => term.key_len() + U16_LEN + 3,
            SearchIndexClass::GlobalDocument { .. } => U64_LEN + 1,
            SearchIndexClass::GlobalDocumentId { .. } => U16_LEN + 2,
            SearchIndexClass::Queue { .. } => (U32_LEN * 2) + U64_LEN + 1,
            SearchIndexClass::QueueIndex { .. } | SearchIndexClass::QueueStatus { .. } => {
                U32_LEN + 3
            }
        }
    }

    pub(super) fn subspace(&self) -> Subspace {
        match self {
            SearchIndexClass::Term { .. }
            | SearchIndexClass::GlobalTerm { .. }
            | SearchIndexClass::GlobalDocumentId { .. } => Subspace::SearchTerm,
            SearchIndexClass::Document { .. } | SearchIndexClass::GlobalDocument { .. } => {
                Subspace::SearchDocument
            }
            SearchIndexClass::Queue { .. }
            | SearchIndexClass::QueueIndex { .. }
            | SearchIndexClass::QueueStatus { .. } => Subspace::SearchQueue,
        }
    }

    pub fn control_range(
        from: (SearchIndex, u32),
        to: Option<(SearchIndex, u32)>,
    ) -> (AnyKey<Vec<u8>>, AnyKey<Vec<u8>>) {
        let begin = KeySerializer::new(U32_LEN + 3)
            .write(Self::QUEUE_CONTROL)
            .write(from.0.to_u8())
            .write(from.1)
            .write(Self::CONTROL_INDEX)
            .finalize();
        let end = match to {
            Some((index, partition)) => KeySerializer::new(U32_LEN + 3)
                .write(Self::QUEUE_CONTROL)
                .write(index.to_u8())
                .write(partition)
                .write(u8::MAX)
                .finalize(),
            None => KeySerializer::new(2)
                .write(Self::QUEUE_CONTROL)
                .write(u8::MAX)
                .finalize(),
        };

        (
            AnyKey {
                subspace: Subspace::SearchQueue,
                key: begin,
            },
            AnyKey {
                subspace: Subspace::SearchQueue,
                key: end,
            },
        )
    }

    pub fn queue_range(index: SearchIndex, partition: u32) -> (Self, Self) {
        let (from_prefix, to_prefix) = if matches!(index, SearchIndex::Tracing) {
            let bucket = partition << (GLOBAL_BUCKET_SHIFT - 32);
            (bucket, bucket | ((1 << (GLOBAL_BUCKET_SHIFT - 32)) - 1))
        } else {
            (partition, partition)
        };

        (
            SearchIndexClass::Queue {
                index,
                id_prefix: from_prefix,
                id_suffix: QueueDocumentId::Assigned(0),
                created_at: 0,
            },
            SearchIndexClass::Queue {
                index,
                id_prefix: to_prefix,
                id_suffix: QueueDocumentId::Assigned(u32::MAX),
                created_at: u64::MAX,
            },
        )
    }

    pub fn queue_partition(index: SearchIndex, id_prefix: u32) -> u32 {
        if matches!(index, SearchIndex::Tracing) {
            id_prefix >> (GLOBAL_BUCKET_SHIFT - 32)
        } else {
            id_prefix
        }
    }
}

impl From<SearchIndexClass> for ValueClass {
    fn from(value: SearchIndexClass) -> Self {
        ValueClass::SearchIndex(value)
    }
}

impl From<SearchIndexClass> for ValueKey<ValueClass> {
    fn from(value: SearchIndexClass) -> Self {
        ValueKey {
            account_id: 0,
            collection: 0,
            document_id: 0,
            class: ValueClass::SearchIndex(value),
        }
    }
}

impl SearchIndex {
    pub fn to_u8(&self) -> u8 {
        match self {
            SearchIndex::Email => 0,
            SearchIndex::Calendar => 1,
            SearchIndex::Contacts => 2,
            SearchIndex::File => 3,
            SearchIndex::Tracing => 4,
            SearchIndex::InMemory => unreachable!(),
        }
    }

    pub fn try_from_u8(value: u8) -> Option<Self> {
        match value {
            0 => Some(SearchIndex::Email),
            1 => Some(SearchIndex::Calendar),
            2 => Some(SearchIndex::Contacts),
            3 => Some(SearchIndex::File),
            4 => Some(SearchIndex::Tracing),
            _ => None,
        }
    }

    pub fn name(&self) -> &'static str {
        match self {
            SearchIndex::Email => "email",
            SearchIndex::Calendar => "calendar",
            SearchIndex::Contacts => "contacts",
            SearchIndex::File => "file",
            SearchIndex::Tracing => "tracing",
            SearchIndex::InMemory => "in_memory",
        }
    }

    pub fn try_from_str(value: &str) -> Option<Self> {
        match value {
            "email" => Some(SearchIndex::Email),
            "calendar" => Some(SearchIndex::Calendar),
            "contacts" => Some(SearchIndex::Contacts),
            "file" => Some(SearchIndex::File),
            "tracing" => Some(SearchIndex::Tracing),
            _ => None,
        }
    }
}
