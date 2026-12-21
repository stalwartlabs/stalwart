/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::{ArchivedEmailSubmission, EmailSubmission};
use common::storage::index::{
    IndexValue, IndexableAndSerializableObject, IndexableObject, SerializableObject,
    serialize_object,
};
use registry::schema::enums::StorageQuota;
use store::{
    U32_LEN, U64_LEN,
    write::{
        ArchiveCompression, BatchBuilder, Compression, Dictionary, IndexPropertyClass, Slot,
        ValueClass, key::KeySerializer,
    },
};
use types::{collection::SyncCollection, field::EmailSubmissionField};

impl IndexableObject for EmailSubmission {
    fn index_values(&self) -> impl Iterator<Item = IndexValue<'_>> {
        [
            IndexValue::Property {
                field: ValueClass::IndexProperty(IndexPropertyClass::Integer {
                    property: EmailSubmissionField::Metadata.into(),
                    value: self.send_at,
                }),
                value: KeySerializer::new(U32_LEN * 3 + U64_LEN + 1)
                    .write(self.email_id)
                    .write(self.thread_id)
                    .write(self.identity_id)
                    .write(self.queue_id.unwrap_or_default())
                    .write(self.undo_status.as_index())
                    .finalize()
                    .into(),
            },
            IndexValue::LogItem {
                sync_collection: SyncCollection::EmailSubmission,
                prefix: None,
            },
            IndexValue::ObjectCount(StorageQuota::MaxEmailSubmissions),
        ]
        .into_iter()
    }
}

impl IndexableObject for &ArchivedEmailSubmission {
    fn index_values(&self) -> impl Iterator<Item = IndexValue<'_>> {
        [
            IndexValue::Property {
                field: ValueClass::IndexProperty(IndexPropertyClass::Integer {
                    property: EmailSubmissionField::Metadata.into(),
                    value: self.send_at.to_native(),
                }),
                value: KeySerializer::new(U32_LEN * 3 + U64_LEN + 1)
                    .write(self.email_id.to_native())
                    .write(self.thread_id.to_native())
                    .write(self.identity_id.to_native())
                    .write(self.queue_id.as_ref().map(u64::from).unwrap_or_default())
                    .write(self.undo_status.as_index())
                    .finalize()
                    .into(),
            },
            IndexValue::LogItem {
                sync_collection: SyncCollection::EmailSubmission,
                prefix: None,
            },
            IndexValue::ObjectCount(StorageQuota::MaxEmailSubmissions),
        ]
        .into_iter()
    }
}

impl IndexableAndSerializableObject for EmailSubmission {
    fn is_versioned() -> bool {
        false
    }
}

impl ArchiveCompression for EmailSubmission {
    const COMPRESSION: Compression = Compression::Zstd(Some(Dictionary::Common));
}

impl SerializableObject for EmailSubmission {
    fn serialize_into(self, batch: &mut BatchBuilder, pending_id: Option<Slot>) -> trc::Result<()> {
        serialize_object(self, batch, pending_id)
    }
}
