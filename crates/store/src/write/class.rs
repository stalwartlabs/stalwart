/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::metadata::MetadataClass;
use crate::Subspace;
use registry::schema::{
    enums::{StorageQuota, TaskType},
    structs::Task,
};
use types::{
    blob_hash::BlobHash,
    collection::{ChangeGroup, Collection},
    field::{
        CalendarEventField, CalendarNotificationField, ContactField, EmailField,
        EmailSubmissionField, Field, MailboxField, PrincipalField, SieveField,
    },
    id::Id,
};
use utils::{cheeky_hash::CheekyHash, hash128::Hash128};
use xxhash_rust::xxh3::xxh3_64;

const _: () = assert!(std::mem::size_of::<ValueClass>() <= 48);

pub const MAX_ACCOUNT_ID: u32 = (1 << 30) - 1;
const DERIVED_ID_KIND: u64 = 0b11 << 62;
const SINGLETON_ID_MARKER: u64 = 0b01 << 62;
const TARGET_ID_MARKER: u64 = 0b10 << 62;
const SHARED_OBJECT_ID_MARKER: u64 = 0b11 << 62;
const SHARED_OBJECT_WINDOW_MASK: u64 = (1 << 56) - 1;

#[derive(Debug, PartialEq, Clone, Eq, Hash)]
pub enum ValueClass {
    Property(u8),
    Immutable(u8),
    IndexProperty(IndexPropertyClass),
    MailboxUid,
    Acl(u32),
    TaskQueue(TaskQueueClass),
    Blob(BlobOp),
    Registry(RegistryClass),
    Queue(QueueClass),
    Telemetry(TelemetryClass),
    SearchIndex(SearchIndexClass),
    Any(AnyClass),
    ShareNotification {
        notification_id: u64,
        notify_account_id: u32,
    },
    DocumentId,
    ChangeId(ChangeGroup),
    Quota,
    ObjectCount(StorageQuota),
    // SPDX-SnippetBegin
    // SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
    // SPDX-License-Identifier: LicenseRef-SEL
    #[cfg(feature = "enterprise")]
    TenantQuota(u32),
    // SPDX-SnippetEnd
    NodeId(u16),
    Metadata(MetadataClass),
}

#[derive(Debug, PartialEq, Clone, Eq, Hash)]
pub enum IndexPropertyClass {
    Hash { property: u8, hash: Hash128 },
    Integer { property: u8, value: u64 },
}

#[derive(Debug, PartialEq, Clone, Copy, Eq, Hash)]
pub enum SearchIndexClass {
    Term {
        index: SearchIndex,
        account_id: u32,
        field: u8,
        term: CheekyHash,
        block_id: u16,
    },
    Document {
        index: SearchIndex,
        account_id: u32,
        document_id: u32,
    },
    GlobalTerm {
        index: SearchIndex,
        field: u8,
        term: CheekyHash,
        block_id: u16,
    },
    GlobalDocument {
        index: SearchIndex,
        document_id: u64,
    },
    GlobalDocumentId {
        index: SearchIndex,
        block_id: u16,
    },
    Queue {
        index: SearchIndex,
        id_prefix: u32,
        id_suffix: QueueDocumentId,
        created_at: u64,
    },
    QueueIndex {
        index: SearchIndex,
        partition: u32,
    },
    QueueStatus {
        index: SearchIndex,
        partition: u32,
    },
}

#[derive(Debug, PartialEq, Clone, Copy, Eq, Hash)]
pub enum SearchIndex {
    Email,
    Calendar,
    Contacts,
    File,
    Tracing,
    InMemory,
}

#[derive(Debug, PartialEq, Clone, Copy, Eq, Hash)]
pub enum QueueDocumentId {
    Assigned(u32),
    Current,
}

#[derive(Debug, PartialEq, Clone, Eq, Hash)]
pub enum TaskQueueClass {
    Task { id: TaskId },
    Due { id: TaskId, typ: TaskType, due: u64 },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TaskDue {
    pub typ: TaskType,
    pub due: u64,
    pub id: u64,
}

#[derive(Debug, PartialEq, Clone, Copy, Eq, Hash)]
pub enum TaskId {
    Assigned(u64),
    Document,
    DocumentTarget(u32),
}

#[derive(Debug, PartialEq, Clone, Eq, Hash)]
pub struct AnyClass {
    pub subspace: Subspace,
    pub key: Vec<u8>,
}

#[derive(Debug, PartialEq, Clone, Eq, Hash)]
pub struct AnyKey<T: AsRef<[u8]>> {
    pub subspace: Subspace,
    pub key: T,
}

#[derive(Debug, PartialEq, Clone, Eq, Hash)]
pub enum RegistryClass {
    Item {
        object_id: u16,
        item_id: u64,
    },
    Reference {
        to_object_id: u16,
        to_item_id: u64,
        from_object_id: u16,
        from_item_id: u64,
    },
    Index {
        index_id: u16,
        object_id: u16,
        item_id: u64,
        key: Vec<u8>,
    },
    IndexId {
        object_id: u16,
        item_id: u64,
    },
    PrimaryKey {
        object_id: Option<u16>,
        index_id: u16,
        key: Vec<u8>,
    },
    IdCounter {
        object_id: u16,
    },
}

#[derive(Debug, PartialEq, Clone, Eq, Hash)]
pub enum QueueClass {
    Message(u64),
    MessageEvent(QueueEvent),
    // SPDX-SnippetBegin
    // SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
    // SPDX-License-Identifier: LicenseRef-SEL
    #[cfg(feature = "enterprise")]
    TenantMessage {
        tenant_id: u32,
        queue_id: u64,
    },
    // SPDX-SnippetEnd
    QuotaCount(Hash128),
    QuotaSize(Hash128),
}

#[derive(Debug, PartialEq, Clone, Eq, Hash)]
pub struct QueueEvent {
    pub due: u64,
    pub queue_id: u64,
    pub queue_name: [u8; 8],
}

#[derive(Debug, PartialEq, Clone, Eq, Hash)]
pub enum TelemetryClass {
    Span(u64),
    Metric(u64),
}

#[derive(Debug, PartialEq, Clone, Eq, Hash)]
pub enum BlobOp {
    Commit { hash: BlobHash },
    Link { hash: BlobHash, to: BlobLink },
}

#[derive(Debug, PartialEq, Clone, Eq, Hash)]
pub enum BlobLink {
    Id { id: u64 },
    Document,
    Temporary { until: u64 },
}

impl AsRef<ValueClass> for ValueClass {
    fn as_ref(&self) -> &ValueClass {
        self
    }
}

impl From<ContactField> for ValueClass {
    fn from(value: ContactField) -> Self {
        ValueClass::Property(value.into())
    }
}

impl From<CalendarEventField> for ValueClass {
    fn from(value: CalendarEventField) -> Self {
        ValueClass::Property(value.into())
    }
}

impl From<CalendarNotificationField> for ValueClass {
    fn from(value: CalendarNotificationField) -> Self {
        ValueClass::Property(value.into())
    }
}

impl From<EmailField> for ValueClass {
    fn from(value: EmailField) -> Self {
        match value {
            EmailField::Metadata | EmailField::SortKeys => ValueClass::Immutable(value.into()),
            _ => ValueClass::Property(value.into()),
        }
    }
}

impl From<MailboxField> for ValueClass {
    fn from(value: MailboxField) -> Self {
        match value {
            MailboxField::UidCounter => ValueClass::MailboxUid,
            _ => ValueClass::Property(value.into()),
        }
    }
}

impl From<PrincipalField> for ValueClass {
    fn from(value: PrincipalField) -> Self {
        ValueClass::Property(value.into())
    }
}

impl From<SieveField> for ValueClass {
    fn from(value: SieveField) -> Self {
        ValueClass::Property(value.into())
    }
}

impl From<EmailSubmissionField> for ValueClass {
    fn from(value: EmailSubmissionField) -> Self {
        ValueClass::Property(value.into())
    }
}

impl From<Field> for ValueClass {
    fn from(value: Field) -> Self {
        ValueClass::Property(value.into())
    }
}

impl TaskId {
    #[inline(always)]
    pub fn resolve(self, account_id: u32, document_id: u32) -> u64 {
        match self {
            TaskId::Assigned(id) => id,
            TaskId::Document => {
                debug_assert!(account_id <= MAX_ACCOUNT_ID);
                Id::from_parts(account_id, document_id).id()
            }
            TaskId::DocumentTarget(target_id) => {
                TaskId::document_target(account_id, document_id, target_id)
            }
        }
    }

    pub fn document_target(account_id: u32, document_id: u32, target_id: u32) -> u64 {
        const GOLDEN_RATIO: u64 = 0x9E37_79B9_7F4A_7C15;
        const MIX_LOW: u64 = 0xBF58_476D_1CE4_E5B9;
        const MIX_HIGH: u64 = 0x94D0_49BB_1331_11EB;

        let mut hash = Id::from_parts(account_id, document_id).id().rotate_left(17)
            ^ (target_id as u64).wrapping_mul(GOLDEN_RATIO);
        hash ^= hash >> 30;
        hash = hash.wrapping_mul(MIX_LOW);
        hash ^= hash >> 27;
        hash = hash.wrapping_mul(MIX_HIGH);
        hash ^= hash >> 31;
        (hash & !DERIVED_ID_KIND) | TARGET_ID_MARKER
    }

    pub fn singleton_of(task: &Task) -> Option<u64> {
        task.singleton_key()
            .map(|(discriminant, key)| TaskId::singleton(task.object_type(), discriminant, key))
    }

    pub fn singleton(typ: TaskType, discriminant: u16, key: u64) -> u64 {
        let key =
            (u128::from(typ as u16) << 80) | (u128::from(discriminant) << 64) | u128::from(key);
        (xxh3_64(&key.to_be_bytes()) & !DERIVED_ID_KIND) | SINGLETON_ID_MARKER
    }

    pub fn shared_object(
        account_id: u32,
        collection: Collection,
        document_id: u32,
        window: u64,
    ) -> u64 {
        let key = (u128::from(Id::from_parts(account_id, document_id).id()) << 64)
            | (u128::from(u8::from(collection)) << 56)
            | u128::from(window & SHARED_OBJECT_WINDOW_MASK);
        (xxh3_64(&key.to_be_bytes()) & !DERIVED_ID_KIND) | SHARED_OBJECT_ID_MARKER
    }
}

impl From<u64> for TaskId {
    #[inline(always)]
    fn from(id: u64) -> Self {
        TaskId::Assigned(id)
    }
}

impl QueueDocumentId {
    #[inline(always)]
    pub fn resolve(self, document_id: u32) -> u32 {
        match self {
            QueueDocumentId::Assigned(document_id) => document_id,
            QueueDocumentId::Current => document_id,
        }
    }
}

impl From<u32> for QueueDocumentId {
    #[inline(always)]
    fn from(document_id: u32) -> Self {
        QueueDocumentId::Assigned(document_id)
    }
}
