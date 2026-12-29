/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::{
    AnyKey, IndexPropertyClass, QueueClass, RegistryClass, SearchIndexClass, TaskQueueClass,
    TelemetryClass, ValueClass, metadata::MetadataClass,
};
use crate::{
    ChangeLogKey, IndexKey, IndexKeyPrefix, Key, LogKey, PrivateLogKey, Subspace, U16_LEN, U32_LEN,
    U64_LEN, ValueKey, WITH_SUBSPACE, write::PRIVATE_LOG,
};
use std::{borrow::BorrowMut, convert::TryInto, mem};
use types::{
    collection::{Collection, SyncCollection},
    field::{
        CalendarEventField, CalendarNotificationField, ContactField, EmailField, Field,
        MailboxField,
    },
};
use utils::{
    codec::leb128::{Leb128, Leb128Writer},
    hash128::Hash128,
};

mod blob;
mod index_property;
mod metadata;
mod queue;
mod registry;
mod search;
mod task;

pub struct KeySerializer<B = Vec<u8>> {
    buf: B,
}

pub trait KeySerialize {
    fn to_key_bytes(&self) -> impl AsRef<[u8]>;
}

pub trait DeserializeBigEndian {
    fn deserialize_be_u16(&self, index: usize) -> trc::Result<u16>;
    fn deserialize_be_u32(&self, index: usize) -> trc::Result<u32>;
    fn deserialize_be_u64(&self, index: usize) -> trc::Result<u64>;
}

impl KeySerializer<Vec<u8>> {
    #[inline(always)]
    pub fn new(capacity: usize) -> Self {
        Self {
            buf: Vec::with_capacity(capacity),
        }
    }

    #[inline(always)]
    pub fn finalize(&mut self) -> Vec<u8> {
        mem::take(&mut self.buf)
    }
}

impl<'x> KeySerializer<&'x mut Vec<u8>> {
    #[inline(always)]
    pub fn borrowed(buf: &'x mut Vec<u8>) -> Self {
        Self { buf }
    }
}

impl<B: BorrowMut<Vec<u8>>> KeySerializer<B> {
    #[inline(always)]
    pub fn write<T: KeySerialize>(&mut self, value: T) -> &mut Self {
        self.buf
            .borrow_mut()
            .extend_from_slice(value.to_key_bytes().as_ref());
        self
    }

    #[inline(always)]
    pub fn write_leb128<T: Leb128>(&mut self, value: T) -> &mut Self {
        self.buf.borrow_mut().push_leb128(value);
        self
    }
}

impl KeySerialize for u8 {
    #[inline(always)]
    fn to_key_bytes(&self) -> impl AsRef<[u8]> {
        [*self]
    }
}

impl KeySerialize for &[u8] {
    #[inline(always)]
    fn to_key_bytes(&self) -> impl AsRef<[u8]> {
        *self
    }
}

impl KeySerialize for &str {
    #[inline(always)]
    fn to_key_bytes(&self) -> impl AsRef<[u8]> {
        self.as_bytes()
    }
}

impl KeySerialize for &String {
    #[inline(always)]
    fn to_key_bytes(&self) -> impl AsRef<[u8]> {
        self.as_bytes()
    }
}

impl KeySerialize for Hash128 {
    #[inline(always)]
    fn to_key_bytes(&self) -> impl AsRef<[u8]> {
        self.as_be_bytes()
    }
}

macro_rules! impl_key_serialize_be {
    ($($ty:ty),+) => {$(
        impl KeySerialize for $ty {
            #[inline(always)]
            fn to_key_bytes(&self) -> impl AsRef<[u8]> {
                self.to_be_bytes()
            }
        }
    )+};
}

impl_key_serialize_be!(u16, u32, u64);

impl DeserializeBigEndian for &[u8] {
    fn deserialize_be_u16(&self, index: usize) -> trc::Result<u16> {
        self.get(index..index + U16_LEN)
            .and_then(|bytes| bytes.try_into().ok())
            .ok_or_else(|| {
                trc::StoreEvent::DataCorruption
                    .caused_by(trc::location!())
                    .ctx(trc::Key::Value, *self)
            })
            .map(u16::from_be_bytes)
    }

    fn deserialize_be_u32(&self, index: usize) -> trc::Result<u32> {
        self.get(index..index + U32_LEN)
            .and_then(|bytes| bytes.try_into().ok())
            .ok_or_else(|| {
                trc::StoreEvent::DataCorruption
                    .caused_by(trc::location!())
                    .ctx(trc::Key::Value, *self)
            })
            .map(u32::from_be_bytes)
    }

    fn deserialize_be_u64(&self, index: usize) -> trc::Result<u64> {
        self.get(index..index + U64_LEN)
            .and_then(|bytes| bytes.try_into().ok())
            .ok_or_else(|| {
                trc::StoreEvent::DataCorruption
                    .caused_by(trc::location!())
                    .ctx(trc::Key::Value, *self)
            })
            .map(u64::from_be_bytes)
    }
}

impl<T: AsRef<ValueClass>> ValueKey<T> {
    pub fn with_document_id(self, document_id: u32) -> Self {
        Self {
            document_id,
            ..self
        }
    }
}

impl ValueKey<ValueClass> {
    pub fn property(
        account_id: u32,
        collection: impl Into<u8>,
        document_id: u32,
        field: impl Into<u8>,
    ) -> ValueKey<ValueClass> {
        ValueKey {
            account_id,
            collection: collection.into(),
            document_id,
            class: ValueClass::Property(field.into()),
        }
    }

    pub fn archive(
        account_id: u32,
        collection: impl Into<u8>,
        document_id: u32,
    ) -> ValueKey<ValueClass> {
        ValueKey {
            account_id,
            collection: collection.into(),
            document_id,
            class: ValueClass::Property(Field::ARCHIVE.into()),
        }
    }

    pub fn immutable(
        account_id: u32,
        collection: impl Into<u8>,
        document_id: u32,
        field: impl Into<u8>,
    ) -> ValueKey<ValueClass> {
        ValueKey {
            account_id,
            collection: collection.into(),
            document_id,
            class: ValueClass::Immutable(field.into()),
        }
    }
}

impl Key for IndexKeyPrefix {
    fn key_len_hint(&self) -> usize {
        IndexKeyPrefix::len()
    }

    fn serialize_into(&self, buf: &mut Vec<u8>, flags: u32) {
        let mut serializer = KeySerializer::borrowed(buf);
        if (flags & WITH_SUBSPACE) != 0 {
            serializer.write(Subspace::Indexes.byte());
        }

        serializer
            .write(self.account_id)
            .write(self.collection)
            .write(self.field);
    }

    fn subspace(&self) -> Subspace {
        Subspace::Indexes
    }
}

impl IndexKeyPrefix {
    pub fn len() -> usize {
        U32_LEN + 2
    }
}

impl Key for LogKey {
    fn subspace(&self) -> Subspace {
        Subspace::Logs
    }

    fn key_len_hint(&self) -> usize {
        U32_LEN + 1 + U64_LEN
    }

    fn serialize_into(&self, buf: &mut Vec<u8>, flags: u32) {
        let mut serializer = KeySerializer::borrowed(buf);
        if (flags & WITH_SUBSPACE) != 0 {
            serializer.write(Subspace::Logs.byte());
        }

        serializer
            .write(self.account_id)
            .write(self.collection)
            .write(self.change_id);
    }
}

impl Key for PrivateLogKey {
    fn subspace(&self) -> Subspace {
        Subspace::Logs
    }

    fn key_len_hint(&self) -> usize {
        U32_LEN + 1 + U32_LEN + U64_LEN
    }

    fn serialize_into(&self, buf: &mut Vec<u8>, flags: u32) {
        let mut serializer = KeySerializer::borrowed(buf);
        if (flags & WITH_SUBSPACE) != 0 {
            serializer.write(Subspace::Logs.byte());
        }

        serializer
            .write(self.account_id)
            .write(PRIVATE_LOG | u8::from(self.collection))
            .write(self.viewer)
            .write(self.change_id);
    }
}

impl Key for ChangeLogKey {
    fn subspace(&self) -> Subspace {
        Subspace::Logs
    }

    fn key_len_hint(&self) -> usize {
        match self {
            ChangeLogKey::Shared(key) => key.key_len_hint(),
            ChangeLogKey::Private(key) => key.key_len_hint(),
        }
    }

    fn serialize_into(&self, buf: &mut Vec<u8>, flags: u32) {
        match self {
            ChangeLogKey::Shared(key) => key.serialize_into(buf, flags),
            ChangeLogKey::Private(key) => key.serialize_into(buf, flags),
        }
    }
}

impl<T: AsRef<ValueClass> + Sync + Send + Clone> Key for ValueKey<T> {
    fn subspace(&self) -> Subspace {
        self.class.as_ref().subspace(self.collection)
    }

    fn key_len_hint(&self) -> usize {
        self.class.as_ref().key_len_hint()
    }

    fn serialize_into(&self, buf: &mut Vec<u8>, flags: u32) {
        self.class.as_ref().serialize_into(
            buf,
            self.account_id,
            self.collection,
            self.document_id,
            flags,
        )
    }
}

impl ValueClass {
    pub fn serialize(
        &self,
        account_id: u32,
        collection: u8,
        document_id: u32,
        flags: u32,
    ) -> Vec<u8> {
        let mut buf = Vec::with_capacity(self.key_len_hint() + 1);
        self.serialize_into(&mut buf, account_id, collection, document_id, flags);
        buf
    }

    pub fn serialize_into(
        &self,
        buf: &mut Vec<u8>,
        account_id: u32,
        collection: u8,
        document_id: u32,
        flags: u32,
    ) {
        let start = buf.len();
        let with_subspace = (flags & WITH_SUBSPACE) != 0;
        let mut serializer = KeySerializer::borrowed(buf);
        if with_subspace {
            serializer.write(self.subspace(collection).byte());
        }

        match self {
            ValueClass::Property(property) | ValueClass::Immutable(property) => {
                serializer
                    .write(account_id)
                    .write(collection)
                    .write(*property)
                    .write(document_id);
            }
            ValueClass::MailboxUid => {
                serializer
                    .write(CounterKind::MailboxUid.byte())
                    .write(account_id)
                    .write(document_id);
            }
            ValueClass::IndexProperty(property) => {
                property.write_key(&mut serializer, account_id, collection, document_id)
            }
            ValueClass::Acl(grant_account_id) => {
                serializer
                    .write(*grant_account_id)
                    .write(account_id)
                    .write(collection)
                    .write(document_id);
            }
            ValueClass::TaskQueue(task) => task.write_key(&mut serializer, account_id, document_id),
            ValueClass::Blob(op) => {
                op.write_key(&mut serializer, account_id, collection, document_id)
            }
            ValueClass::Registry(registry) => registry.write_key(&mut serializer),
            ValueClass::Queue(queue) => queue.write_key(&mut serializer),
            ValueClass::Telemetry(TelemetryClass::Span(id) | TelemetryClass::Metric(id)) => {
                serializer.write(*id);
            }
            ValueClass::DocumentId => {
                serializer
                    .write(CounterKind::DocumentId.byte())
                    .write(account_id)
                    .write(collection);
            }
            ValueClass::ChangeId(group) => {
                serializer
                    .write(CounterKind::ChangeId.byte())
                    .write(account_id)
                    .write(group.to_u8());
            }
            ValueClass::Quota => {
                serializer
                    .write(CounterKind::Quota.byte())
                    .write(account_id);
            }
            ValueClass::ObjectCount(object) => {
                serializer
                    .write(CounterKind::ObjectCount.byte())
                    .write(account_id)
                    .write(*object as u8);
            }
            // SPDX-SnippetBegin
            // SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
            // SPDX-License-Identifier: LicenseRef-SEL
            #[cfg(feature = "enterprise")]
            ValueClass::TenantQuota(tenant_id) => {
                serializer
                    .write(CounterKind::TenantQuota.byte())
                    .write(*tenant_id);
            }
            // SPDX-SnippetEnd
            ValueClass::NodeId(node_id) => {
                serializer.write(SystemKind::NodeId as u8).write(*node_id);
            }
            ValueClass::ShareNotification {
                notification_id,
                notify_account_id,
            } => {
                serializer
                    .write(*notify_account_id)
                    .write(u8::from(SyncCollection::ShareNotification))
                    .write(*notification_id);
            }
            ValueClass::SearchIndex(search) => search.write_key(&mut serializer, document_id),
            ValueClass::Any(any) => {
                serializer.write(any.key.as_slice());
            }
            ValueClass::Metadata(class) => {
                class.write_key(&mut serializer, account_id, collection, document_id)
            }
        }

        debug_assert_eq!(
            serializer.buf.len() - start,
            self.key_len_hint() + usize::from(with_subspace),
            "key length hint disagrees with the serialized key for {self:?}"
        );
    }
}

impl<T: AsRef<[u8]> + Sync + Send + Clone> Key for IndexKey<T> {
    fn subspace(&self) -> Subspace {
        Subspace::Indexes
    }

    fn key_len_hint(&self) -> usize {
        IndexKeyPrefix::len() + self.key.as_ref().len() + U32_LEN
    }

    fn serialize_into(&self, buf: &mut Vec<u8>, flags: u32) {
        let mut serializer = KeySerializer::borrowed(buf);
        if (flags & WITH_SUBSPACE) != 0 {
            serializer.write(Subspace::Indexes.byte());
        }

        serializer
            .write(self.account_id)
            .write(self.collection)
            .write(self.field)
            .write(self.key.as_ref())
            .write(self.document_id);
    }
}

impl<T: AsRef<[u8]> + Sync + Send + Clone> Key for AnyKey<T> {
    fn key_len_hint(&self) -> usize {
        self.key.as_ref().len()
    }

    fn serialize_into(&self, buf: &mut Vec<u8>, flags: u32) {
        let mut serializer = KeySerializer::borrowed(buf);
        if (flags & WITH_SUBSPACE) != 0 {
            serializer.write(self.subspace.byte());
        }

        serializer.write(self.key.as_ref());
    }

    fn subspace(&self) -> Subspace {
        self.subspace
    }
}

const MAILBOX_COLLECTION: u8 = Collection::Mailbox as u8;
const EMAIL_COLLECTION: u8 = Collection::Email as u8;

impl ValueClass {
    pub fn key_len_hint(&self) -> usize {
        match self {
            ValueClass::Property(_) | ValueClass::Immutable(_) => (U32_LEN * 2) + 2,
            ValueClass::MailboxUid => (U32_LEN * 2) + 1,
            ValueClass::IndexProperty(property) => property.key_len(),
            ValueClass::Acl(_) => (U32_LEN * 3) + 1,
            ValueClass::Registry(registry) => registry.key_len(),
            ValueClass::Blob(op) => op.key_len(),
            ValueClass::TaskQueue(task) => task.key_len(),
            ValueClass::Queue(q) => q.key_len(),
            ValueClass::Telemetry(_) => U64_LEN,
            ValueClass::DocumentId | ValueClass::ChangeId(_) | ValueClass::ObjectCount(_) => {
                U32_LEN + 2
            }
            ValueClass::Quota => U32_LEN + 1,
            // SPDX-SnippetBegin
            // SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
            // SPDX-License-Identifier: LicenseRef-SEL
            #[cfg(feature = "enterprise")]
            ValueClass::TenantQuota(_) => U32_LEN + 1,
            // SPDX-SnippetEnd
            ValueClass::ShareNotification { .. } => U32_LEN + U64_LEN + 1,
            ValueClass::NodeId(_) => U16_LEN + 1,
            ValueClass::SearchIndex(v) => v.key_len(),
            ValueClass::Any(v) => v.key.len(),
            ValueClass::Metadata(class) => class.key_len(),
        }
    }

    pub fn subspace(&self, collection: u8) -> Subspace {
        match self {
            ValueClass::Property(field) => {
                debug_assert!(
                    !(collection == MAILBOX_COLLECTION
                        && *field == u8::from(MailboxField::UidCounter)),
                    "the mailbox UID counter must be written as ValueClass::MailboxUid"
                );
                debug_assert!(
                    !(collection == EMAIL_COLLECTION
                        && (*field == u8::from(EmailField::Metadata)
                            || *field == u8::from(EmailField::SortKeys))),
                    "email field {field} must be written as ValueClass::Immutable"
                );
                Subspace::Property
            }
            ValueClass::Immutable(_) => Subspace::Immutable,
            ValueClass::IndexProperty { .. } => Subspace::IndexProperty,
            ValueClass::MailboxUid => Subspace::Counter,
            ValueClass::Acl(_) => Subspace::Acl,
            ValueClass::TaskQueue { .. } => Subspace::TaskQueue,
            ValueClass::Blob(op) => op.subspace(),
            ValueClass::Registry(registry) => registry.subspace(),
            ValueClass::NodeId(_) => Subspace::System,
            ValueClass::Queue(queue) => queue.subspace(),
            ValueClass::Telemetry(telemetry) => match telemetry {
                TelemetryClass::Span { .. } => Subspace::TelemetrySpan,
                TelemetryClass::Metric { .. } => Subspace::TelemetryMetric,
            },
            ValueClass::DocumentId
            | ValueClass::ChangeId(_)
            | ValueClass::Quota
            | ValueClass::ObjectCount(_) => Subspace::Counter,
            // SPDX-SnippetBegin
            // SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
            // SPDX-License-Identifier: LicenseRef-SEL
            #[cfg(feature = "enterprise")]
            ValueClass::TenantQuota(_) => Subspace::Counter,
            // SPDX-SnippetEnd
            ValueClass::ShareNotification { .. } => Subspace::Logs,
            ValueClass::SearchIndex(search) => search.subspace(),
            ValueClass::Any(any) => any.subspace,
            ValueClass::Metadata(_) => Subspace::Property,
        }
    }

    pub fn may_be_chunked(&self) -> bool {
        match self {
            ValueClass::Property(field) => {
                *field == u8::from(Field::ARCHIVE)
                    || *field == ContactField::Content.as_u8()
                    || *field == CalendarEventField::Content.as_u8()
                    || *field == CalendarNotificationField::Content.as_u8()
            }
            ValueClass::Immutable(field) => *field == u8::from(EmailField::Metadata),
            ValueClass::IndexProperty(IndexPropertyClass::Hash { .. })
            | ValueClass::Registry(RegistryClass::Item { .. })
            | ValueClass::Queue(QueueClass::Message(_))
            | ValueClass::TaskQueue(TaskQueueClass::Task { .. })
            | ValueClass::Telemetry(TelemetryClass::Span(_))
            | ValueClass::Metadata(MetadataClass::Shared | MetadataClass::Private { .. }) => true,
            ValueClass::Any(any) => any.subspace == Subspace::Logs,
            #[cfg(feature = "exchange")]
            ValueClass::Metadata(MetadataClass::Exchange(class)) => class.may_be_chunked(),
            ValueClass::SearchIndex(search) => matches!(
                search,
                SearchIndexClass::Document { .. }
                    | SearchIndexClass::GlobalTerm { .. }
                    | SearchIndexClass::GlobalDocument { .. }
                    | SearchIndexClass::GlobalDocumentId { .. }
            ),
            _ => false,
        }
    }
}

pub fn node_id_from_key(key: &[u8]) -> Option<u16> {
    match key {
        [kind, node_id @ ..] if *kind == SystemKind::NodeId as u8 && node_id.len() == U16_LEN => {
            node_id.try_into().ok().map(u16::from_be_bytes)
        }
        _ => None,
    }
}

pub fn is_node_id_key(key: &[u8]) -> bool {
    node_id_from_key(key).is_some()
}

impl From<ValueClass> for ValueKey<ValueClass> {
    fn from(class: ValueClass) -> Self {
        ValueKey {
            account_id: 0,
            collection: 0,
            document_id: 0,
            class,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum CounterKind {
    DocumentId = 0x00,
    ChangeId = 0x01,
    ObjectCount = 0x02,
    Quota = 0x03,
    MailboxUid = 0x04,
    // SPDX-SnippetBegin
    // SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
    // SPDX-License-Identifier: LicenseRef-SEL
    #[cfg(feature = "enterprise")]
    TenantQuota = 0x05,
    // SPDX-SnippetEnd
    RegistryId = 0x06,
    ReportRow = 0x07,
    QueueQuotaCount = 0x08,
    QueueQuotaSize = 0x09,
}

impl CounterKind {
    pub const ACCOUNT_KINDS: [CounterKind; 5] = [
        CounterKind::DocumentId,
        CounterKind::ChangeId,
        CounterKind::ObjectCount,
        CounterKind::Quota,
        CounterKind::MailboxUid,
    ];

    #[inline(always)]
    pub const fn byte(self) -> u8 {
        self as u8
    }
}

#[repr(u8)]
pub enum SystemKind {
    SchemaVersion = 0x00,
    NodeId = 0x01,
    // SPDX-SnippetBegin
    // SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
    // SPDX-License-Identifier: LicenseRef-SEL
    #[cfg(feature = "enterprise")]
    BlobMirrorRepair = 0x02,
    // SPDX-SnippetEnd
    ConfigVersion = 0x03,
}

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../../stalwart-tests/unit/store/src/write/key/tests.rs"]
mod tests;
