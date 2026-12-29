/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::backend::MAX_TOKEN_LENGTH;
use log::ChangeLogBuilder;
use nlp::tokenizers::word::WordTokenizer;
use registry::{schema::enums::TaskType, types::EnumImpl};
use std::{collections::HashSet, time::SystemTime};
use types::collection::{Collection, SyncCollection, VanishedCollection};
use utils::map::{bitmap::Bitmap, vec_map::VecMap};

pub mod assert;
pub mod batch;
pub mod bitpack;
pub mod blob;
pub mod blob_codec;
pub mod compress;
pub mod counter;
pub mod key;
pub mod lazybitmap;
pub mod log;
pub mod metadata;
pub mod serialize;

mod class;
mod contention;
mod ids;
mod operation;
mod value_op;

#[cfg(any(
    feature = "rocks",
    feature = "postgres",
    feature = "mysql",
    feature = "foundationdb",
    feature = "sqlite"
))]
mod commit_retry;

#[cfg(any(
    feature = "rocks",
    feature = "mysql",
    feature = "foundationdb",
    feature = "sqlite"
))]
mod log_buffer;

#[cfg(any(feature = "postgres", feature = "mysql"))]
mod new_key;

pub use class::{
    AnyClass, AnyKey, BlobLink, BlobOp, IndexPropertyClass, MAX_ACCOUNT_ID, QueueClass,
    QueueDocumentId, QueueEvent, RegistryClass, SearchIndex, SearchIndexClass, TaskDue, TaskId,
    TaskQueueClass, TelemetryClass, ValueClass,
};
pub use compress::{ArchiveCompression, Compression, Dictionary};
pub use contention::{is_commit_contention, unavailable_retry_after};
pub use counter::{AccountCounter, CounterBound, QueueCounter};
pub use ids::{
    Allocation, AssignedIds, AssignedIdsMark, ChangeCounter, ChangeId, MAX_CONCURRENT_ALLOCATIONS,
    PendingId, Reservation, ReservationClass, Slot, SlotRange,
};
pub use operation::{
    Advance, Batch, BatchCursor, CommitPriority, LogCollection, LogSet, Operation, PRIVATE_LOG,
};
pub use value_op::{
    MergeFnc, MergeOperation, MergeResult, Patch, PatchSource, PendingTask, SerializeOperation,
    SerializeWithIds, SetValue, SizedSetValue, ValueOp,
};

#[cfg(any(
    feature = "rocks",
    feature = "postgres",
    feature = "mysql",
    feature = "foundationdb",
    feature = "sqlite"
))]
pub(crate) use commit_retry::CommitRetry;

#[cfg(any(feature = "postgres", feature = "mysql"))]
pub(crate) use commit_retry::{MAX_COMMIT_ATTEMPTS, commit_backoff};

#[cfg(any(
    feature = "rocks",
    feature = "mysql",
    feature = "foundationdb",
    feature = "sqlite"
))]
pub(crate) use log_buffer::LogBuffer;

#[cfg(any(feature = "postgres", feature = "mysql"))]
pub(crate) use new_key::{NewKeyAsserts, insert_follows};

#[derive(Debug, Clone)]
pub struct Archive<T> {
    pub inner: T,
    pub version: ArchiveVersion,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ArchiveVersion {
    Versioned { change_id: u64, hash: u32 },
    Hashed { hash: u32 },
    Unversioned,
}

pub type ArchiveBytes = Vec<u8>;

const _: () = assert!(std::mem::size_of::<rkyv::primitive::FixedUsize>() == 4);
const _: () = assert!(std::mem::align_of::<rkyv::primitive::ArchivedU64>() == 1);
const _: () = assert!(std::mem::align_of::<rkyv::string::ArchivedString>() == 1);

pub struct Archiver<T>
where
    T: rkyv::Archive
        + for<'a> rkyv::Serialize<
            rkyv::api::high::HighSerializer<
                Vec<u8>,
                rkyv::ser::allocator::ArenaHandle<'a>,
                rkyv::rancor::Error,
            >,
        >,
{
    pub inner: T,
    pub flags: u8,
    pub compression: Compression,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct CommitPointOffsets {
    pub ops: usize,
    pub reservations: usize,
    pub change_accounts: usize,
    pub bounds: usize,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct QueueNotify {
    pub task_types: TaskTypes,
    pub search_index: bool,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TaskTypes(u32);

const _: () = assert!(TaskType::COUNT <= u32::BITS as usize);

impl TaskTypes {
    pub const ALL: TaskTypes = TaskTypes(u32::MAX >> (u32::BITS as usize - TaskType::COUNT));

    pub const fn from_bits(bits: u32) -> Self {
        TaskTypes(bits & Self::ALL.0)
    }

    pub const fn bits(self) -> u32 {
        self.0
    }

    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    pub fn insert(&mut self, typ: TaskType) {
        self.0 |= Self::bit(typ);
    }

    pub fn union(&mut self, other: TaskTypes) {
        self.0 |= other.0;
    }

    pub fn contains(self, typ: TaskType) -> bool {
        self.0 & Self::bit(typ) != 0
    }

    const fn bit(typ: TaskType) -> u32 {
        1 << typ as u32
    }
}

#[derive(Debug)]
pub struct BatchBuilder {
    current_account_id: Option<u32>,
    current_collection: Option<Collection>,
    current_document_id: Option<PendingId>,
    changes: VecMap<u32, ChangeLogBuilder>,
    vanishing: Vec<(u32, VanishedCollection, String)>,
    changed_collections: VecMap<u32, ChangedCollection>,
    change_accounts: Vec<ChangeCounter>,
    reservations: Vec<Reservation>,
    bounds: Vec<CounterBound>,
    counters: counter::PendingCounters,
    next_slot: u32,
    batch_size: usize,
    batch_ops: usize,
    commit_points: Vec<CommitPointOffsets>,
    last_archive_hash: Option<u32>,
    last_index_partition: Option<(SearchIndex, u32)>,
    has_index_tasks: bool,
    task_types: TaskTypes,
    priority: CommitPriority,
    ops: Vec<Operation>,
}

#[derive(Debug, Default)]
pub struct ChangedCollection {
    pub changed_containers: Bitmap<SyncCollection>,
    pub changed_items: Bitmap<SyncCollection>,
    pub share_notification_id: Option<u64>,
}

pub trait TokenizeText {
    fn tokenize_into(&self, tokens: &mut HashSet<String>);
    fn to_tokens(&self) -> HashSet<String>;
}

impl TokenizeText for &str {
    fn tokenize_into(&self, tokens: &mut HashSet<String>) {
        for token in WordTokenizer::new(self, MAX_TOKEN_LENGTH) {
            tokens.insert(token.word.into_owned());
        }
    }

    fn to_tokens(&self) -> HashSet<String> {
        let mut tokens = HashSet::new();
        self.tokenize_into(&mut tokens);
        tokens
    }
}

pub trait IntoOperations {
    fn build(self, batch: &mut BatchBuilder) -> trc::Result<()>;
}

#[inline(always)]
pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

impl<T: AsRef<[u8]>> AsRef<[u8]> for Archive<T> {
    fn as_ref(&self) -> &[u8] {
        self.inner.as_ref()
    }
}

impl ArchiveVersion {
    pub fn hash(&self) -> Option<u32> {
        match self {
            ArchiveVersion::Versioned { hash, .. } => Some(*hash),
            ArchiveVersion::Hashed { hash } => Some(*hash),
            ArchiveVersion::Unversioned => None,
        }
    }

    pub fn change_id(&self) -> Option<u64> {
        match self {
            ArchiveVersion::Versioned { change_id, .. } => Some(*change_id),
            _ => None,
        }
    }
}

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../../stalwart-tests/unit/store/src/write/tests.rs"]
mod tests;
