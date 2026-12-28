/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::{
    Allocation, AssignedIds, ChangeCounter, CounterBound, PendingId, Reservation, ValueClass,
    ValueOp, assert::AssertValue, log::Changes,
};
use crate::{ChangeLogKey, IndexKey, Key, LogKey, PrivateLogKey, Subspace};
use types::collection::{ChangeGroup, Collection, SyncCollection, VanishedCollection};

const _: () = assert!(std::mem::size_of::<Operation>() <= 88);

pub const PRIVATE_LOG: u8 = 0x80;

#[derive(Debug)]
pub struct Batch<'x> {
    pub(crate) change_accounts: &'x [ChangeCounter],
    pub(crate) reservations: &'x [Reservation],
    pub(crate) bounds: &'x [CounterBound],
    pub(crate) ops: &'x mut [Operation],
    #[cfg_attr(not(feature = "foundationdb"), allow(dead_code))]
    pub(crate) priority: CommitPriority,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommitPriority {
    Default,
    Background,
}

#[derive(Debug)]
pub enum Operation {
    AccountId {
        account_id: u32,
    },
    Collection {
        collection: Collection,
    },
    DocumentId {
        document_id: PendingId,
    },
    AssertValue {
        class: ValueClass,
        assert_value: AssertValue,
    },
    Value {
        class: ValueClass,
        op: ValueOp,
    },
    Index {
        field: u8,
        key: Vec<u8>,
        set: bool,
    },
    Log {
        collection: LogCollection,
        set: LogSet,
    },
    ClearRange {
        subspace: Subspace,
        from: Vec<u8>,
        to: Vec<u8>,
    },
}

#[derive(Debug)]
pub enum LogSet {
    Bytes(Vec<u8>),
    Pending(Box<Changes>),
}

#[derive(Debug, PartialEq, Eq, Hash, Clone, Copy)]
pub enum LogCollection {
    Sync(SyncCollection),
    Vanished(VanishedCollection),
    Private {
        collection: SyncCollection,
        viewer: u32,
    },
}

#[derive(Debug)]
pub struct BatchCursor {
    account_id: u32,
    collection: u8,
    change_group: ChangeGroup,
    document_id: u32,
    has_changes: bool,
}

#[derive(Debug)]
pub enum Advance<'x> {
    Cursor,
    Value {
        class: &'x ValueClass,
        op: &'x mut ValueOp,
    },
    Index {
        field: u8,
        key: &'x [u8],
        set: bool,
    },
    Log {
        collection: LogCollection,
        set: &'x mut LogSet,
    },
    Assert {
        class: &'x ValueClass,
        assert_value: &'x AssertValue,
    },
    ClearRange {
        subspace: Subspace,
        from: &'x [u8],
        to: &'x [u8],
    },
}

impl Batch<'_> {
    #[inline(always)]
    pub fn has_allocations(&self) -> bool {
        self.has_id_allocations() || !self.bounds.is_empty()
    }

    #[inline(always)]
    pub fn has_id_allocations(&self) -> bool {
        !self.change_accounts.is_empty() || !self.reservations.is_empty()
    }

    #[inline]
    pub fn allocations(&self) -> impl Iterator<Item = Allocation> + '_ {
        self.id_allocations()
            .chain(self.bounds.iter().map(|bound| Allocation::Bounded(*bound)))
    }

    #[inline]
    pub fn id_allocations(&self) -> impl Iterator<Item = Allocation> + '_ {
        self.change_accounts
            .iter()
            .map(|counter| Allocation::ChangeId(*counter))
            .chain(
                self.reservations
                    .iter()
                    .map(|reservation| Allocation::Reserved(*reservation)),
            )
    }

    #[inline(always)]
    pub fn bounds(&self) -> &[CounterBound] {
        self.bounds
    }
}

impl LogCollection {
    #[inline(always)]
    pub fn change_group(&self) -> ChangeGroup {
        match self {
            LogCollection::Sync(collection) | LogCollection::Private { collection, .. } => {
                collection.change_group()
            }
            LogCollection::Vanished(collection) => collection.change_group(),
        }
    }

    #[inline(always)]
    pub fn is_prefixed(&self) -> bool {
        match self {
            LogCollection::Sync(collection) | LogCollection::Private { collection, .. } => {
                collection.is_prefixed()
            }
            LogCollection::Vanished(_) => false,
        }
    }

    #[inline(always)]
    pub fn log_key(&self, account_id: u32, change_id: u64) -> ChangeLogKey {
        match *self {
            LogCollection::Private { collection, viewer } => ChangeLogKey::Private(PrivateLogKey {
                account_id,
                collection,
                viewer,
                change_id,
            }),
            collection => ChangeLogKey::Shared(LogKey {
                account_id,
                collection: u8::from(collection),
                change_id,
            }),
        }
    }
}

impl From<LogCollection> for u8 {
    fn from(value: LogCollection) -> Self {
        match value {
            LogCollection::Sync(col) => col as u8,
            LogCollection::Vanished(col) => col as u8,
            LogCollection::Private { collection, .. } => PRIVATE_LOG | collection as u8,
        }
    }
}

impl BatchCursor {
    pub fn new(batch: &Batch<'_>) -> Self {
        BatchCursor {
            account_id: u32::MAX,
            collection: u8::MAX,
            change_group: SyncCollection::None.change_group(),
            document_id: u32::MAX,
            has_changes: !batch.change_accounts.is_empty(),
        }
    }

    #[inline(always)]
    pub fn advance<'x>(&mut self, op: &'x mut Operation, ids: &mut AssignedIds) -> Advance<'x> {
        match op {
            Operation::AccountId { account_id } => {
                self.account_id = *account_id;
                if self.has_changes {
                    ids.set_current_change_id(self.account_id, self.change_group);
                }
                Advance::Cursor
            }
            Operation::Collection { collection } => {
                self.collection = u8::from(*collection);
                self.change_group = collection.change_group();
                if self.has_changes {
                    ids.set_current_change_id(self.account_id, self.change_group);
                }
                Advance::Cursor
            }
            Operation::DocumentId { document_id } => {
                self.document_id = document_id.resolve(ids);
                Advance::Cursor
            }
            Operation::Value { class, op } => Advance::Value { class, op },
            Operation::Index { field, key, set } => Advance::Index {
                field: *field,
                key: key.as_slice(),
                set: *set,
            },
            Operation::Log { collection, set } => Advance::Log {
                collection: *collection,
                set,
            },
            Operation::AssertValue {
                class,
                assert_value,
            } => Advance::Assert {
                class,
                assert_value,
            },
            Operation::ClearRange { subspace, from, to } => Advance::ClearRange {
                subspace: *subspace,
                from,
                to,
            },
        }
    }

    #[inline(always)]
    pub fn account_id(&self) -> u32 {
        self.account_id
    }

    #[inline(always)]
    pub fn collection(&self) -> u8 {
        self.collection
    }

    #[inline(always)]
    pub fn document_id(&self) -> u32 {
        self.document_id
    }

    #[inline(always)]
    pub fn subspace(&self, class: &ValueClass) -> Subspace {
        class.subspace(self.collection)
    }

    #[inline(always)]
    pub fn value_key(&self, class: &ValueClass, buf: &mut Vec<u8>, flags: u32) {
        buf.clear();
        class.serialize_into(
            buf,
            self.account_id,
            self.collection,
            self.document_id,
            flags,
        );
    }

    #[inline(always)]
    pub fn value_key_owned(&self, class: &ValueClass, flags: u32) -> Vec<u8> {
        class.serialize(self.account_id, self.collection, self.document_id, flags)
    }

    #[inline(always)]
    pub fn index_key(&self, field: u8, key: &[u8], buf: &mut Vec<u8>, flags: u32) {
        buf.clear();
        IndexKey {
            account_id: self.account_id,
            collection: self.collection,
            document_id: self.document_id,
            field,
            key,
        }
        .serialize_into(buf, flags);
    }

    #[inline(always)]
    pub fn index_key_owned(&self, field: u8, key: &[u8], flags: u32) -> Vec<u8> {
        IndexKey {
            account_id: self.account_id,
            collection: self.collection,
            document_id: self.document_id,
            field,
            key,
        }
        .serialize(flags)
    }

    #[inline(always)]
    pub fn log_key(
        &self,
        collection: LogCollection,
        ids: &AssignedIds,
        buf: &mut Vec<u8>,
        flags: u32,
    ) {
        let change_id = ids
            .change_id(self.account_id, collection.change_group())
            .unwrap_or_default();
        debug_assert!(
            change_id != 0,
            "no change id was allocated for this account"
        );
        buf.clear();
        collection
            .log_key(self.account_id, change_id)
            .serialize_into(buf, flags);
    }
}
