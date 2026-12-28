/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::{ApplyError, CounterKeys};
use crate::{
    Key, Subspace, WITH_SUBSPACE,
    backend::{
        deserialize_i64_le,
        foundationdb::{
            FDB_VALUE_TOO_LARGE, FdbStore, MAX_VALUE_SIZE, into_error,
            known::KnownValues,
            preread::{PreRead, Prefetched},
            read::{ChunkedValue, Source, read_chunk_tail, read_chunked_value},
        },
    },
    write::{
        Advance, AnyKey, AssignedIds, Batch, BatchCursor, LogBuffer, LogCollection, LogSet,
        MergeOperation, MergeResult, SetValue, ValueClass, ValueOp, assert::AssertValue,
        key::KeySerializer,
    },
};
use fdb::{AtomicOp, Bytes, Database, Transaction};
#[cfg(debug_assertions)]
use fdb::{RangeCursor, RangeOptions};
#[cfg(debug_assertions)]
use std::ops::Bound;
use std::{borrow::Cow, cmp::Ordering};

pub(super) struct WriteBuffers {
    key: Vec<u8>,
    log: LogBuffer,
}

struct WriteAttempt<'a, 'db> {
    db: &'db Database,
    trx: &'a mut Transaction<'db>,
    ids: &'a mut AssignedIds,
    buffers: &'a mut WriteBuffers,
    cursor: BatchCursor,
    preread: Option<PreRead>,
    known: KnownValues,
}

enum Previous<'x> {
    Prefetched(Option<&'x [u8]>),
    Read(ChunkedValue),
    Known(&'x ChunkedValue),
}

struct PreviousValue<'x> {
    single: Option<&'x [u8]>,
    full: Option<&'x [u8]>,
    num_chunks: usize,
}

impl FdbStore {
    pub(super) async fn apply<'db>(
        &'db self,
        trx: &mut Transaction<'db>,
        batch: &mut Batch<'_>,
        counters: &CounterKeys,
        ids: &mut AssignedIds,
        buffers: &mut WriteBuffers,
    ) -> Result<(), ApplyError> {
        if !counters.is_empty() {
            counters.allocate(trx, batch, ids).await?;
        }
        let mut preread = PreRead::plan(batch, ids);
        let mut known = KnownValues::plan(batch, ids);
        if let Some(preread) = &mut preread {
            preread
                .read(trx, &self.windows, &mut known)
                .await
                .map_err(ApplyError::Retryable)?;
            known.seed(preread.prefetched());
        }

        let mut attempt = WriteAttempt {
            db: &self.db,
            trx,
            ids,
            buffers,
            cursor: BatchCursor::new(batch),
            preread,
            known,
        };
        for op in batch.ops.iter_mut() {
            match attempt.cursor.advance(op, attempt.ids) {
                Advance::Cursor => {}
                Advance::Value { class, op } => attempt.value(class, op).await?,
                Advance::Index { field, key, set } => attempt.index(field, key, set)?,
                Advance::Log { collection, set } => attempt.log(collection, set)?,
                Advance::ClearRange { subspace, from, to } => {
                    attempt.clear_range(subspace, from, to)?
                }
                Advance::Assert {
                    class,
                    assert_value,
                } => attempt.assert(class, assert_value).await?,
            }
        }
        Ok(())
    }
}

impl WriteAttempt<'_, '_> {
    async fn value(&mut self, class: &ValueClass, op: &mut ValueOp) -> Result<(), ApplyError> {
        self.cursor
            .value_key(class, &mut self.buffers.key, WITH_SUBSPACE);
        let slot = self.known.slot(&self.buffers.key);

        match op {
            ValueOp::Set(value) => self.set(class, value, slot).await,
            ValueOp::MergeFnc(merge) => self.merge(class, merge, slot).await,
            ValueOp::AtomicAdd(by) => self.atomic_add(*by, slot),
            ValueOp::AddAndGet(by) => self.add_and_get(*by, slot).await,
            ValueOp::Clear => self.clear(class, slot).await,
        }
    }

    async fn set(
        &mut self,
        class: &ValueClass,
        value: &mut SetValue,
        slot: Option<usize>,
    ) -> Result<(), ApplyError> {
        let value = value.resolve(self.ids)?;
        set_chunked(self.trx, &mut self.buffers.key, &value, class, None).await?;
        self.known.forget(slot);
        Ok(())
    }

    async fn merge(
        &mut self,
        class: &ValueClass,
        merge: &MergeOperation,
        slot: Option<usize>,
    ) -> Result<(), ApplyError> {
        let key = &mut self.buffers.key;
        let prefetched = self.preread.as_mut().map(PreRead::next_merge);
        let previous = match (self.known.get(slot), prefetched) {
            (Some(value), _) => Previous::Known(value),
            (None, Some(Prefetched::Value(value))) => Previous::Prefetched(value),
            (None, Some(Prefetched::Head(head))) => {
                read_chunk_tail(key, &mut Source::Transaction(self.trx), head)
                    .await
                    .map_err(ApplyError::Retryable)?
                    .map_or(Previous::Prefetched(Some(head)), Previous::Read)
            }
            (None, Some(Prefetched::Sequential) | None) => {
                read_chunked_value(key, &mut Source::Transaction(self.trx))
                    .await
                    .map(Previous::Read)
                    .map_err(ApplyError::Retryable)?
            }
        };
        let PreviousValue {
            single,
            full,
            num_chunks,
        } = previous.value();

        match (merge.0)(self.ids, full)? {
            MergeResult::Update(value) => {
                let appended = single.and_then(|single| {
                    value
                        .strip_prefix(single)
                        .filter(|_| value.len() < MAX_VALUE_SIZE)
                });
                if let Some(appended) = appended {
                    self.trx
                        .atomic_op(key, appended, AtomicOp::AppendIfFits)
                        .map_err(into_error)?;
                    self.known
                        .update(slot, move || Some(ChunkedValue::Single(Bytes::from(value))));
                } else {
                    set_chunked(self.trx, key, &value, class, Some(num_chunks)).await?;
                    self.known
                        .update(slot, move || ChunkedValue::written(value));
                }
            }
            MergeResult::Delete => {
                if num_chunks > 1 {
                    clear_chunks(self.trx, key, None).await
                } else {
                    self.trx.clear(key)
                }
                .map_err(into_error)?;
                self.known.update(slot, || Some(ChunkedValue::None));
            }
            MergeResult::Skip => match previous {
                Previous::Read(value) => self.known.update(slot, move || Some(value)),
                Previous::Prefetched(value) if slot.is_some() => {
                    let value = value.map_or(ChunkedValue::None, |value| {
                        ChunkedValue::Single(Bytes::copy_from_slice(value))
                    });
                    self.known.update(slot, move || Some(value));
                }
                Previous::Prefetched(_) | Previous::Known(_) => (),
            },
        }
        Ok(())
    }

    fn atomic_add(&mut self, by: i64, slot: Option<usize>) -> Result<(), ApplyError> {
        self.trx
            .atomic_op(&self.buffers.key, &by.to_le_bytes()[..], AtomicOp::Add)
            .map_err(into_error)?;
        self.known.forget(slot);
        Ok(())
    }

    async fn add_and_get(&mut self, by: i64, slot: Option<usize>) -> Result<(), ApplyError> {
        let key = &self.buffers.key;
        let read;
        let current = match self.known.get(slot) {
            Some(value) => value.bytes(),
            None => {
                #[cfg(stalwart_tests)]
                crate::backend::foundationdb::probe::point_read(key);
                read = self.trx.get(key).await.map_err(ApplyError::Retryable)?;
                read.as_deref()
            }
        };
        let value = match current {
            Some(bytes) => deserialize_i64_le(key, bytes)? + by,
            None => by,
        };
        self.trx
            .set(key, &value.to_le_bytes()[..])
            .map_err(into_error)?;
        self.known.forget(slot);
        self.ids.push_counter_id(value);
        Ok(())
    }

    async fn clear(&mut self, class: &ValueClass, slot: Option<usize>) -> Result<(), ApplyError> {
        let key = &self.buffers.key;
        if class.may_be_chunked() {
            clear_chunks(self.trx, key, None).await
        } else {
            self.trx.clear(key)
        }
        .map_err(into_error)?;
        self.known.forget(slot);
        Ok(())
    }

    fn index(&mut self, field: u8, key: &[u8], set: bool) -> Result<(), ApplyError> {
        let index_key = &mut self.buffers.key;
        self.cursor.index_key(field, key, index_key, WITH_SUBSPACE);
        if set {
            self.trx.set(index_key, &[])
        } else {
            self.trx.clear(index_key)
        }
        .map_err(|err| into_error(err).into())
    }

    fn log(&mut self, collection: LogCollection, set: &LogSet) -> Result<(), ApplyError> {
        let WriteBuffers { key, log } = &mut *self.buffers;
        self.cursor
            .log_key(collection, self.ids, key, WITH_SUBSPACE);
        set_value(self.trx, key, log.resolve(collection, set, self.ids))
    }

    fn clear_range(
        &mut self,
        subspace: Subspace,
        from: &[u8],
        to: &[u8],
    ) -> Result<(), ApplyError> {
        let begin = &mut self.buffers.key;
        begin.clear();
        AnyKey {
            subspace,
            key: from,
        }
        .serialize_into(begin, WITH_SUBSPACE);
        let mut end = Vec::with_capacity(to.len() + 1);
        AnyKey { subspace, key: to }.serialize_into(&mut end, WITH_SUBSPACE);
        self.trx.clear_range(begin, &end).map_err(into_error)?;
        self.known.forget_all();
        Ok(())
    }

    async fn assert(
        &mut self,
        class: &ValueClass,
        assert_value: &AssertValue,
    ) -> Result<(), ApplyError> {
        let checked = self
            .preread
            .as_mut()
            .and_then(|preread| preread.next_assert(assert_value));
        let matches = match checked {
            Some(matches) => matches,
            None => self.check(class, assert_value).await?,
        };

        if !matches {
            if let Ok(read_version) = self.trx.read_version().await {
                self.db.advance_read_version(read_version);
            }
            return Err(ApplyError::Fatal(trc::StoreEvent::AssertValueFailed.into()));
        }
        Ok(())
    }

    async fn check(
        &mut self,
        class: &ValueClass,
        assert_value: &AssertValue,
    ) -> Result<bool, ApplyError> {
        let key = &mut self.buffers.key;
        self.cursor.value_key(class, key, WITH_SUBSPACE);
        let slot = self.known.slot(key);

        let mut read = None;
        let value = match self.known.get(slot) {
            Some(value) => value,
            None => read.insert(
                read_chunked_value(key, &mut Source::Transaction(self.trx))
                    .await
                    .map_err(ApplyError::Retryable)?,
            ),
        };
        let matches = match value.bytes() {
            Some(bytes) => assert_value.matches(bytes),
            None => assert_value.is_none(),
        };
        if let Some(value) = read {
            self.known.update(slot, move || Some(value));
        }
        Ok(matches)
    }
}

impl WriteBuffers {
    pub(super) fn new() -> Self {
        WriteBuffers {
            key: Vec::with_capacity(64),
            log: LogBuffer::default(),
        }
    }
}

impl Previous<'_> {
    fn value(&self) -> PreviousValue<'_> {
        let (single, full, num_chunks) = match self {
            Previous::Prefetched(Some(bytes)) => (Some(*bytes), Some(*bytes), 1),
            Previous::Read(ChunkedValue::Single(bytes))
            | Previous::Known(ChunkedValue::Single(bytes)) => {
                (Some(bytes.as_ref()), Some(bytes.as_ref()), 1)
            }
            Previous::Read(ChunkedValue::Chunked { bytes, n_chunks })
            | Previous::Known(ChunkedValue::Chunked { bytes, n_chunks }) => {
                (None, Some(bytes.as_slice()), *n_chunks as usize + 1)
            }
            Previous::Prefetched(None)
            | Previous::Read(ChunkedValue::None)
            | Previous::Known(ChunkedValue::None) => (None, None, 0),
        };
        PreviousValue {
            single,
            full,
            num_chunks,
        }
    }
}

#[cold]
fn value_too_large() -> trc::Error {
    trc::StoreEvent::FoundationdbError
        .ctx(trc::Key::Reason, "Value is too large")
        .ctx(trc::Key::Code, FDB_VALUE_TOO_LARGE)
}

async fn clear_chunks(
    trx: &mut Transaction<'_>,
    key: &[u8],
    from_chunk: Option<u8>,
) -> fdb::Result<()> {
    let to = KeySerializer::new(key.len() + 1)
        .write(key)
        .write(u8::MAX)
        .finalize();
    let from = match from_chunk {
        Some(from_chunk) => Cow::Owned(
            KeySerializer::new(key.len() + 1)
                .write(key)
                .write(from_chunk)
                .finalize(),
        ),
        None => Cow::Borrowed(key),
    };

    #[cfg(debug_assertions)]
    if let Ok(snapshot) = trx.snapshot().await
        && let Ok(mut chunks) = RangeCursor::new(
            Bound::Included(from.as_ref()),
            Bound::Excluded(to.as_slice()),
            RangeOptions::default(),
        )
    {
        while let Ok(Some(page)) = chunks.next(snapshot).await {
            for found in page.iter().map(|row| row.key) {
                debug_assert!(
                    found.len() == key.len() + 1 || found == key,
                    "chunk range of {key:?} holds foreign key {found:?}, clearing it would destroy data"
                );
            }
        }
    }

    trx.clear_range(from.as_ref(), &to)
}

async fn set_chunked(
    trx: &mut Transaction<'_>,
    key: &mut Vec<u8>,
    value: &[u8],
    class: &ValueClass,
    prev_num_chunks: Option<usize>,
) -> Result<(), ApplyError> {
    let num_chunks = if value.len() >= MAX_VALUE_SIZE {
        value.len().div_ceil(MAX_VALUE_SIZE)
    } else {
        1
    };

    debug_assert!(
        num_chunks == 1 || class.may_be_chunked() || matches!(class, ValueClass::Any(_)),
        "{class:?} was split into {num_chunks} chunks but is not declared chunkable, \
         stale chunks will be spliced onto a later shorter value"
    );

    if class.may_be_chunked()
        && prev_num_chunks.is_none_or(|prev_num_chunks| prev_num_chunks > num_chunks)
    {
        clear_chunks(trx, key, Some((num_chunks - 1) as u8))
            .await
            .map_err(into_error)?;
    }

    set_value(trx, key, value)
}

fn set_value(trx: &mut Transaction<'_>, key: &mut Vec<u8>, value: &[u8]) -> Result<(), ApplyError> {
    if value.len() >= MAX_VALUE_SIZE {
        if value.len().div_ceil(MAX_VALUE_SIZE) > u8::MAX as usize {
            return Err(ApplyError::Fatal(value_too_large()));
        }
        for (pos, chunk) in value.chunks(MAX_VALUE_SIZE).enumerate() {
            match pos.cmp(&1) {
                Ordering::Less => {}
                Ordering::Equal => key.push(0),
                Ordering::Greater => {
                    if let Some(last) = key.last_mut() {
                        *last += 1;
                    }
                }
            }
            trx.set(key, chunk).map_err(into_error)?;
        }
    } else {
        trx.set(key, value).map_err(into_error)?;
    }

    Ok(())
}
