/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::{
    CommitError, KEY_LEN_HINT,
    flight::{Param, Request, StatementKind, Transaction, dispatch},
    plan::{Keys, Write, WritePlan},
    reads::{Pass, ReadSet, missing_read},
};
use crate::{
    Subspace,
    write::{AssignedIds, Batch, NewKeyAsserts},
};
use futures::TryStreamExt;
use std::{iter, pin::pin};

pub(super) async fn write_pipelined(
    trx: &mut Transaction<'_>,
    batch: &mut Batch<'_>,
    ids: &mut AssignedIds,
    new_key_asserts: NewKeyAsserts,
) -> Result<(), CommitError> {
    let mut reads = ReadSet::default();
    let mut key_buf = Vec::with_capacity(KEY_LEN_HINT);
    let deferred = reads.collect(
        batch,
        ids,
        &mut key_buf,
        Pass::BeforeAllocation(new_key_asserts),
    );

    if batch.has_id_allocations() || !reads.is_empty() {
        read_flight(trx, batch, ids, &mut reads, 0).await?;

        if deferred > 0 {
            let from = reads.len();
            reads.collect(batch, ids, &mut key_buf, Pass::AfterAllocation);
            if reads.len() > from {
                read_flight(trx, batch, ids, &mut reads, from).await?;
            }
        }

        #[cfg(stalwart_tests)]
        crate::backend::postgres::probe::between_flights().await;
    }

    let plan = WritePlan::build(trx, batch, ids, reads, key_buf)?;
    write_flight(trx, ids, &plan).await
}

async fn read_flight(
    trx: &mut Transaction<'_>,
    batch: &Batch<'_>,
    ids: &mut AssignedIds,
    reads: &mut ReadSet,
    from: usize,
) -> Result<(), CommitError> {
    let begin = !trx.in_transaction();
    let mut counter_keys = Vec::new();
    let mut counters = Vec::new();
    if begin {
        for allocation in batch.id_allocations() {
            let start = counter_keys.len();
            allocation.serialize_key_into(&mut counter_keys, 0);
            counters.push((allocation.increment_by(), start..counter_keys.len()));
        }
    }
    let counter = (!counters.is_empty())
        .then(|| trx.statement_id(Subspace::Counter, StatementKind::IncrementReturning));
    let plan = reads.keys.plan(from, trx);
    trx.prepare().await?;

    if begin {
        trx.begin();
    }
    let trx = &*trx;
    let requests = begin
        .then_some(Request::Begin)
        .into_iter()
        .chain(counter.into_iter().flat_map(|statement| {
            let statement = trx.statement(statement);
            counters.iter().map(|(by, key)| Request::Counter {
                statement,
                key: counter_keys.get(key.clone()).unwrap_or_default(),
                by: *by,
            })
        }))
        .chain(plan.single.iter().map(|(_, key, statement)| Request::Read {
            statement: trx.statement(*statement),
            key,
        }))
        .chain(
            plan.chunks
                .iter()
                .map(|(statement, range)| Request::ReadMany {
                    statement: trx.statement(*statement),
                    keys: plan.many_keys.get(range.clone()).unwrap_or_default(),
                }),
        );
    let mut flight = dispatch(trx.client(), requests);
    flight.send().await?;

    if begin {
        flight.next().await?.done()?;
        if counter.is_some() {
            for allocation in batch.id_allocations() {
                ids.apply(allocation, flight.next().await?.counter()?)?;
            }
        }
    }

    for (slot, ..) in &plan.single {
        reads.values.read(*slot, flight.next().await?.value()?);
    }

    for (_, range) in &plan.chunks {
        let slots = plan.many_slots.get(range.clone()).unwrap_or_default();
        let keys = plan.many_keys.get(range.clone()).unwrap_or_default();
        for slot in slots {
            reads.values.read(*slot, None);
        }

        let mut rows = pin!(flight.next().await?.stream()?);
        while let Some(row) = rows.try_next().await? {
            let slot = {
                let key: &[u8] = row.try_get(0)?;
                keys.binary_search(&key)
                    .ok()
                    .and_then(|index| slots.get(index))
                    .copied()
            }
            .ok_or_else(missing_read)?;
            reads.values.read(slot, Some(row));
        }
    }

    Ok(())
}

async fn write_flight(
    trx: &mut Transaction<'_>,
    ids: &mut AssignedIds,
    plan: &WritePlan<'_>,
) -> Result<(), CommitError> {
    trx.prepare().await?;
    let deletes = plan.delete_keys();
    let keys = plan.keys(&deletes);
    let writes = plan.writes.as_slice();

    let begin = !trx.in_transaction();
    if begin {
        match writes {
            [] => return Ok(()),
            [write] => return write_autocommit(trx, ids, keys, write).await,
            _ => trx.begin(),
        }
    }

    let requests = begin
        .then_some(Request::Begin)
        .into_iter()
        .chain(writes.iter().map(|write| write.request(trx, keys)))
        .chain(iter::once(Request::Commit));
    let mut flight = dispatch(trx.client(), requests);
    flight.send().await?;
    let result = async {
        if begin {
            flight.next().await?.done()?;
        }
        for write in writes {
            let response = flight.next().await.map_err(|err| write.map_error(err))?;
            if let Param::AddAndGet(_) = write.param {
                ids.push_counter_id(response.counter()?);
            } else if let Param::Bounded(_) = write.param {
                response.counter()?;
            } else {
                let rows = response.rows()?;
                debug_assert!(
                    rows > 0 || trx.statement_kind(write.statement) != StatementKind::Update,
                    "update of a key read for update affected no rows"
                );
            }
        }
        flight.next().await?.done()
    }
    .await;
    drop(flight);
    trx.commit_sent();

    result
}

async fn write_autocommit(
    trx: &Transaction<'_>,
    ids: &mut AssignedIds,
    keys: Keys<'_>,
    write: &Write<'_>,
) -> Result<(), CommitError> {
    #[cfg(stalwart_tests)]
    {
        crate::backend::postgres::probe::record_flight();
        crate::backend::postgres::probe::record(
            crate::backend::postgres::probe::Statement::AutocommitWrite,
        );
    }

    let response = write
        .request(trx, keys)
        .send(trx.client())
        .await
        .map_err(|err| write.map_error(err.into()))?;
    if let Param::AddAndGet(_) = write.param {
        ids.push_counter_id(response.counter()?);
    } else if let Param::Bounded(_) = write.param {
        response.counter()?;
    } else {
        response.rows()?;
    }
    Ok(())
}
