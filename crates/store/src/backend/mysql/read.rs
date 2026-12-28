/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::{MysqlStore, into_error, is_timeout_error};
use crate::{
    Deserialize, Fetch, IterateParams, Key, Subspace, ValueKey,
    backend::{
        mysql::pooled::PooledConn,
        sql::{
            ValueColumn,
            iterate::IterateScan,
            point_scan::{PointLimits, PointScan},
            range_scan::{
                Bounds, Emitted, RangeAttempt, RangeCallback, RangeScan, RangeStep, Timeout,
            },
        },
    },
    dispatch::store::point_keys,
    write::ValueClass,
};
use futures::TryStreamExt;
use mysql_async::{Conn, IsolationLevel, Row, Transaction, TxOpts, Value, prelude::Queryable};
use std::fmt::Write;

pub(super) const POINT_BUCKETS: [usize; 4] = [16, 64, 256, MAX_POINT_KEYS];
pub(super) const MAX_POINT_KEYS: usize = 768;
const POINT_LIMITS: PointLimits = PointLimits {
    max: MAX_POINT_KEYS,
    degraded: 256,
};

impl MysqlStore {
    pub(crate) async fn get_value<U>(&self, key: impl Key) -> trc::Result<Option<U>>
    where
        U: Deserialize + 'static,
    {
        let mut conn = self.conn_pool.get_conn().await.map_err(into_error)?;
        let s = conn
            .prep(&*self.sql.get(key.subspace()).get_value)
            .await
            .map_err(into_error)?;
        let key = key.serialize(0);
        conn.exec_first::<Vec<u8>, _, _>(&s, (&key,))
            .await
            .map_err(into_error)
            .and_then(|r| {
                if let Some(r) = r {
                    Ok(Some(U::deserialize_owned_with_key(&key, r)?))
                } else {
                    Ok(None)
                }
            })
    }

    pub(crate) async fn key_exists(&self, key: impl Key) -> trc::Result<bool> {
        let mut conn = self.conn_pool.get_conn().await.map_err(into_error)?;
        let s = conn
            .prep(&*self.sql.get(key.subspace()).key_exists)
            .await
            .map_err(into_error)?;
        let key = key.serialize(0);
        conn.exec_first::<u8, _, _>(&s, (&key,))
            .await
            .map_err(into_error)
            .map(|r| r.is_some())
    }

    pub(crate) async fn iterate<T: Key>(
        &self,
        params: IterateParams<T>,
        mut cb: impl for<'x> FnMut(&'x [u8], &'x [u8]) -> trc::Result<bool> + Sync + Send,
    ) -> trc::Result<()> {
        debug_assert_ne!(params.fetch, Fetch::Limit(0));
        let mut conn = self.conn_pool.get_conn().await.map_err(into_error)?;
        let subspace = params.begin.subspace();
        let stmts = self.sql.get(subspace);
        let column = ValueColumn::new(params.values, subspace);
        let mut scan = IterateScan::new(&params);

        loop {
            let limit = scan.next_chunk();
            let (statement, bound) = match limit {
                Some(limit) if limit > 1 => (
                    stmts.iterate_limit(params.ascending, params.values),
                    Some(limit),
                ),
                limit => (
                    stmts.iterate(limit.is_some(), params.ascending, params.values),
                    None,
                ),
            };
            let mut timed_out = None;

            let result = match conn.prep(statement).await {
                Ok(s) => match bound {
                    Some(bound) => {
                        conn.exec_stream::<Row, _, _>(
                            &s,
                            (scan.from.clone(), scan.to.clone(), bound),
                        )
                        .await
                    }
                    None => {
                        conn.exec_stream::<Row, _, _>(&s, (scan.from.clone(), scan.to.clone()))
                            .await
                    }
                },
                Err(err) => Err(err),
            };
            match result {
                Ok(mut rows) => loop {
                    match rows.try_next().await {
                        Ok(Some(mut row)) => {
                            let value = RowValue::take(&mut row, column)?;
                            let key = row
                                .take_opt::<Vec<u8>, _>(0)
                                .unwrap_or_else(|| Ok(vec![]))
                                .map_err(into_error)?;

                            if scan.is_repeated(&key) {
                                continue;
                            }

                            if !cb(&key, value.as_slice())? || !scan.wants_more() {
                                return Ok(());
                            }

                            scan.delivered_owned(key);
                        }
                        Ok(None) => break,
                        Err(err) if is_timeout_error(&err) => {
                            timed_out = Some(err);
                            break;
                        }
                        Err(err) => return Err(into_error(err)),
                    }
                },
                Err(err) if is_timeout_error(&err) => timed_out = Some(err),
                Err(err) => return Err(into_error(err)),
            }

            if !scan.has_next_chunk(timed_out.is_some()).await {
                return timed_out.map_or(Ok(()), |err| Err(into_error(err)));
            }
        }
    }

    pub(crate) async fn iterate_many<T: Key>(
        &self,
        ranges: Vec<IterateParams<T>>,
        mut cb: impl for<'x> FnMut(&'x [u8], &'x [u8]) -> trc::Result<bool> + Sync + Send,
    ) -> trc::Result<()> {
        let Some(first) = ranges.first() else {
            return Ok(());
        };
        let subspace = first.begin.subspace();
        let column = ValueColumn::new(first.values, subspace);
        let mut conn = PooledConn::new(self.conn_pool.get_conn().await.map_err(into_error)?);

        match point_keys(&ranges) {
            Some(keys) => iterate_points(&mut conn, subspace.name(), &keys, column, &mut cb).await,
            None => {
                self.iterate_ranges(conn, subspace, RangeScan::new(&ranges), column, &mut cb)
                    .await
            }
        }
    }

    pub(crate) async fn get_counter(
        &self,
        key: impl Into<ValueKey<ValueClass>> + Sync + Send,
    ) -> trc::Result<i64> {
        let key = key.into();
        let subspace = key.subspace();
        let key = key.serialize(0);
        let mut conn = self.conn_pool.get_conn().await.map_err(into_error)?;
        let s = conn
            .prep(&*self.sql.get(subspace).get_value)
            .await
            .map_err(into_error)?;
        match conn.exec_first::<i64, _, _>(&s, (key,)).await {
            Ok(Some(num)) => Ok(num),
            Ok(None) => Ok(0),
            Err(e) => Err(into_error(e)),
        }
    }
}

#[derive(Clone, Copy)]
pub(super) enum PointRows {
    Keys,
    Values,
    ForUpdate,
}

impl From<bool> for PointRows {
    fn from(values: bool) -> Self {
        if values {
            PointRows::Values
        } else {
            PointRows::Keys
        }
    }
}

async fn iterate_points(
    conn: &mut PooledConn,
    table: &str,
    keys: &[Vec<u8>],
    column: ValueColumn,
    cb: RangeCallback<'_>,
) -> trc::Result<()> {
    let mut scan = PointScan::new(keys, POINT_LIMITS);

    loop {
        let before = scan.pending.len();
        let Some(timeout) = points_attempt(conn, table, &mut scan, column, cb).await? else {
            return Ok(());
        };
        if !scan
            .is_retryable(before, timeout)
            .await
            .map_err(into_error)?
        {
            return Ok(());
        }
    }
}

async fn points_attempt(
    conn: &mut PooledConn,
    table: &str,
    scan: &mut PointScan<'_>,
    column: ValueColumn,
    cb: RangeCallback<'_>,
) -> trc::Result<Option<Timeout<mysql_async::Error>>> {
    let size = scan.keys_per_statement();
    if scan.pending.len() <= size {
        let (query, params) =
            point_statement(table, PointRows::from(column.is_selected()), scan.pending);
        return match emit(
            &mut **conn,
            &query,
            params,
            column,
            false,
            &mut scan.last_key,
            cb,
        )
        .await?
        {
            Emitted::Done | Emitted::Stopped => Ok(None),
            Emitted::TimedOut { error, .. } => Ok(Some(Timeout::Statement(error))),
        };
    }

    let error = match begin_read(conn).await? {
        Ok(mut trx) => {
            while !scan.pending.is_empty() {
                let (chunk, rest) = scan.pending.split_at(scan.pending.len().min(size));
                let (query, params) =
                    point_statement(table, PointRows::from(column.is_selected()), chunk);
                match emit(
                    &mut trx,
                    &query,
                    params,
                    column,
                    false,
                    &mut scan.last_key,
                    cb,
                )
                .await?
                {
                    Emitted::Done => scan.pending = rest,
                    Emitted::Stopped => return Ok(None),
                    Emitted::TimedOut { error, .. } => {
                        trx.rollback().await.map_err(into_error)?;
                        return Ok(Some(Timeout::Statement(error)));
                    }
                }
            }
            trx.commit().await.map_err(into_error)?;
            return Ok(None);
        }
        Err(error) => error,
    };
    end_failed_begin(conn).await?;
    Ok(Some(Timeout::Begin(error)))
}

pub(super) fn point_statement<K: AsRef<[u8]>>(
    table: &str,
    rows: PointRows,
    keys: &[K],
) -> (String, Vec<Value>) {
    let slots = POINT_BUCKETS
        .into_iter()
        .find(|bucket| *bucket >= keys.len())
        .unwrap_or(MAX_POINT_KEYS);
    let (columns, order) = match rows {
        PointRows::Keys => ("k", " ORDER BY k"),
        PointRows::Values => ("k, v", " ORDER BY k"),
        PointRows::ForUpdate => ("k, v", " FOR UPDATE"),
    };
    let mut query = String::with_capacity(slots * 2 + table.len() + 48);
    let _ = write!(query, "SELECT {columns} FROM {table} WHERE k IN (?");
    for _ in 1..slots {
        query.push_str(",?");
    }
    query.push(')');
    query.push_str(order);

    let mut params = Vec::with_capacity(slots);
    params.extend(keys.iter().map(|key| Value::Bytes(key.as_ref().to_vec())));
    params.resize(slots, Value::NULL);
    (query, params)
}

impl MysqlStore {
    async fn iterate_ranges(
        &self,
        mut conn: PooledConn,
        subspace: Subspace,
        mut scan: RangeScan,
        column: ValueColumn,
        cb: RangeCallback<'_>,
    ) -> trc::Result<()> {
        let table = subspace.name();

        loop {
            let attempt = ranges_attempt(&mut conn, table, &mut scan, column, cb).await?;
            match scan.next_step(attempt).await? {
                RangeStep::Finished => return Ok(()),
                RangeStep::Retry => {}
                RangeStep::IterateEach => {
                    drop(conn);
                    return self.iterate_each(subspace, &scan, column, cb).await;
                }
            }
        }
    }

    async fn iterate_each(
        &self,
        subspace: Subspace,
        scan: &RangeScan,
        column: ValueColumn,
        cb: RangeCallback<'_>,
    ) -> trc::Result<()> {
        let mut stopped = false;
        for params in scan.remaining(subspace, column) {
            self.iterate(params, |key, value| {
                let more = cb(key, value)?;
                stopped = !more;
                Ok(more)
            })
            .await?;
            if stopped {
                break;
            }
        }
        Ok(())
    }
}

fn range_query(table: &str, values: bool, count: usize) -> String {
    debug_assert!(count > 0);
    let mut query = String::with_capacity(count * 24 + 40);
    query.push_str(if values {
        "SELECT k, v FROM "
    } else {
        "SELECT k FROM "
    });
    query.push_str(table);
    query.push_str(" WHERE ");
    for i in 0..count {
        if i > 0 {
            query.push_str(" OR ");
        }
        query.push_str("(k >= ? AND k <= ?)");
    }
    query.push_str(" ORDER BY k ASC");
    query
}

fn range_params(bounds: &[Bounds]) -> Vec<Value> {
    bounds
        .iter()
        .flat_map(|(begin, end)| [Value::Bytes(begin.clone()), Value::Bytes(end.clone())])
        .collect()
}

async fn ranges_attempt(
    conn: &mut PooledConn,
    table: &str,
    scan: &mut RangeScan,
    column: ValueColumn,
    cb: RangeCallback<'_>,
) -> trc::Result<RangeAttempt> {
    if scan.is_finished() {
        return Ok(RangeAttempt::Finished);
    } else if scan.is_single_statement() {
        let chunk = scan.chunk();
        return Ok(
            match emit(
                &mut **conn,
                &range_query(table, column.is_selected(), chunk.len()),
                range_params(chunk),
                column,
                scan.cursor.resumed,
                &mut scan.cursor.last_key,
                cb,
            )
            .await?
            {
                Emitted::Done | Emitted::Stopped => RangeAttempt::Finished,
                Emitted::TimedOut { delivered, .. } => scan.chunk_timed_out(delivered),
            },
        );
    }

    let error = match begin_read(conn).await? {
        Ok(mut trx) => {
            while !scan.is_finished() {
                let chunk = scan.chunk();
                match emit(
                    &mut trx,
                    &range_query(table, column.is_selected(), chunk.len()),
                    range_params(chunk),
                    column,
                    scan.cursor.resumed,
                    &mut scan.cursor.last_key,
                    cb,
                )
                .await?
                {
                    Emitted::Done => scan.chunk_done(),
                    Emitted::Stopped => return Ok(RangeAttempt::Finished),
                    Emitted::TimedOut { delivered, .. } => {
                        let timed_out = scan.chunk_timed_out(delivered);
                        trx.rollback().await.map_err(into_error)?;
                        return Ok(timed_out);
                    }
                }
            }
            trx.commit().await.map_err(into_error)?;
            return Ok(RangeAttempt::Finished);
        }
        Err(error) => error,
    };
    end_failed_begin(conn).await?;
    Ok(RangeAttempt::BeginTimedOut(into_error(error)))
}

async fn begin_read(conn: &mut Conn) -> trc::Result<Result<Transaction<'_>, mysql_async::Error>> {
    let mut tx_opts = TxOpts::default();
    tx_opts
        .with_consistent_snapshot(true)
        .with_isolation_level(IsolationLevel::RepeatableRead);
    #[cfg(stalwart_tests)]
    if crate::backend::sql_fault::is_armed() {
        conn.query_drop("START TRANSACTION WITH CONSISTENT SNAPSHOT")
            .await
            .map_err(into_error)?;
        return Ok(Err(mysql_async::Error::Server(mysql_async::ServerError {
            code: super::ER_LOCK_WAIT_TIMEOUT,
            message: "Injected begin timeout".into(),
            state: "HY000".into(),
        })));
    }
    match conn.start_transaction(tx_opts).await {
        Ok(trx) => Ok(Ok(trx)),
        Err(error) if is_timeout_error(&error) => Ok(Err(error)),
        Err(error) => Err(into_error(error)),
    }
}

async fn end_failed_begin(conn: &mut PooledConn) -> trc::Result<()> {
    #[cfg(stalwart_tests)]
    let statement = if crate::backend::sql_fault::fire() {
        "SELECT 1 FROM injected_missing_table"
    } else {
        "ROLLBACK"
    };
    #[cfg(not(stalwart_tests))]
    let statement = "ROLLBACK";
    let ended = conn.query_drop(statement).await;
    conn.end_transaction(ended)
}

async fn emit<Q: Queryable>(
    q: &mut Q,
    query: &str,
    params: Vec<Value>,
    column: ValueColumn,
    resumed: bool,
    last_key: &mut Vec<u8>,
    cb: RangeCallback<'_>,
) -> trc::Result<Emitted<mysql_async::Error>> {
    let s = match q.prep(query).await {
        Ok(s) => s,
        Err(error) if is_timeout_error(&error) => {
            return Ok(Emitted::TimedOut {
                error,
                delivered: false,
            });
        }
        Err(error) => return Err(into_error(error)),
    };
    let mut rows = match q.exec_stream::<Row, _, _>(&s, params).await {
        Ok(rows) => rows,
        Err(error) if is_timeout_error(&error) => {
            return Ok(Emitted::TimedOut {
                error,
                delivered: false,
            });
        }
        Err(error) => return Err(into_error(error)),
    };
    let mut skip_resumed = resumed;
    let mut delivered = false;

    loop {
        match rows.try_next().await {
            Ok(Some(mut row)) => {
                let value = RowValue::take(&mut row, column)?;
                let key = row
                    .take_opt::<Vec<u8>, _>(0)
                    .unwrap_or_else(|| Ok(vec![]))
                    .map_err(into_error)?;

                if skip_resumed {
                    skip_resumed = false;
                    if key == *last_key {
                        continue;
                    }
                }

                if !cb(&key, value.as_slice())? {
                    return Ok(Emitted::Stopped);
                }

                *last_key = key;
                delivered = true;
            }
            Ok(None) => return Ok(Emitted::Done),
            Err(error) if is_timeout_error(&error) => {
                return Ok(Emitted::TimedOut { error, delivered });
            }
            Err(error) => return Err(into_error(error)),
        }
    }
}

enum RowValue {
    Bytes(Vec<u8>),
    Counter([u8; 8]),
}

impl RowValue {
    #[inline]
    fn take(row: &mut Row, column: ValueColumn) -> trc::Result<Self> {
        match column {
            ValueColumn::Skip => Ok(RowValue::Bytes(Vec::new())),
            ValueColumn::Bytes => row
                .take_opt::<Vec<u8>, _>(1)
                .unwrap_or_else(|| Ok(Vec::new()))
                .map(RowValue::Bytes)
                .map_err(into_error),
            ValueColumn::Counter => row
                .take_opt::<i64, _>(1)
                .unwrap_or(Ok(0))
                .map(|value| RowValue::Counter(value.to_le_bytes()))
                .map_err(into_error),
        }
    }

    #[inline]
    fn as_slice(&self) -> &[u8] {
        match self {
            RowValue::Bytes(bytes) => bytes,
            RowValue::Counter(bytes) => bytes,
        }
    }
}
