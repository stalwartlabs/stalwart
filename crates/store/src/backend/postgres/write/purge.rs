/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

#[cfg(stalwart_tests)]
use crate::backend::postgres::probe;
use crate::{
    Key, Shape, Subspace,
    backend::{
        postgres::{
            PostgresStore, into_error, into_pool_error, is_timeout_error, pool::PgObject,
            sql::SubspaceSql,
        },
        sql::chunk::ChunkedDelete,
    },
};

impl PostgresStore {
    pub(crate) async fn purge_store(&self) -> trc::Result<()> {
        let conn = self.conn_pool.get().await.map_err(into_pool_error)?;

        for subspace in Subspace::ALL
            .iter()
            .copied()
            .filter(|subspace| matches!(subspace.shape(), Shape::Counter))
        {
            purge_table(&conn, self.sql.get(subspace)).await?;
        }

        Ok(())
    }

    pub(crate) async fn delete_range(&self, from: impl Key, to: impl Key) -> trc::Result<()> {
        let conn = self.conn_pool.get().await.map_err(into_pool_error)?;
        let stmts = self.sql.get(from.subspace());
        let mut from = from.serialize(0);
        let to = to.serialize(0);

        let delete = conn
            .prepare_cached(&stmts.delete_range)
            .await
            .map_err(into_error)?;

        #[cfg(stalwart_tests)]
        probe::record(probe::Statement::AutocommitWrite);
        match conn.execute(&delete, &[&from, &to]).await {
            Ok(_) => return Ok(()),
            Err(err) if is_timeout_error(&err) => (),
            Err(err) => return Err(into_error(err)),
        }

        let mut retry = ChunkedDelete::new();

        let boundary = conn
            .prepare_cached(&stmts.range_boundary)
            .await
            .map_err(into_error)?;

        loop {
            let chunk_size = retry.chunk_size() as i64;

            loop {
                let next = match conn.query_opt(&boundary, &[&from, &to, &chunk_size]).await {
                    Ok(next) => match next {
                        Some(row) => Some(row.try_get::<_, Vec<u8>>(0).map_err(into_error)?),
                        None => None,
                    },
                    Err(err) if is_timeout_error(&err) => {
                        if !retry.degrade().await {
                            return Err(into_error(err));
                        }
                        break;
                    }
                    Err(err) => return Err(into_error(err)),
                };

                match conn
                    .execute(&delete, &[&from, next.as_ref().unwrap_or(&to)])
                    .await
                {
                    Ok(_) => retry.progressed(),
                    Err(err) if is_timeout_error(&err) => {
                        if !retry.degrade().await {
                            return Err(into_error(err));
                        }
                        break;
                    }
                    Err(err) => return Err(into_error(err)),
                }

                match next {
                    Some(next) => from = next,
                    None => return Ok(()),
                }
            }
        }
    }
}

async fn purge_table(conn: &PgObject, stmts: &SubspaceSql) -> trc::Result<()> {
    let s = conn
        .prepare_cached(&stmts.purge_zero)
        .await
        .map_err(into_error)?;

    match conn.execute(&s, &[]).await {
        Ok(_) => return Ok(()),
        Err(err) if is_timeout_error(&err) => (),
        Err(err) => return Err(into_error(err)),
    }

    let purge = conn
        .prepare_cached(&stmts.purge_zero_range)
        .await
        .map_err(into_error)?;
    let purge_last = conn
        .prepare_cached(&stmts.purge_zero_from)
        .await
        .map_err(into_error)?;
    let boundary = conn
        .prepare_cached(&stmts.purge_boundary)
        .await
        .map_err(into_error)?;
    let mut retry = ChunkedDelete::new();
    let mut from = Vec::new();

    loop {
        let chunk_size = retry.chunk_size() as i64;

        loop {
            let next = match conn.query_opt(&boundary, &[&from, &chunk_size]).await {
                Ok(next) => match next {
                    Some(row) => Some(row.try_get::<_, Vec<u8>>(0).map_err(into_error)?),
                    None => None,
                },
                Err(err) if is_timeout_error(&err) => {
                    if !retry.degrade().await {
                        return Err(into_error(err));
                    }
                    break;
                }
                Err(err) => return Err(into_error(err)),
            };

            let result = match &next {
                Some(next) => conn.execute(&purge, &[&from, next]).await,
                None => conn.execute(&purge_last, &[&from]).await,
            };

            match result {
                Ok(_) => retry.progressed(),
                Err(err) if is_timeout_error(&err) => {
                    if !retry.degrade().await {
                        return Err(into_error(err));
                    }
                    break;
                }
                Err(err) => return Err(into_error(err)),
            }

            match next {
                Some(next) => from = next,
                None => return Ok(()),
            }
        }
    }
}
