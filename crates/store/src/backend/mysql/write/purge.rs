/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{
    Key, Shape, Subspace,
    backend::{
        mysql::{
            MysqlStore, into_error, is_chunk_too_large_error, is_deadlock_error, sql::SubspaceSql,
        },
        sql::chunk::{ChunkedDelete, DELETE_CHUNK_SIZE},
    },
};
use mysql_async::{Conn, Error, prelude::Queryable};

impl MysqlStore {
    pub(crate) async fn purge_store(&self) -> trc::Result<()> {
        let mut conn = self.conn_pool.get_conn().await.map_err(into_error)?;
        for subspace in Subspace::ALL
            .iter()
            .copied()
            .filter(|subspace| matches!(subspace.shape(), Shape::Counter))
        {
            purge_table(&mut conn, self.sql.get(subspace)).await?;
        }

        Ok(())
    }

    pub(crate) async fn delete_range(&self, from: impl Key, to: impl Key) -> trc::Result<()> {
        let mut conn = self.conn_pool.get_conn().await.map_err(into_error)?;
        let stmts = self.sql.get(from.subspace());
        let mut from = from.serialize(0);
        let to = to.serialize(0);

        let mut retry = ChunkedDelete::new();

        let delete_limit = conn
            .prep(&*stmts.delete_range_limit)
            .await
            .map_err(into_error)?;
        match conn
            .exec_drop(&delete_limit, (&from, &to, DELETE_CHUNK_SIZE as u64))
            .await
        {
            Ok(_) if conn.affected_rows() < DELETE_CHUNK_SIZE as u64 => return Ok(()),
            Ok(_) => (),
            Err(err) => recover(&mut retry, err).await?,
        }

        let delete = conn.prep(&*stmts.delete_range).await.map_err(into_error)?;
        let boundary = conn
            .prep(&*stmts.range_boundary)
            .await
            .map_err(into_error)?;

        loop {
            let chunk_size = retry.chunk_size() as u64;

            loop {
                let next = match conn
                    .exec_first::<Vec<u8>, _, _>(&boundary, (&from, &to, chunk_size))
                    .await
                {
                    Ok(next) => next,
                    Err(err) => {
                        recover(&mut retry, err).await?;
                        break;
                    }
                };

                match conn
                    .exec_drop(&delete, (&from, next.as_ref().unwrap_or(&to)))
                    .await
                {
                    Ok(_) => retry.progressed(),
                    Err(err) => {
                        recover(&mut retry, err).await?;
                        break;
                    }
                }

                match next {
                    Some(next) => from = next,
                    None => return Ok(()),
                }
            }
        }
    }
}

async fn purge_table(conn: &mut Conn, stmts: &SubspaceSql) -> trc::Result<()> {
    let s = conn.prep(&*stmts.purge_zero).await.map_err(into_error)?;

    match conn.exec_drop(&s, ()).await {
        Ok(_) => return Ok(()),
        Err(err) if is_chunk_too_large_error(&err) || is_deadlock_error(&err) => (),
        Err(err) => return Err(into_error(err)),
    }

    let purge = conn
        .prep(&*stmts.purge_zero_range)
        .await
        .map_err(into_error)?;
    let purge_last = conn
        .prep(&*stmts.purge_zero_from)
        .await
        .map_err(into_error)?;
    let boundary = conn
        .prep(&*stmts.purge_boundary)
        .await
        .map_err(into_error)?;
    let mut retry = ChunkedDelete::new();
    let mut from = Vec::new();

    loop {
        let chunk_size = retry.chunk_size() as u64;

        loop {
            let next = match conn
                .exec_first::<Vec<u8>, _, _>(&boundary, (&from, chunk_size))
                .await
            {
                Ok(next) => next,
                Err(err) => {
                    recover(&mut retry, err).await?;
                    break;
                }
            };

            let result = match &next {
                Some(next) => conn.exec_drop(&purge, (&from, next)).await,
                None => conn.exec_drop(&purge_last, (&from,)).await,
            };

            match result {
                Ok(_) => retry.progressed(),
                Err(err) => {
                    recover(&mut retry, err).await?;
                    break;
                }
            }

            match next {
                Some(next) => from = next,
                None => return Ok(()),
            }
        }
    }
}

async fn recover(retry: &mut ChunkedDelete, err: Error) -> trc::Result<()> {
    let can_continue = if is_chunk_too_large_error(&err) {
        retry.degrade().await
    } else {
        is_deadlock_error(&err) && retry.retry().await
    };
    if can_continue {
        Ok(())
    } else {
        Err(into_error(err))
    }
}
