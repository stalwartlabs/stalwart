/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::execute;
use crate::{
    Key, Shape, Subspace,
    backend::sqlite::{SqliteStore, into_error},
};
use trc::AddContext;

impl SqliteStore {
    pub(crate) fn purge_store(&self) -> impl Future<Output = trc::Result<()>> {
        let manager = self.conn_pool.clone();
        let sql = self.sql.clone();

        self.spawn_worker(move || {
            let conn = manager.get().map_err(into_error)?;
            for subspace in Subspace::ALL
                .iter()
                .copied()
                .filter(|subspace| matches!(subspace.shape(), Shape::Counter))
            {
                execute(&conn, &sql.get(subspace).purge_zero, []).caused_by(trc::location!())?;
            }

            conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")
                .map_err(into_error)
                .caused_by(trc::location!())?;

            Ok(())
        })
    }

    pub(crate) fn delete_range(
        &self,
        from: impl Key,
        to: impl Key,
    ) -> impl Future<Output = trc::Result<()>> {
        let manager = self.conn_pool.clone();
        let sql = self.sql.clone();
        let subspace = from.subspace();
        let from = from.serialize(0);
        let to = to.serialize(0);

        self.spawn_worker(move || {
            let conn = manager.get().map_err(into_error)?;

            execute(&conn, &sql.get(subspace).delete_range, [from, to])
                .map(|_| ())
                .caused_by(trc::location!())
        })
    }
}
