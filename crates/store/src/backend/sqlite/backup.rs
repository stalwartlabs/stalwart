/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::{SqliteStore, into_error, main::DEFAULT_DATABASE_FILE};
use crate::{
    backend::worker,
    backup::{
        BackupInfo, BackupParams, RestoreMode, RestoreParams,
        archive::{self, BackupBackend, LocalFile},
        backup_error, in_use_error, remove_dir_if_exists, remove_file_if_exists, run_restore,
        sync_dir, sync_parent,
        target::Target,
        with_suffix,
    },
};
use registry::schema::structs;
use rusqlite::{Connection, ErrorCode, OpenFlags};
use std::{
    path::{Path, PathBuf},
    time::Duration,
};

const SNAPSHOT_SUFFIX: &str = ".stalwart-backup-snapshot";
const STAGING_SUFFIX: &str = ".stalwart-restore";
const BACKUP_STAGING_SUFFIX: &str = ".stalwart-backup-staging";
const SNAPSHOT_NAME: &str = "database.sqlite";
const SIDE_FILE_SUFFIXES: [&str; 2] = ["-wal", "-shm"];

impl SqliteStore {
    pub(crate) async fn backup(&self, params: BackupParams) -> trc::Result<BackupInfo> {
        let _guard = self.backup_lock.acquire()?;
        let target = Target::open(params.target.clone()).await?;
        let pool = self.conn_pool.clone();

        let (snapshot, staging) = worker::spawn_long(move || {
            let conn = pool.get().map_err(into_error)?;
            let db_file = conn
                .path()
                .filter(|path| !path.is_empty())
                .map(PathBuf::from)
                .ok_or_else(|| backup_error("In-memory SQLite databases cannot be backed up"))?;
            let snapshot = with_suffix(&db_file, SNAPSHOT_SUFFIX);
            remove_file_if_exists(&snapshot).map_err(backup_error)?;
            let snapshot_str = snapshot
                .to_str()
                .ok_or_else(|| backup_error("Database path is not valid UTF-8"))?;
            if let Err(err) = conn.execute("VACUUM INTO ?1", [snapshot_str]) {
                remove_file_if_exists(&snapshot).ok();
                return Err(into_error(err));
            }
            Ok((snapshot, with_suffix(&db_file, BACKUP_STAGING_SUFFIX)))
        })
        .await?;

        let files = vec![LocalFile {
            name: SNAPSHOT_NAME.to_string(),
            path: snapshot.clone(),
        }];
        let result =
            archive::write_backup(&target, BackupBackend::Sqlite, files, &params, &staging).await;
        let cleanup =
            worker::spawn_long(move || remove_file_if_exists(&snapshot).map_err(backup_error))
                .await;
        let info = result?;
        cleanup?;
        Ok(info)
    }

    pub(crate) async fn restore(
        config: structs::SqliteStore,
        params: RestoreParams,
    ) -> Result<BackupInfo, String> {
        let db_path = Path::new(&config.path);
        let db_file = if db_path.is_dir() {
            db_path.join(DEFAULT_DATABASE_FILE)
        } else {
            db_path.to_path_buf()
        };

        let side_files = SIDE_FILE_SUFFIXES.map(|suffix| with_suffix(&db_file, suffix));
        if let Some(existing) = [&db_file]
            .into_iter()
            .chain(&side_files)
            .find(|file| file.exists())
        {
            if params.mode == RestoreMode::RequireEmpty {
                return Err(format!(
                    "Database file {} already exists; stop the server and move it away, or pass --force to overwrite it",
                    existing.display()
                ));
            }
            ensure_not_in_use(&db_file)?;
        }

        let staging = with_suffix(&db_file, STAGING_SUFFIX);
        remove_dir_if_exists(&staging)
            .map_err(|err| format!("Failed to remove {}: {err}", staging.display()))?;
        std::fs::create_dir_all(&staging)
            .map_err(|err| format!("Failed to create {}: {err}", staging.display()))?;

        let staged_file = staging.join(SNAPSHOT_NAME);
        let read_staging = staging.clone();
        let check_file = staged_file.clone();
        let restored = run_restore(move || {
            archive::read_backup(
                &params.source,
                params.backup_name.as_deref(),
                params.key.as_deref(),
                BackupBackend::Sqlite,
                &read_staging,
            )
            .and_then(|info| quick_check(&check_file).map(|_| info))
            .and_then(|info| {
                sync_dir(&read_staging)
                    .map(|_| info)
                    .map_err(|err| format!("Failed to sync {}: {err}", read_staging.display()))
            })
        })
        .await;
        let info = match restored {
            Ok(info) => info,
            Err(err) => {
                remove_dir_if_exists(&staging).ok();
                return Err(err);
            }
        };

        for file in &side_files {
            remove_file_if_exists(file)
                .map_err(|err| format!("Failed to remove {}: {err}", file.display()))?;
        }
        std::fs::rename(&staged_file, &db_file)
            .map_err(|err| format!("Failed to move {}: {err}", staged_file.display()))?;
        sync_parent(&db_file)
            .map_err(|err| format!("Failed to sync the parent of {}: {err}", db_file.display()))?;
        remove_dir_if_exists(&staging)
            .map_err(|err| format!("Failed to remove {}: {err}", staging.display()))?;

        Ok(info)
    }
}

fn quick_check(path: &Path) -> Result<(), String> {
    let result: String = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)
        .and_then(|conn| conn.query_row("PRAGMA quick_check", [], |row| row.get(0)))
        .map_err(|err| format!("The restored database is damaged: {err}"))?;
    if result == "ok" {
        Ok(())
    } else {
        Err(format!("The restored database is damaged: {result}"))
    }
}

fn ensure_not_in_use(db_file: &Path) -> Result<(), String> {
    let Ok(conn) = Connection::open_with_flags(db_file, OpenFlags::SQLITE_OPEN_READ_WRITE) else {
        return Ok(());
    };
    if conn.busy_timeout(Duration::ZERO).is_err() {
        return Ok(());
    }
    match conn.execute_batch("PRAGMA locking_mode = EXCLUSIVE; BEGIN EXCLUSIVE; COMMIT;") {
        Err(rusqlite::Error::SqliteFailure(err, _))
            if matches!(
                err.code,
                ErrorCode::DatabaseBusy | ErrorCode::DatabaseLocked
            ) =>
        {
            Err(in_use_error(db_file))
        }
        _ => Ok(()),
    }
}
