/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::{RocksDbStore, into_error};
use crate::{
    backend::worker,
    backup::{
        BackupInfo, BackupParams, RestoreMode, RestoreParams,
        archive::{self, BackupBackend, LocalFile},
        backup_error, in_use_error, normalize_path, remove_dir_if_exists, run_restore, sync_dir,
        target::Target,
    },
};
use registry::schema::structs;
use rocksdb::checkpoint::Checkpoint;
use std::{fs::DirEntry, io, path::Path};

const CHECKPOINT_DIR: &str = ".stalwart-backup-checkpoint";
const BACKUP_STAGING_DIR: &str = ".stalwart-backup-staging";
const STAGING_DIR: &str = ".stalwart-restore";
const PREVIOUS_DIR: &str = ".stalwart-previous";
const RESERVED_DIRS: [&str; 4] = [
    CHECKPOINT_DIR,
    BACKUP_STAGING_DIR,
    STAGING_DIR,
    PREVIOUS_DIR,
];
const CURRENT_FILE: &str = "CURRENT";
const MANIFEST_PREFIX: &str = "MANIFEST-";
const LOCK_ERRORS: [&str; 2] = ["While lock file", "lock hold by current process"];

impl RocksDbStore {
    pub(crate) async fn backup(&self, params: BackupParams) -> trc::Result<BackupInfo> {
        let _guard = self.backup_lock.acquire()?;
        let target = Target::open(params.target.clone()).await?;
        let db = self.db.clone();
        let db_path = normalize_path(db.path());
        let checkpoint = db_path.join(CHECKPOINT_DIR);
        let staging = db_path.join(BACKUP_STAGING_DIR);

        let checkpoint_dir = checkpoint.clone();
        let files = worker::spawn_long(move || {
            remove_dir_if_exists(&checkpoint_dir).map_err(backup_error)?;
            Checkpoint::new(db.as_ref())
                .and_then(|checkpoint| checkpoint.create_checkpoint(&checkpoint_dir))
                .map_err(into_error)?;
            list_files(&checkpoint_dir).map_err(backup_error)
        })
        .await;

        let result = match files {
            Ok(files) => {
                archive::write_backup(&target, BackupBackend::RocksDb, files, &params, &staging)
                    .await
            }
            Err(err) => Err(err),
        };
        let cleanup =
            worker::spawn_long(move || remove_dir_if_exists(&checkpoint).map_err(backup_error))
                .await;
        let info = result?;
        cleanup?;
        Ok(info)
    }

    pub(crate) async fn restore(
        config: structs::RocksDbStore,
        params: RestoreParams,
    ) -> Result<BackupInfo, String> {
        let db_path = normalize_path(Path::new(&config.path));
        let staging = db_path.join(STAGING_DIR);
        let previous = db_path.join(PREVIOUS_DIR);
        if previous.exists() {
            return Err(format!(
                "{} exists because an earlier restore was interrupted while replacing the files in {}; it holds the database files that were being replaced, move them back or delete it, then run the restore again",
                previous.display(),
                db_path.display()
            ));
        }
        if !is_empty_dir(&db_path)? {
            if params.mode == RestoreMode::RequireEmpty {
                return Err(format!(
                    "Database directory {} is not empty; stop the server and move it away, or pass --force to overwrite it",
                    db_path.display()
                ));
            }
            if let Err(err) = RocksDbStore::open(config).await
                && LOCK_ERRORS
                    .iter()
                    .any(|lock_error| err.contains(lock_error))
            {
                return Err(in_use_error(&db_path));
            }
        }

        remove_dir_if_exists(&staging)
            .map_err(|err| format!("Failed to remove {}: {err}", staging.display()))?;
        std::fs::create_dir_all(&staging)
            .map_err(|err| format!("Failed to create {}: {err}", staging.display()))?;

        let read_staging = staging.clone();
        let restored = run_restore(move || {
            let info = archive::read_backup(
                &params.source,
                params.backup_name.as_deref(),
                params.key.as_deref(),
                BackupBackend::RocksDb,
                &read_staging,
            )?;
            check_restored(&read_staging)?;
            sync_dir(&read_staging)
                .map_err(|err| format!("Failed to sync {}: {err}", read_staging.display()))?;
            Ok(info)
        })
        .await;
        let info = match restored {
            Ok(info) => info,
            Err(err) => {
                remove_dir_if_exists(&staging).ok();
                return Err(err);
            }
        };

        if let Err(err) = move_entries(&db_path, &previous) {
            let mut message = format!(
                "Failed to move the database files in {} away: {err}",
                db_path.display()
            );
            if let Err(rollback) =
                move_entries(&previous, &db_path).and_then(|_| remove_dir_if_exists(&previous))
            {
                message = format!(
                    "{message}; the moved files could not be put back ({rollback}) and remain in {}",
                    previous.display()
                );
            }
            remove_dir_if_exists(&staging).ok();
            return Err(message);
        }
        if let Err(err) = move_entries(&staging, &db_path) {
            let mut message = format!(
                "Failed to move the restored database into {}: {err}",
                db_path.display()
            );
            if let Err(rollback) = remove_entries(&db_path)
                .and_then(|_| move_entries(&previous, &db_path))
                .and_then(|_| remove_dir_if_exists(&previous))
            {
                message = format!(
                    "{message}; the original database files could not be moved back ({rollback}) and remain in {}",
                    previous.display()
                );
            }
            remove_dir_if_exists(&staging).ok();
            return Err(message);
        }
        remove_dir_if_exists(&staging)
            .and_then(|_| sync_dir(&db_path))
            .map_err(|err| {
                format!(
                    "Failed to finish the restore into {}: {err}",
                    db_path.display()
                )
            })?;
        if let Err(err) = remove_dir_if_exists(&previous) {
            return Err(format!(
                "Backup {} was restored into {}, but {} could not be removed: {err}; delete it before the next restore",
                info.name,
                db_path.display(),
                previous.display()
            ));
        }

        Ok(info)
    }
}

fn check_restored(dir: &Path) -> Result<(), String> {
    let current = std::fs::read_to_string(dir.join(CURRENT_FILE)).unwrap_or_default();
    let manifest = current.trim_end();
    let is_valid = manifest
        .strip_prefix(MANIFEST_PREFIX)
        .is_some_and(|number| !number.is_empty() && number.bytes().all(|b| b.is_ascii_digit()))
        && dir.join(manifest).is_file();
    if is_valid {
        Ok(())
    } else {
        Err(format!(
            "The restored database is damaged: {CURRENT_FILE} does not point to a manifest in the backup"
        ))
    }
}

fn list_files(dir: &Path) -> io::Result<Vec<LocalFile>> {
    let mut files = Vec::new();
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        if entry.file_type()?.is_file()
            && let Some(name) = entry.file_name().to_str()
        {
            files.push(LocalFile {
                name: name.to_string(),
                path: entry.path(),
            });
        }
    }
    files.sort_unstable_by(|a, b| a.name.cmp(&b.name));
    Ok(files)
}

fn database_entries(dir: &Path) -> io::Result<impl Iterator<Item = io::Result<DirEntry>>> {
    Ok(std::fs::read_dir(dir)?.filter(|entry| {
        entry.as_ref().map_or(true, |entry| {
            entry
                .file_name()
                .to_str()
                .is_none_or(|name| !RESERVED_DIRS.contains(&name))
        })
    }))
}

fn move_entries(from: &Path, to: &Path) -> io::Result<()> {
    std::fs::create_dir_all(to)?;
    for entry in database_entries(from)?.collect::<io::Result<Vec<_>>>()? {
        std::fs::rename(entry.path(), to.join(entry.file_name()))?;
    }
    Ok(())
}

fn remove_entries(dir: &Path) -> io::Result<()> {
    for entry in database_entries(dir)?.collect::<io::Result<Vec<_>>>()? {
        if entry.file_type()?.is_dir() {
            std::fs::remove_dir_all(entry.path())?;
        } else {
            std::fs::remove_file(entry.path())?;
        }
    }
    Ok(())
}

fn is_empty_dir(path: &Path) -> Result<bool, String> {
    match database_entries(path) {
        Ok(mut entries) => Ok(entries.next().is_none()),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(true),
        Err(err) => Err(format!("Failed to read {}: {err}", path.display())),
    }
}

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../../../stalwart-tests/unit/store/src/backend/rocksdb/backup/tests.rs"]
mod tests;
