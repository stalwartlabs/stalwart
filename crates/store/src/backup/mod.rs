/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

#[cfg(any(feature = "rocks", feature = "sqlite"))]
pub(crate) mod archive;
#[cfg(any(feature = "rocks", feature = "sqlite"))]
pub(crate) mod target;

use crate::{
    RegistryStoreInner, Store, registry::local::RegistryInit, write::blob_codec::BlobOpts,
};
#[cfg(any(feature = "rocks", feature = "sqlite"))]
use registry::schema::structs::DataStore;
use registry::schema::{enums::BackupVerifyMode, structs};
use std::path::PathBuf;
#[cfg(any(feature = "rocks", feature = "sqlite"))]
use std::{
    fmt::Display,
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};
use trc::AddContext;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BackupVerify {
    None,
    Size,
    Full,
}

impl From<BackupVerifyMode> for BackupVerify {
    fn from(mode: BackupVerifyMode) -> Self {
        match mode {
            BackupVerifyMode::None => BackupVerify::None,
            BackupVerifyMode::Size => BackupVerify::Size,
            BackupVerifyMode::Full => BackupVerify::Full,
        }
    }
}

#[derive(Clone)]
pub struct BackupParams {
    pub target: structs::BackupTarget,
    pub opts: BlobOpts,
    pub verify: BackupVerify,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackupInfo {
    pub name: String,
    pub size: u64,
    pub stored: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RestoreMode {
    RequireEmpty,
    Overwrite,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestoreParams {
    pub source: PathBuf,
    pub backup_name: Option<String>,
    pub key: Option<String>,
    pub mode: RestoreMode,
}

impl Store {
    #[cfg_attr(
        not(any(feature = "rocks", feature = "sqlite")),
        allow(unused_variables)
    )]
    pub async fn backup(&self, params: BackupParams) -> trc::Result<BackupInfo> {
        match self {
            #[cfg(feature = "rocks")]
            Self::RocksDb(store) => store.backup(params).await,
            #[cfg(feature = "sqlite")]
            Self::SQLite(store) => store.backup(params).await,
            Self::None => Err(trc::StoreEvent::NotConfigured.into()),
            _ => Err(trc::StoreEvent::NotSupported.into_err().details(
                "Backups are only supported for RocksDB and SQLite data stores, use the native backup tools of this database instead",
            )),
        }
        .caused_by(trc::location!())
    }

    pub fn supports_backup(&self) -> bool {
        match self {
            #[cfg(feature = "rocks")]
            Self::RocksDb(_) => true,
            #[cfg(feature = "sqlite")]
            Self::SQLite(_) => true,
            _ => false,
        }
    }
}

#[cfg_attr(
    not(any(feature = "rocks", feature = "sqlite")),
    allow(unused_variables)
)]
pub async fn restore_data_store(
    config_path: PathBuf,
    params: RestoreParams,
) -> Result<BackupInfo, String> {
    let data_store = match RegistryStoreInner::new(config_path).read_data_store().await {
        RegistryInit::Ok(data_store) => *data_store,
        RegistryInit::Err(err) => return Err(err),
        RegistryInit::Bootstrap => {
            return Err("No data store is configured, nothing to restore into".to_string());
        }
    };

    match data_store {
        #[cfg(feature = "rocks")]
        DataStore::RocksDb(config) => {
            crate::backend::rocksdb::RocksDbStore::restore(config, params).await
        }
        #[cfg(feature = "sqlite")]
        DataStore::Sqlite(config) => {
            crate::backend::sqlite::SqliteStore::restore(config, params).await
        }
        _ => Err(
            "Restoring backups is only supported for RocksDB and SQLite data stores".to_string(),
        ),
    }
}

#[cfg(any(feature = "rocks", feature = "sqlite"))]
pub(crate) fn verification_failed(reason: impl Display) -> trc::Error {
    trc::StoreEvent::DataCorruption
        .reason(reason)
        .details("Backup failed verification")
}

#[cfg(any(feature = "rocks", feature = "sqlite"))]
pub(crate) fn backup_error(reason: impl Display) -> trc::Error {
    trc::StoreEvent::UnexpectedError
        .reason(reason)
        .details("Backup failed")
}

#[cfg(any(feature = "rocks", feature = "sqlite"))]
pub(crate) fn with_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.as_os_str().to_os_string();
    name.push(suffix);
    PathBuf::from(name)
}

#[cfg(any(feature = "rocks", feature = "sqlite"))]
pub(crate) async fn run_restore<V, F>(f: F) -> Result<V, String>
where
    F: FnOnce() -> Result<V, String> + Send + 'static,
    V: Send + 'static,
{
    tokio::task::spawn_blocking(f)
        .await
        .map_err(|err| format!("Restore thread failed: {err}"))?
}

#[cfg(any(feature = "rocks", feature = "sqlite"))]
pub(crate) fn in_use_error(path: &Path) -> String {
    format!(
        "Database {} is in use by a running server; stop the server before restoring",
        path.display()
    )
}

#[cfg(any(feature = "rocks", feature = "sqlite"))]
pub(crate) fn remove_dir_if_exists(path: &Path) -> std::io::Result<()> {
    match std::fs::remove_dir_all(path) {
        Err(err) if err.kind() != std::io::ErrorKind::NotFound => Err(err),
        _ => Ok(()),
    }
}

#[cfg(any(feature = "rocks", feature = "sqlite"))]
#[cfg_attr(not(unix), allow(unused_variables))]
pub(crate) fn sync_dir(path: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    std::fs::File::open(path)?.sync_all()?;
    Ok(())
}

#[cfg(any(feature = "rocks", feature = "sqlite"))]
pub(crate) fn sync_parent(path: &Path) -> std::io::Result<()> {
    match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => sync_dir(parent),
        _ => sync_dir(Path::new(".")),
    }
}

#[cfg(feature = "rocks")]
pub(crate) fn normalize_path(path: &Path) -> PathBuf {
    path.components().collect()
}

#[cfg(feature = "sqlite")]
pub(crate) fn remove_file_if_exists(path: &Path) -> std::io::Result<()> {
    match std::fs::remove_file(path) {
        Err(err) if err.kind() != std::io::ErrorKind::NotFound => Err(err),
        _ => Ok(()),
    }
}

#[cfg(any(feature = "rocks", feature = "sqlite"))]
#[derive(Debug, Default)]
pub(crate) struct BackupLock(Arc<AtomicBool>);

#[cfg(any(feature = "rocks", feature = "sqlite"))]
pub(crate) struct BackupLockGuard(Arc<AtomicBool>);

#[cfg(any(feature = "rocks", feature = "sqlite"))]
impl BackupLock {
    pub(crate) fn acquire(&self) -> trc::Result<BackupLockGuard> {
        if self
            .0
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_ok()
        {
            Ok(BackupLockGuard(self.0.clone()))
        } else {
            Err(trc::StoreEvent::UnexpectedError
                .into_err()
                .details("A backup is already running"))
        }
    }
}

#[cfg(any(feature = "rocks", feature = "sqlite"))]
impl Drop for BackupLockGuard {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}
