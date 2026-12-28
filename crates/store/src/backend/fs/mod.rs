/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::BlobStore;
use encodify::base32::STALWART;
use registry::schema::structs;
use std::{
    fs::{self, File, Metadata, OpenOptions},
    io::{self, ErrorKind, SeekFrom, Write},
    ops::Range,
    path::{Path, PathBuf},
    sync::Arc,
};
use tokio::{
    io::{AsyncReadExt, AsyncSeekExt},
    task::spawn_blocking,
};

pub struct FsStore {
    path: PathBuf,
    hash_levels: usize,
}

impl FsStore {
    pub async fn open(config: structs::FileSystemStore) -> Result<BlobStore, String> {
        let path = PathBuf::from(&config.path);
        if !path.exists() {
            tokio::fs::create_dir_all(&path)
                .await
                .map_err(|e| format!("Failed to create directory: {e}"))?;
        }

        Ok(BlobStore::Fs(Arc::new(FsStore {
            path,
            hash_levels: std::cmp::min(config.depth as usize, 5),
        })))
    }

    pub(crate) async fn get_blob(
        &self,
        key: &[u8],
        range: Range<usize>,
    ) -> trc::Result<Option<Vec<u8>>> {
        let blob_path = self.build_path(key);
        let blob_size = match tokio::fs::metadata(&blob_path).await {
            Ok(m) => m.len() as usize,
            Err(_) => return Ok(None),
        };
        let mut blob = tokio::fs::File::open(&blob_path)
            .await
            .map_err(into_error)?;

        Ok(Some(if range.start != 0 || range.end != usize::MAX {
            let from_offset = if range.start < blob_size {
                range.start
            } else {
                0
            };
            let mut buf = vec![0; (std::cmp::min(range.end, blob_size) - from_offset) as usize];

            if from_offset > 0 {
                blob.seek(SeekFrom::Start(from_offset as u64))
                    .await
                    .map_err(into_error)?;
            }
            blob.read_exact(&mut buf).await.map_err(into_error)?;
            buf
        } else {
            let mut buf = Vec::with_capacity(blob_size as usize);
            blob.read_to_end(&mut buf).await.map_err(into_error)?;
            buf
        }))
    }

    pub(crate) async fn put_blob(&self, key: &[u8], data: Vec<u8>) -> trc::Result<()> {
        let blob_path = self.build_path(key);
        run_blocking(move || match fs::metadata(&blob_path) {
            Ok(original) if original.len() == data.len() as u64 => Ok(()),
            Ok(original) => write_file(&blob_path, Some(&original), &data, Durability::Synced),
            Err(_) => write_file(&blob_path, None, &data, Durability::Buffered),
        })
        .await
    }

    pub(crate) async fn replace_blob(&self, key: &[u8], data: Vec<u8>) -> trc::Result<()> {
        let blob_path = self.build_path(key);
        run_blocking(move || {
            let original = fs::metadata(&blob_path).ok();
            write_file(&blob_path, original.as_ref(), &data, Durability::Synced)
        })
        .await
    }

    pub(crate) async fn delete_blob(&self, key: &[u8]) -> trc::Result<bool> {
        let blob_path = self.build_path(key);
        if tokio::fs::metadata(&blob_path).await.is_ok() {
            tokio::fs::remove_file(&blob_path)
                .await
                .map_err(into_error)?;
            Ok(true)
        } else {
            Ok(false)
        }
    }

    fn build_path(&self, key: &[u8]) -> PathBuf {
        let mut path = self.path.clone();

        for byte in key.iter().take(self.hash_levels) {
            path.push(format!("{:x}", byte));
        }
        path.push(STALWART.encode(key));
        path
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Durability {
    Buffered,
    Synced,
}

async fn run_blocking(write: impl FnOnce() -> io::Result<()> + Send + 'static) -> trc::Result<()> {
    spawn_blocking(write)
        .await
        .map_err(io::Error::other)
        .flatten()
        .map_err(into_error)
}

fn write_file(
    blob_path: &Path,
    original: Option<&Metadata>,
    data: &[u8],
    durability: Durability,
) -> io::Result<()> {
    let mut tmp_path = blob_path.as_os_str().to_owned();
    tmp_path.push(format!(".{:x}.tmp", rand::random::<u64>()));
    let tmp_path = PathBuf::from(tmp_path);

    let blob_file = create_file(&tmp_path, original)?;
    let result = fill_file(blob_file, original, data, durability)
        .and_then(|()| fs::rename(&tmp_path, blob_path));
    if result.is_err() {
        let _ = fs::remove_file(&tmp_path);
        return result;
    }

    #[cfg(unix)]
    if durability == Durability::Synced
        && let Some(directory) = blob_path.parent()
    {
        sync_directory(directory)?;
    }
    Ok(())
}

#[cfg_attr(not(unix), allow(unused_variables))]
fn create_file(path: &Path, original: Option<&Metadata>) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    if original.is_some() {
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    }
    match options.open(path) {
        Err(err) if err.kind() == ErrorKind::NotFound => {
            if let Some(directory) = path.parent() {
                fs::create_dir_all(directory)?;
            }
            options.open(path)
        }
        result => result,
    }
}

#[cfg_attr(not(unix), allow(unused_variables))]
fn fill_file(
    mut file: File,
    original: Option<&Metadata>,
    data: &[u8],
    durability: Durability,
) -> io::Result<()> {
    #[cfg(unix)]
    if let Some(original) = original {
        keep_owner_and_mode(&file, original);
    }
    file.write_all(data)?;
    if durability == Durability::Synced {
        file.sync_all()?;
    }
    Ok(())
}

#[cfg(unix)]
fn keep_owner_and_mode(file: &File, original: &Metadata) {
    use std::os::unix::fs::{MetadataExt, fchown};

    if fchown(file, Some(original.uid()), Some(original.gid())).is_ok() {
        let _ = file.set_permissions(original.permissions());
    }
}

#[cfg(unix)]
fn sync_directory(path: &Path) -> io::Result<()> {
    match File::open(path)?.sync_all() {
        Err(err) if matches!(err.kind(), ErrorKind::InvalidInput | ErrorKind::Unsupported) => {
            Ok(())
        }
        result => result,
    }
}

fn into_error(err: io::Error) -> trc::Error {
    trc::StoreEvent::FilesystemError.reason(err)
}

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../../../stalwart-tests/unit/store/src/backend/fs/tests.rs"]
mod tests;
