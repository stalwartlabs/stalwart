/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::{
    BackupInfo, BackupParams, BackupVerify, backup_error, remove_dir_if_exists, sync_dir,
    target::Target, verification_failed, with_suffix,
};
use crate::{
    backend::worker,
    write::{
        blob_codec::{BLOB_KEY_LEN, BlobEncryption, BlobKey, BlobKeyring, BlobOpts},
        now,
    },
};
use registry::{schema::enums::SymmetricCipher, types::datetime::UTCDateTime};
use serde::{Deserialize, Serialize};
use std::{
    fs::File,
    io::{self, Read, Write},
    path::{Path, PathBuf},
    sync::Arc,
};

const CHUNK_SIZE: usize = 8 * 1024 * 1024;
const MANIFEST_VERSION: u32 = 1;
const MANIFEST_FILE: &str = "manifest.json";
const DATA_DIR: &str = "data";
const BACKUP_PREFIX: &str = "backup-";
const TEMP_SUFFIX: &str = ".tmp";
const MAX_NAME_SUFFIX: u32 = 100;
const CHUNK_HASH_INFO: &[u8] = b"stalwart-backup-chunk-hash";
#[cfg(feature = "s3")]
const MAX_IN_FLIGHT: usize = 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) enum BackupBackend {
    RocksDb,
    Sqlite,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Manifest {
    version: u32,
    name: String,
    created: u64,
    backend: BackupBackend,
    key: Option<ManifestKey>,
    files: Vec<ManifestFile>,
}

#[derive(Deserialize)]
struct ManifestHeader {
    created: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ManifestKey {
    id: u32,
    cipher: SymmetricCipher,
    fingerprint: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ManifestFile {
    name: String,
    size: u64,
    chunks: Vec<ManifestChunk>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ManifestChunk {
    len: u32,
    stored: u64,
    hash: String,
}

pub(crate) struct LocalFile {
    pub name: String,
    pub path: PathBuf,
}

enum ChunkHasher {
    Plain,
    Keyed([u8; BLOB_KEY_LEN]),
}

struct KeyContext {
    opts: BlobOpts,
    keyring: BlobKeyring,
    hasher: ChunkHasher,
    manifest_key: Option<ManifestKey>,
}

struct ChunkReader {
    file: File,
    buf: Vec<u8>,
    index: usize,
    done: bool,
}

struct EncodedChunk {
    path: String,
    entry: ManifestChunk,
    data: Vec<u8>,
}

#[cfg_attr(not(feature = "s3"), allow(unused_variables))]
pub(crate) async fn write_backup(
    target: &Target,
    backend: BackupBackend,
    files: Vec<LocalFile>,
    params: &BackupParams,
    staging: &Path,
) -> trc::Result<BackupInfo> {
    let ctx = Arc::new(KeyContext::for_backup(&params.opts)?);
    let name = backup_name(now());
    let verify = params.verify;

    match target {
        Target::FileSystem(root) => {
            let root = root.clone();
            worker::spawn_long(move || {
                let (name, dir) = create_backup_dir(&root, name).map_err(backup_error)?;
                let result = write_local(&dir, &name, backend, &files, &ctx).and_then(|manifest| {
                    verify_local(&dir, &manifest, verify, &ctx)?;
                    write_manifest(&dir, &manifest)?;
                    Ok(BackupInfo::from(&manifest))
                });
                if result.is_err() {
                    remove_dir_if_exists(&dir).ok();
                }
                result
            })
            .await
        }
        #[cfg(feature = "s3")]
        Target::S3(store) if verify == BackupVerify::None => {
            upload_direct(store, name, backend, files, ctx).await
        }
        #[cfg(feature = "s3")]
        Target::S3(store) => {
            let cleanup_dir = staging.to_path_buf();
            let staging = cleanup_dir.clone();
            let stage_dir = staging.join(&name);
            let local_dir = stage_dir.clone();
            let local = worker::spawn_long(move || {
                remove_dir_if_exists(&staging).map_err(backup_error)?;
                std::fs::create_dir_all(&local_dir).map_err(backup_error)?;
                let manifest = write_local(&local_dir, &name, backend, &files, &ctx)?;
                verify_local(&local_dir, &manifest, verify, &ctx)?;
                Ok(manifest)
            })
            .await;
            let result = match local {
                Ok(manifest) => upload_dir(store, &stage_dir, &manifest)
                    .await
                    .map(|_| BackupInfo::from(&manifest)),
                Err(err) => Err(err),
            };
            let cleanup = worker::spawn_long(move || {
                remove_dir_if_exists(&cleanup_dir).map_err(backup_error)
            })
            .await;
            let info = result?;
            cleanup?;
            Ok(info)
        }
    }
}

pub(crate) fn read_backup(
    source: &Path,
    name: Option<&str>,
    key: Option<&str>,
    backend: BackupBackend,
    dest: &Path,
) -> Result<BackupInfo, String> {
    let dir = find_backup(source, name)?;
    let manifest = std::fs::read(dir.join(MANIFEST_FILE))
        .ok()
        .and_then(|data| serde_json::from_slice::<Manifest>(&data).ok())
        .filter(|manifest| manifest.version == MANIFEST_VERSION)
        .ok_or_else(|| format!("No readable backup manifest found in {}", dir.display()))?;
    if manifest.backend != backend {
        return Err(format!(
            "Backup {} was taken from a {} data store and cannot be restored into this one",
            manifest.name,
            backend_name(manifest.backend)
        ));
    }
    let ctx = KeyContext::for_restore(manifest.key.as_ref(), key)?;

    for file in &manifest.files {
        if !is_valid_file_name(&file.name) {
            return Err(format!(
                "Backup {} lists an invalid file name",
                manifest.name
            ));
        }
        let output_path = dest.join(&file.name);
        let mut output = File::create_new(&output_path)
            .map_err(|err| format!("Failed to create {}: {err}", output_path.display()))?;
        for (index, chunk) in file.chunks.iter().enumerate() {
            let path = chunk_path(&file.name, index);
            let data = std::fs::read(dir.join(&path))
                .ok()
                .and_then(|data| ctx.decode(&path, chunk, data))
                .ok_or_else(|| {
                    format!(
                        "Backup {} is damaged: {path} is missing or corrupt",
                        manifest.name
                    )
                })?;
            output
                .write_all(&data)
                .map_err(|err| format!("Failed to write {}: {err}", output_path.display()))?;
        }
        output
            .sync_all()
            .map_err(|err| format!("Failed to write {}: {err}", output_path.display()))?;
    }

    Ok(BackupInfo {
        name: manifest.name.clone(),
        size: manifest.files.iter().map(|file| file.size).sum(),
        stored: 0,
    })
}

fn write_local(
    dir: &Path,
    name: &str,
    backend: BackupBackend,
    files: &[LocalFile],
    ctx: &KeyContext,
) -> trc::Result<Manifest> {
    let mut manifest = Manifest {
        version: MANIFEST_VERSION,
        name: name.to_string(),
        created: now(),
        backend,
        key: ctx.manifest_key.clone(),
        files: Vec::with_capacity(files.len()),
    };
    let data_dir = dir.join(DATA_DIR);
    for file in files {
        let file_dir = data_dir.join(&file.name);
        std::fs::create_dir_all(&file_dir).map_err(backup_error)?;
        let mut entry = ManifestFile {
            name: file.name.clone(),
            size: 0,
            chunks: Vec::new(),
        };
        let mut reader = ChunkReader::open(&file.path)?;
        while let Some(chunk) = reader.next(&file.name, ctx)? {
            let mut output = File::create(dir.join(&chunk.path)).map_err(backup_error)?;
            output.write_all(&chunk.data).map_err(backup_error)?;
            output.sync_all().map_err(backup_error)?;
            entry.size += u64::from(chunk.entry.len);
            entry.chunks.push(chunk.entry);
        }
        sync_dir(&file_dir).map_err(backup_error)?;
        manifest.files.push(entry);
    }
    sync_dir(&data_dir).map_err(backup_error)?;
    Ok(manifest)
}

fn verify_local(
    dir: &Path,
    manifest: &Manifest,
    mode: BackupVerify,
    ctx: &KeyContext,
) -> trc::Result<()> {
    if mode == BackupVerify::None {
        return Ok(());
    }
    let mut failed = 0usize;
    let mut total = 0usize;
    for file in &manifest.files {
        for (index, chunk) in file.chunks.iter().enumerate() {
            let path = chunk_path(&file.name, index);
            let full_path = dir.join(&path);
            total += 1;
            let valid = match mode {
                BackupVerify::Size => std::fs::metadata(&full_path)
                    .is_ok_and(|metadata| metadata.len() == chunk.stored),
                _ => std::fs::read(&full_path)
                    .ok()
                    .and_then(|data| ctx.decode(&path, chunk, data))
                    .is_some(),
            };
            if !valid {
                failed += 1;
            }
        }
    }
    if failed == 0 {
        Ok(())
    } else {
        Err(verification_failed(format!(
            "{failed} of {total} backup chunks failed verification"
        )))
    }
}

fn write_manifest(dir: &Path, manifest: &Manifest) -> trc::Result<()> {
    let path = dir.join(MANIFEST_FILE);
    let temp = with_suffix(&path, TEMP_SUFFIX);
    let data = serde_json::to_vec(manifest).map_err(backup_error)?;
    let mut output = File::create(&temp).map_err(backup_error)?;
    output.write_all(&data).map_err(backup_error)?;
    output.sync_all().map_err(backup_error)?;
    drop(output);
    std::fs::rename(&temp, &path).map_err(backup_error)?;
    #[cfg(unix)]
    File::open(dir)
        .and_then(|dir| dir.sync_all())
        .map_err(backup_error)?;
    Ok(())
}

#[cfg(feature = "s3")]
async fn upload_direct(
    store: &Arc<crate::backend::s3::S3Store>,
    name: String,
    backend: BackupBackend,
    files: Vec<LocalFile>,
    ctx: Arc<KeyContext>,
) -> trc::Result<BackupInfo> {
    let mut uploads = tokio::task::JoinSet::new();
    let mut manifest = Manifest {
        version: MANIFEST_VERSION,
        name: name.clone(),
        created: now(),
        backend,
        key: ctx.manifest_key.clone(),
        files: Vec::with_capacity(files.len()),
    };
    for file in files {
        let mut entry = ManifestFile {
            name: file.name.clone(),
            size: 0,
            chunks: Vec::new(),
        };
        let path = file.path;
        let mut reader = Some(worker::spawn_long(move || ChunkReader::open(&path)).await?);
        while let Some(mut current) = reader.take() {
            let chunk_ctx = ctx.clone();
            let file_name = entry.name.clone();
            let (next, chunk) = worker::spawn_long(move || {
                let chunk = current.next(&file_name, &chunk_ctx)?;
                Ok((current, chunk))
            })
            .await?;
            let Some(chunk) = chunk else {
                break;
            };
            reader = Some(next);
            entry.size += u64::from(chunk.entry.len);
            entry.chunks.push(chunk.entry);
            while uploads.len() >= MAX_IN_FLIGHT {
                join_upload(&mut uploads).await?;
            }
            let store = store.clone();
            let object = format!("{name}/{}", chunk.path);
            uploads.spawn(async move { store.put_named(&object, chunk.data).await });
        }
        manifest.files.push(entry);
    }
    while !uploads.is_empty() {
        join_upload(&mut uploads).await?;
    }
    put_manifest(store, &manifest).await?;
    Ok(BackupInfo::from(&manifest))
}

#[cfg(feature = "s3")]
async fn upload_dir(
    store: &Arc<crate::backend::s3::S3Store>,
    dir: &Path,
    manifest: &Manifest,
) -> trc::Result<()> {
    let mut uploads = tokio::task::JoinSet::new();
    for file in &manifest.files {
        for index in 0..file.chunks.len() {
            let path = chunk_path(&file.name, index);
            while uploads.len() >= MAX_IN_FLIGHT {
                join_upload(&mut uploads).await?;
            }
            let store = store.clone();
            let local = dir.join(&path);
            let object = format!("{}/{path}", manifest.name);
            uploads.spawn(async move {
                let data =
                    worker::spawn_long(move || std::fs::read(&local).map_err(backup_error)).await?;
                store.put_named(&object, data).await
            });
        }
    }
    while !uploads.is_empty() {
        join_upload(&mut uploads).await?;
    }
    put_manifest(store, manifest).await
}

#[cfg(feature = "s3")]
async fn put_manifest(store: &crate::backend::s3::S3Store, manifest: &Manifest) -> trc::Result<()> {
    store
        .put_named(
            &format!("{}/{MANIFEST_FILE}", manifest.name),
            serde_json::to_vec(manifest).map_err(backup_error)?,
        )
        .await
}

#[cfg(feature = "s3")]
async fn join_upload(uploads: &mut tokio::task::JoinSet<trc::Result<()>>) -> trc::Result<()> {
    match uploads.join_next().await {
        Some(Ok(result)) => result,
        Some(Err(err)) => Err(backup_error(err)),
        None => Ok(()),
    }
}

impl ChunkReader {
    fn open(path: &Path) -> trc::Result<Self> {
        Ok(ChunkReader {
            file: File::open(path).map_err(backup_error)?,
            buf: Vec::with_capacity(CHUNK_SIZE),
            index: 0,
            done: false,
        })
    }

    fn next(&mut self, file_name: &str, ctx: &KeyContext) -> trc::Result<Option<EncodedChunk>> {
        if self.done {
            return Ok(None);
        }
        self.buf.clear();
        (&mut self.file)
            .take(CHUNK_SIZE as u64)
            .read_to_end(&mut self.buf)
            .map_err(backup_error)?;
        let data = self.buf.as_slice();
        if data.len() < CHUNK_SIZE {
            self.done = true;
        }
        if data.is_empty() {
            return Ok(None);
        }
        let path = chunk_path(file_name, self.index);
        self.index += 1;
        let hash = ctx.hasher.hash(data);
        let len = u32::try_from(data.len()).map_err(backup_error)?;
        let encoded = ctx.opts.encode(path.as_bytes(), data)?;
        Ok(Some(EncodedChunk {
            entry: ManifestChunk {
                len,
                stored: encoded.len() as u64,
                hash,
            },
            path,
            data: encoded,
        }))
    }
}

impl KeyContext {
    fn for_backup(opts: &BlobOpts) -> trc::Result<Self> {
        match &opts.encryption {
            BlobEncryption::None => Ok(KeyContext {
                opts: opts.clone(),
                keyring: BlobKeyring::default(),
                hasher: ChunkHasher::Plain,
                manifest_key: None,
            }),
            BlobEncryption::Key(key) => Ok(KeyContext {
                opts: opts.clone(),
                keyring: BlobKeyring::new(vec![key.clone()]),
                hasher: ChunkHasher::Keyed(key.derive_secret(CHUNK_HASH_INFO)?),
                manifest_key: Some(ManifestKey {
                    id: key.id(),
                    cipher: key.cipher(),
                    fingerprint: key.fingerprint(),
                }),
            }),
            BlobEncryption::Unavailable(_) => Err(trc::StoreEvent::NotConfigured
                .into_err()
                .details("The backup encryption key is not available")),
        }
    }

    fn for_restore(manifest_key: Option<&ManifestKey>, key: Option<&str>) -> Result<Self, String> {
        let Some(manifest_key) = manifest_key else {
            if key.is_some() {
                return Err(
                    "This backup is not encrypted, but a key was passed with --backup-key-file"
                        .to_string(),
                );
            }
            return Ok(KeyContext {
                opts: BlobOpts::PLAIN,
                keyring: BlobKeyring::default(),
                hasher: ChunkHasher::Plain,
                manifest_key: None,
            });
        };
        let key = key.ok_or("This backup is encrypted; pass its key with --backup-key-file")?;
        let key = BlobKey::from_base64(manifest_key.id, manifest_key.cipher, key)
            .map_err(|err| err.message().to_string())?;
        if key.fingerprint() != manifest_key.fingerprint {
            return Err(
                "The backup key does not match the key this backup was encrypted with".to_string(),
            );
        }
        let hasher = ChunkHasher::Keyed(
            key.derive_secret(CHUNK_HASH_INFO)
                .map_err(|err| err.to_string())?,
        );
        Ok(KeyContext {
            opts: BlobOpts::PLAIN,
            keyring: BlobKeyring::new(vec![Arc::new(key)]),
            hasher,
            manifest_key: Some(manifest_key.clone()),
        })
    }

    fn decode(&self, path: &str, chunk: &ManifestChunk, data: Vec<u8>) -> Option<Vec<u8>> {
        self.keyring
            .decode(path.as_bytes(), data)
            .ok()
            .filter(|data| data.len() == chunk.len as usize && self.hasher.hash(data) == chunk.hash)
    }
}

impl ChunkHasher {
    fn hash(&self, data: &[u8]) -> String {
        match self {
            ChunkHasher::Plain => blake3::hash(data).to_hex().to_string(),
            ChunkHasher::Keyed(key) => blake3::keyed_hash(key, data).to_hex().to_string(),
        }
    }
}

impl From<&Manifest> for BackupInfo {
    fn from(manifest: &Manifest) -> Self {
        let chunks = manifest.files.iter().flat_map(|file| file.chunks.iter());
        BackupInfo {
            name: manifest.name.clone(),
            size: manifest.files.iter().map(|file| file.size).sum(),
            stored: chunks.map(|chunk| chunk.stored).sum(),
        }
    }
}

fn create_backup_dir(root: &Path, name: String) -> io::Result<(String, PathBuf)> {
    std::fs::create_dir_all(root)?;
    for suffix in 1..=MAX_NAME_SUFFIX {
        let candidate = if suffix == 1 {
            name.clone()
        } else {
            format!("{name}-{suffix}")
        };
        let dir = root.join(&candidate);
        match std::fs::create_dir(&dir) {
            Ok(()) => return Ok((candidate, dir)),
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {}
            Err(err) => return Err(err),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "too many backups with the same timestamp",
    ))
}

fn find_backup(source: &Path, name: Option<&str>) -> Result<PathBuf, String> {
    if let Some(name) = name {
        if !is_valid_file_name(name) {
            return Err(format!("Invalid backup name '{name}'"));
        }
        let dir = source.join(name);
        return if dir.join(MANIFEST_FILE).is_file() {
            Ok(dir)
        } else {
            Err(format!(
                "No backup named {name} found in {}",
                source.display()
            ))
        };
    }
    if source.join(MANIFEST_FILE).is_file() {
        return Ok(source.to_path_buf());
    }
    std::fs::read_dir(source)
        .map_err(|err| format!("Failed to read {}: {err}", source.display()))?
        .filter_map(|entry| {
            let entry = entry.ok()?;
            let name = entry
                .file_name()
                .into_string()
                .ok()
                .filter(|name| name.starts_with(BACKUP_PREFIX))?;
            let path = entry.path();
            let manifest = std::fs::read(path.join(MANIFEST_FILE)).ok()?;
            let created = serde_json::from_slice::<ManifestHeader>(&manifest)
                .ok()?
                .created;
            Some(((created, name.len(), name), path))
        })
        .max_by(|(a, _), (b, _)| a.cmp(b))
        .map(|(_, path)| path)
        .ok_or_else(|| format!("No backup found in {}", source.display()))
}

fn backup_name(timestamp: u64) -> String {
    let timestamp = UTCDateTime::from_timestamp(i64::try_from(timestamp).unwrap_or(i64::MAX));
    format!(
        "{BACKUP_PREFIX}{}",
        timestamp.to_string().replace(['-', ':'], "")
    )
}

fn chunk_path(file_name: &str, index: usize) -> String {
    format!("{DATA_DIR}/{file_name}/{index:06}")
}

fn is_valid_file_name(name: &str) -> bool {
    !matches!(name, "" | "." | "..")
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

fn backend_name(backend: BackupBackend) -> &'static str {
    match backend {
        BackupBackend::RocksDb => "RocksDB",
        BackupBackend::Sqlite => "SQLite",
    }
}
