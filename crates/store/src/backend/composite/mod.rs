/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: LicenseRef-SEL
 *
 * This file is subject to the Stalwart Enterprise License Agreement (SEL) and
 * is NOT open source software.
 *
 */

use crate::{BlobStore, Store, backend::fs::FsStore, registry::bootstrap::Bootstrap};
#[cfg(feature = "foundation")]
use registry::schema::prelude::ObjectType;
use registry::schema::structs::BlobStoreBase;

pub mod mirrored_blob;
#[cfg(any(feature = "postgres", feature = "mysql"))]
pub mod read_replica;
pub mod sharded_blob;
pub mod sharded_lookup;

#[allow(unreachable_patterns)]
impl BlobStore {
    #[cfg_attr(not(feature = "foundation"), allow(unused_variables))]
    pub(crate) async fn open_base(
        config: BlobStoreBase,
        bp: &mut Bootstrap,
    ) -> Result<BlobStore, String> {
        match config {
            #[cfg(feature = "s3")]
            BlobStoreBase::S3(s3_store) => crate::backend::s3::S3Store::open(s3_store).await,
            #[cfg(feature = "azure")]
            BlobStoreBase::Azure(azure_store) => {
                crate::backend::azure::AzureStore::open(azure_store).await
            }
            BlobStoreBase::FileSystem(file_system_store) => FsStore::open(file_system_store).await,
            #[cfg(feature = "foundation")]
            BlobStoreBase::FoundationDb(foundation_db_store) => {
                crate::backend::foundationdb::FdbStore::open_shared(
                    foundation_db_store,
                    bp,
                    ObjectType::BlobStore.singleton(),
                )
                .await
                .map(BlobStore::Store)
            }
            #[cfg(feature = "postgres")]
            BlobStoreBase::PostgreSql(postgre_sql_store) => {
                crate::backend::postgres::PostgresStore::open(postgre_sql_store)
                    .await
                    .map(BlobStore::Store)
            }
            #[cfg(feature = "mysql")]
            BlobStoreBase::MySql(my_sql_store) => {
                crate::backend::mysql::MysqlStore::open(my_sql_store)
                    .await
                    .map(BlobStore::Store)
            }
            _ => Err("Binary was not compiled with the selected blob store backend".to_string()),
        }
    }

    pub(crate) fn takes_owned(&self) -> bool {
        match self {
            #[cfg(feature = "sqlite")]
            BlobStore::Store(Store::SQLite(_)) => true,
            #[cfg(feature = "rocks")]
            BlobStore::Store(Store::RocksDb(_)) => true,
            #[cfg(feature = "s3")]
            BlobStore::S3(_) => true,
            #[cfg(feature = "azure")]
            BlobStore::Azure(_) => true,
            BlobStore::Sharded(_) | BlobStore::Mirrored(_) => true,
            _ => false,
        }
    }

    pub(crate) fn may_leave_partial(&self, mode: SideWrite) -> bool {
        match self {
            BlobStore::Fs(_) => matches!(mode, SideWrite::Put),
            #[cfg(feature = "foundation")]
            BlobStore::Store(Store::FoundationDb(_)) => true,
            _ => false,
        }
    }

    pub(crate) async fn side_write_owned(
        &self,
        key: &[u8],
        data: Vec<u8>,
        mode: SideWrite,
    ) -> trc::Result<()> {
        match self {
            BlobStore::Fs(store) => mode.write_fs(store, key, &data).await,
            store => store.put_raw_blob(key, data).await,
        }
    }

    pub(crate) async fn side_write_borrowed(
        &self,
        key: &[u8],
        data: &[u8],
        mode: SideWrite,
    ) -> trc::Result<()> {
        match self {
            BlobStore::Store(store) => match store {
                #[cfg(feature = "foundation")]
                Store::FoundationDb(store) => store.put_blob(key, data).await,
                #[cfg(feature = "postgres")]
                Store::PostgreSQL(store) => store.put_blob(key, data).await,
                #[cfg(feature = "mysql")]
                Store::MySQL(store) => store.put_blob(key, data).await,
                Store::Ephemeral(store) => store.put_blob(key, data).await,
                #[cfg(any(feature = "postgres", feature = "mysql"))]
                Store::SQLReadReplica(store) => store.put_blob(key, data).await,
                Store::None => Err(trc::StoreEvent::NotConfigured.into()),
                _ => self.side_write_owned(key, data.to_vec(), mode).await,
            },
            BlobStore::Fs(store) => mode.write_fs(store, key, data).await,
            _ => self.side_write_owned(key, data.to_vec(), mode).await,
        }
    }
}

#[derive(Clone, Copy)]
pub(crate) enum SideWrite {
    Put,
    Replace,
    Copy,
}

impl SideWrite {
    async fn write_fs(self, store: &FsStore, key: &[u8], data: &[u8]) -> trc::Result<()> {
        match self {
            SideWrite::Put => store.put_blob(key, data).await,
            SideWrite::Replace => store.replace_blob(key, data).await,
            SideWrite::Copy => match store.replace_blob(key, data).await {
                Ok(()) => Ok(()),
                Err(_) => {
                    store.put_blob(key, &[]).await?;
                    store.replace_blob(key, data).await
                }
            },
        }
    }
}
