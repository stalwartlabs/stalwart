/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{
    backend::{
        self, elastic::ElasticSearchStore, ephemeral::EphemeralStore, fs::FsStore, http::HttpStore,
        meili::MeiliSearchStore, memory::StaticMemoryStore,
    },
    dispatch::macros::dispatch,
};
use ahash::AHashMap;
use std::{path::PathBuf, ptr, sync::Arc};
use utils::snowflake::SnowflakeIdGenerator;

#[derive(Clone, Default)]
pub struct LookupStores {
    pub stores: AHashMap<Box<str>, InMemoryStore>,
}

#[derive(Clone, Default)]
pub enum Store {
    #[cfg(feature = "sqlite")]
    SQLite(Arc<backend::sqlite::SqliteStore>),
    #[cfg(feature = "foundationdb")]
    FoundationDb(Arc<backend::foundationdb::FdbStore>),
    #[cfg(feature = "postgres")]
    PostgreSQL(Arc<backend::postgres::PostgresStore>),
    #[cfg(feature = "mysql")]
    MySQL(Arc<backend::mysql::MysqlStore>),
    #[cfg(feature = "rocks")]
    RocksDb(Arc<backend::rocksdb::RocksDbStore>),
    Ephemeral(Arc<EphemeralStore>),
    // SPDX-SnippetBegin
    // SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
    // SPDX-License-Identifier: LicenseRef-SEL
    #[cfg(all(feature = "enterprise", any(feature = "postgres", feature = "mysql")))]
    SQLReadReplica(Arc<backend::composite::read_replica::SQLReadReplica>),
    // SPDX-SnippetEnd
    #[default]
    None,
}

#[derive(Clone)]
pub enum BlobStore {
    Store(Store),
    Fs(Arc<FsStore>),
    #[cfg(feature = "s3")]
    S3(Arc<backend::s3::S3Store>),
    #[cfg(feature = "azure")]
    Azure(Arc<backend::azure::AzureStore>),
    // SPDX-SnippetBegin
    // SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
    // SPDX-License-Identifier: LicenseRef-SEL
    #[cfg(feature = "enterprise")]
    Sharded(Arc<backend::composite::sharded_blob::ShardedBlob>),
    #[cfg(feature = "enterprise")]
    Mirrored(Arc<backend::composite::mirrored_blob::MirroredBlob>),
    // SPDX-SnippetEnd
}

#[derive(Clone)]
pub enum SearchStore {
    Store(Store),
    #[cfg(feature = "postgres")]
    PostgreSQL(Arc<backend::postgres::PostgresStore>),
    #[cfg(feature = "mysql")]
    MySQL(Arc<backend::mysql::MysqlStore>),
    // SPDX-SnippetBegin
    // SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
    // SPDX-License-Identifier: LicenseRef-SEL
    #[cfg(all(feature = "enterprise", any(feature = "postgres", feature = "mysql")))]
    SQLReadReplica(Arc<backend::composite::read_replica::SQLReadReplica>),
    // SPDX-SnippetEnd
    ElasticSearch(Arc<ElasticSearchStore>),
    MeiliSearch(Arc<MeiliSearchStore>),
}

#[derive(Clone, Debug)]
pub enum InMemoryStore {
    Sql(Store),
    Local(Arc<backend::local::LocalStore>),
    #[cfg(feature = "redis")]
    Redis(Arc<backend::redis::RedisStore>),
    #[cfg(feature = "keep")]
    Keep(Arc<backend::keep::KeepStore>),
    Http(Arc<HttpStore>),
    Static(Arc<StaticMemoryStore>),
    // SPDX-SnippetBegin
    // SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
    // SPDX-License-Identifier: LicenseRef-SEL
    #[cfg(feature = "enterprise")]
    Sharded(Arc<backend::composite::sharded_lookup::ShardedInMemory>),
    // SPDX-SnippetEnd
}

#[derive(Clone)]
pub enum CacheSwapStore {
    #[cfg(feature = "redis")]
    Redis(Arc<backend::redis::RedisStore>),
    #[cfg(feature = "keep")]
    Keep(backend::keep::swap::KeepSwapClient),
    // SPDX-SnippetBegin
    // SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
    // SPDX-License-Identifier: LicenseRef-SEL
    #[cfg(all(feature = "enterprise", feature = "redis"))]
    Sharded(Arc<backend::composite::sharded_lookup::ShardedInMemory>),
    // SPDX-SnippetEnd
}

#[derive(Clone)]
pub struct RegistryStore(pub(crate) Arc<RegistryStoreInner>);

#[derive(Clone)]
pub struct RegistryStoreInner {
    pub(crate) local_path: PathBuf,
    pub(crate) store: Store,
    pub(crate) node_id: u16,
    pub(crate) env_recovery_mode: bool,
    pub(crate) env_update_role_permissions: bool,
    pub(crate) env_recovery_admin: Option<(String, String)>,
    pub(crate) env_cluster_role: Option<String>,
    pub(crate) env_push_shard_id: u32,
    pub(crate) env_hostname: String,
    pub(crate) env_public_url: Option<String>,
    pub(crate) id_generator: SnowflakeIdGenerator,
    pub(crate) process_nonce: [u8; 16],
}

#[cfg(feature = "sqlite")]
impl From<backend::sqlite::SqliteStore> for Store {
    fn from(store: backend::sqlite::SqliteStore) -> Self {
        Self::SQLite(Arc::new(store))
    }
}

#[cfg(feature = "foundationdb")]
impl From<backend::foundationdb::FdbStore> for Store {
    fn from(store: backend::foundationdb::FdbStore) -> Self {
        Self::FoundationDb(Arc::new(store))
    }
}

#[cfg(feature = "postgres")]
impl From<backend::postgres::PostgresStore> for Store {
    fn from(store: backend::postgres::PostgresStore) -> Self {
        Self::PostgreSQL(Arc::new(store))
    }
}

#[cfg(feature = "mysql")]
impl From<backend::mysql::MysqlStore> for Store {
    fn from(store: backend::mysql::MysqlStore) -> Self {
        Self::MySQL(Arc::new(store))
    }
}

#[cfg(feature = "rocks")]
impl From<backend::rocksdb::RocksDbStore> for Store {
    fn from(store: backend::rocksdb::RocksDbStore) -> Self {
        Self::RocksDb(Arc::new(store))
    }
}

impl From<EphemeralStore> for Store {
    fn from(store: EphemeralStore) -> Self {
        Self::Ephemeral(Arc::new(store))
    }
}

impl From<ElasticSearchStore> for SearchStore {
    fn from(store: ElasticSearchStore) -> Self {
        Self::ElasticSearch(Arc::new(store))
    }
}

impl From<MeiliSearchStore> for SearchStore {
    fn from(store: MeiliSearchStore) -> Self {
        Self::MeiliSearch(Arc::new(store))
    }
}

impl From<backend::local::LocalStore> for InMemoryStore {
    fn from(store: backend::local::LocalStore) -> Self {
        Self::Local(Arc::new(store))
    }
}

#[cfg(feature = "keep")]
impl From<backend::keep::KeepStore> for InMemoryStore {
    fn from(store: backend::keep::KeepStore) -> Self {
        Self::Keep(Arc::new(store))
    }
}

#[cfg(feature = "redis")]
impl From<backend::redis::RedisStore> for InMemoryStore {
    fn from(store: backend::redis::RedisStore) -> Self {
        Self::Redis(Arc::new(store))
    }
}

impl From<Store> for SearchStore {
    fn from(store: Store) -> Self {
        Self::Store(store)
    }
}

impl From<Store> for BlobStore {
    fn from(store: Store) -> Self {
        Self::Store(store)
    }
}

impl Default for BlobStore {
    fn default() -> Self {
        Self::Store(Store::None)
    }
}

impl Default for InMemoryStore {
    fn default() -> Self {
        Self::Sql(Store::None)
    }
}

impl Default for SearchStore {
    fn default() -> Self {
        Self::Store(Store::None)
    }
}

impl Store {
    #[inline(always)]
    pub fn is_none(&self) -> bool {
        matches!(self, Self::None)
    }

    #[inline(always)]
    pub fn is_active(&self) -> bool {
        !matches!(self, Self::None)
    }

    pub fn is_responsive(&self) -> bool {
        match self {
            #[cfg(feature = "postgres")]
            Store::PostgreSQL(store) => store.is_responsive(),
            // SPDX-SnippetBegin
            // SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
            // SPDX-License-Identifier: LicenseRef-SEL
            #[cfg(all(feature = "enterprise", any(feature = "postgres", feature = "mysql")))]
            Store::SQLReadReplica(store) => store.is_responsive(),
            // SPDX-SnippetEnd
            _ => true,
        }
    }

    pub fn chunk_size(&self) -> Option<usize> {
        match self {
            #[cfg(feature = "foundationdb")]
            Store::FoundationDb(_) => Some(backend::foundationdb::MAX_VALUE_SIZE),
            _ => None,
        }
    }

    pub fn is_same(&self, other: &Store) -> bool {
        ptr::eq(self.address(), other.address())
    }

    fn address(&self) -> *const () {
        dispatch!(self, store => Arc::as_ptr(store).cast(), None => ptr::null())
    }

    #[inline(always)]
    pub fn is_sql(&self) -> bool {
        match self {
            #[cfg(feature = "sqlite")]
            Store::SQLite(_) => true,
            #[cfg(feature = "postgres")]
            Store::PostgreSQL(_) => true,
            #[cfg(feature = "mysql")]
            Store::MySQL(_) => true,
            // SPDX-SnippetBegin
            // SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
            // SPDX-License-Identifier: LicenseRef-SEL
            #[cfg(all(feature = "enterprise", any(feature = "postgres", feature = "mysql")))]
            Store::SQLReadReplica(_) => true,
            // SPDX-SnippetEnd
            _ => false,
        }
    }

    #[inline(always)]
    pub fn is_pg_or_mysql(&self) -> bool {
        match self {
            #[cfg(feature = "mysql")]
            Store::MySQL(_) => true,
            #[cfg(feature = "postgres")]
            Store::PostgreSQL(_) => true,
            _ => false,
        }
    }

    #[inline(always)]
    pub fn is_foundationdb(&self) -> bool {
        match self {
            #[cfg(feature = "foundationdb")]
            Store::FoundationDb(_) => true,
            _ => false,
        }
    }

    #[inline(always)]
    pub fn is_embedded(&self) -> bool {
        match self {
            #[cfg(feature = "rocks")]
            Store::RocksDb(_) => true,
            #[cfg(feature = "sqlite")]
            Store::SQLite(_) => true,
            _ => false,
        }
    }

    #[inline(always)]
    pub fn is_postgresql(&self) -> bool {
        match self {
            #[cfg(feature = "postgres")]
            Store::PostgreSQL(_) => true,
            // SPDX-SnippetBegin
            // SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
            // SPDX-License-Identifier: LicenseRef-SEL
            #[cfg(all(feature = "enterprise", feature = "postgres"))]
            Store::SQLReadReplica(store) => store.primary_store().is_postgresql(),
            // SPDX-SnippetEnd
            _ => false,
        }
    }

    #[inline(always)]
    pub fn is_ephemeral(&self) -> bool {
        matches!(self, Self::Ephemeral(_))
    }

    // SPDX-SnippetBegin
    // SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
    // SPDX-License-Identifier: LicenseRef-SEL
    #[cfg(feature = "enterprise")]
    pub fn downgrade_store(self) -> Self {
        match self {
            #[cfg(any(feature = "postgres", feature = "mysql"))]
            Store::SQLReadReplica(store) => store.primary_store().clone(),
            other => other,
        }
    }

    #[cfg(feature = "enterprise")]
    pub fn is_enterprise(&self) -> bool {
        match self {
            #[cfg(any(feature = "postgres", feature = "mysql"))]
            Store::SQLReadReplica(_) => true,
            _ => false,
        }
    }
    // SPDX-SnippetEnd
}

impl std::fmt::Debug for Store {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            #[cfg(feature = "sqlite")]
            Self::SQLite(_) => f.debug_tuple("SQLite").finish(),
            #[cfg(feature = "foundationdb")]
            Self::FoundationDb(_) => f.debug_tuple("FoundationDb").finish(),
            #[cfg(feature = "postgres")]
            Self::PostgreSQL(_) => f.debug_tuple("PostgreSQL").finish(),
            #[cfg(feature = "mysql")]
            Self::MySQL(_) => f.debug_tuple("MySQL").finish(),
            #[cfg(feature = "rocks")]
            Self::RocksDb(_) => f.debug_tuple("RocksDb").finish(),
            Self::Ephemeral(_) => f.debug_tuple("Ephemeral").finish(),

            // SPDX-SnippetBegin
            // SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
            // SPDX-License-Identifier: LicenseRef-SEL
            #[cfg(all(feature = "enterprise", any(feature = "postgres", feature = "mysql")))]
            Self::SQLReadReplica(_) => f.debug_tuple("SQLReadReplica").finish(),
            // SPDX-SnippetEnd
            Self::None => f.debug_tuple("None").finish(),
        }
    }
}
