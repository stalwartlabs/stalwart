/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

#![warn(clippy::large_futures)]

pub mod backend;
pub mod backup;
pub mod build;
pub mod dispatch;
pub mod query;
pub mod registry;
pub mod search;
pub mod write;

mod keys;
mod stores;
mod subspace;
mod value;

pub use ahash;
pub use blake3;
pub use parking_lot;
pub use rand;
pub use rkyv;
pub use roaring;
pub use xxhash_rust;

pub use keys::{ChangeLogKey, IndexKey, IndexKeyPrefix, Key, LogKey, PrivateLogKey, ValueKey};
pub use query::{ITERATE_BATCH_GROWTH, IterateParams};
pub use stores::{
    BlobStore, CacheSwapStore, InMemoryStore, LookupStores, RegistryStore, RegistryStoreInner,
    SearchStore, Store,
};
pub use subspace::{Shape, Subspace};
pub use value::{IntoRows, NamedRows, QueryResult, QueryType, Row, Rows, Value};

pub(crate) use keys::WITH_SUBSPACE;
pub(crate) use query::Fetch;

pub trait Deserialize: Sized + Sync + Send {
    fn deserialize(bytes: &[u8]) -> trc::Result<Self>;

    #[inline(always)]
    fn deserialize_owned(bytes: Vec<u8>) -> trc::Result<Self> {
        Self::deserialize(&bytes)
    }

    #[inline(always)]
    fn deserialize_with_key(_: &[u8], bytes: &[u8]) -> trc::Result<Self> {
        Self::deserialize(bytes)
    }

    #[inline(always)]
    fn deserialize_owned_with_key(key: &[u8], bytes: Vec<u8>) -> trc::Result<Self> {
        Self::deserialize_with_key(key, &bytes)
    }
}

pub trait Serialize {
    fn serialize(&self) -> trc::Result<Vec<u8>>;
}

pub trait SerializeInfallible {
    fn serialize(&self) -> Vec<u8>;
}

pub const U128_LEN: usize = std::mem::size_of::<u128>();
pub const U64_LEN: usize = std::mem::size_of::<u64>();
pub const U32_LEN: usize = std::mem::size_of::<u32>();
pub const U16_LEN: usize = std::mem::size_of::<u16>();
