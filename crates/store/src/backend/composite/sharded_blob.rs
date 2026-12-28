/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: LicenseRef-SEL
 *
 * This file is subject to the Stalwart Enterprise License Agreement (SEL) and
 * is NOT open source software.
 *
 */

use crate::{BlobStore, registry::bootstrap::Bootstrap};
use registry::schema::structs::ShardedBlobStore;
use std::sync::Arc;

pub struct ShardedBlob {
    pub stores: Vec<BlobStore>,
}

impl ShardedBlob {
    pub async fn open(config: ShardedBlobStore, bp: &mut Bootstrap) -> Result<BlobStore, String> {
        if config.stores.len() >= 2 {
            let mut stores = Vec::new();

            for store in config.stores {
                stores.push(BlobStore::open_base(store, bp).await?);
            }
            Ok(BlobStore::Sharded(Arc::new(ShardedBlob { stores })))
        } else {
            Err("At least two blob stores are required for sharded blob store".to_string())
        }
    }

    #[inline(always)]
    pub(crate) fn get_store(&self, key: &[u8]) -> &BlobStore {
        &self.stores[self.shard_of(key)]
    }

    #[inline(always)]
    fn shard_of(&self, key: &[u8]) -> usize {
        xxhash_rust::xxh3::xxh3_64(key) as usize % self.stores.len()
    }

    pub async fn delete_blobs(&self, keys: &[&[u8]]) -> trc::Result<()> {
        let per_shard = keys.len().div_ceil(self.stores.len().max(1));
        let mut shards = self
            .stores
            .iter()
            .map(|_| Vec::with_capacity(per_shard))
            .collect::<Vec<_>>();
        for key in keys {
            if let Some(shard) = shards.get_mut(self.shard_of(key)) {
                shard.push(*key);
            }
        }
        for (store, keys) in self.stores.iter().zip(&shards) {
            if !keys.is_empty() {
                Box::pin(store.delete_blobs(keys)).await?;
            }
        }
        Ok(())
    }

    pub fn into_single(self) -> BlobStore {
        self.stores.into_iter().next().unwrap()
    }
}
