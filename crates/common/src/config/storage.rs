/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use coordinator::Coordinator;
use directory::{Directories, Directory};
use registry::schema::prelude::ObjectType;
use std::{collections::HashMap, sync::Arc};
use store::{
    BlobStore, InMemoryStore, RegistryStore, SearchStore, Store, registry::bootstrap::Bootstrap,
};

pub type IdMap<V> = HashMap<u32, Arc<V>, nohash_hasher::BuildNoHashHasher<u32>>;

#[derive(Clone)]
pub struct Storage {
    pub registry: RegistryStore,
    pub data: Store,
    pub blob: BlobStore,
    pub search: SearchStore,
    pub memory: InMemoryStore,
    // SPDX-SnippetBegin
    // SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
    // SPDX-License-Identifier: LicenseRef-SEL
    #[cfg(feature = "enterprise")]
    pub metrics: Store,
    #[cfg(feature = "enterprise")]
    pub tracing: Store,
    // SPDX-SnippetEnd
    pub coordinator: Coordinator,
    pub directory: Option<Arc<Directory>>,
    pub directories: IdMap<Directory>,
}

impl Storage {
    pub async fn parse(bp: &mut Bootstrap) -> Self {
        let memory = InMemoryStore::build(bp).await.unwrap_or_default();
        let directory = Directories::build(bp).await;
        let search = SearchStore::build(bp).await.unwrap_or_default();

        if let Err(err) = search.create_indexes().await {
            bp.build_warning(
                ObjectType::SearchStore.singleton(),
                format!("Failed to create search indexes: {err}"),
            );
        }

        Storage {
            registry: bp.registry.clone(),
            data: bp.data_store.clone(),
            blob: BlobStore::build(bp).await.unwrap_or_default(),
            search,
            coordinator: Coordinator::build(bp, &memory).await.unwrap_or_default(),
            memory,
            // SPDX-SnippetBegin
            // SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
            // SPDX-License-Identifier: LicenseRef-SEL
            #[cfg(feature = "enterprise")]
            tracing: Store::build_tracing(bp).await.unwrap_or_default(),
            #[cfg(feature = "enterprise")]
            metrics: Store::build_metrics(bp).await.unwrap_or_default(),
            // SPDX-SnippetEnd
            directory: directory.default_directory,
            directories: directory.directories,
        }
    }
}
