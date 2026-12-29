/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use common::{
    Server,
    auth::{AccountCache, ChangedBy},
    storage::{
        dav::FilePresence,
        metadata::{
            ContainerCleanup, MetadataContainers, MetadataLog, MetadataWrite, StoredContainer,
            StoredEntry,
        },
    },
};
// SPDX-SnippetBegin
// SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
// SPDX-License-Identifier: LicenseRef-SEL
#[cfg(feature = "enterprise")]
use std::sync::Arc;
// SPDX-SnippetEnd
use store::{
    ahash::AHashMap,
    roaring::RoaringBitmap,
    write::{BatchBuilder, PendingId, metadata::MetadataBuf},
};
use trc::AddContext;
use types::{
    acl::Acl,
    collection::Collection,
    metadata::{EncodedMetadata, MetadataKinds},
};
use utils::map::bitmap::Bitmap;

type GroupKey = (u32, Collection);

#[derive(Debug, Default)]
pub struct ContainerRequest {
    groups: AHashMap<GroupKey, RoaringBitmap>,
}

#[derive(Debug, Default)]
pub struct DeadContainers {
    groups: Vec<(GroupKey, MetadataContainers)>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MetadataCopy {
    Full,
    WithoutJmap,
}

#[derive(Debug)]
pub struct ContainerWrites {
    account_id: u32,
    collection: Collection,
    // SPDX-SnippetBegin
    // SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
    // SPDX-License-Identifier: LicenseRef-SEL
    #[cfg(feature = "enterprise")]
    owner: Option<Arc<AccountCache>>,
    // SPDX-SnippetEnd
}

impl ContainerRequest {
    pub fn insert(&mut self, account_id: u32, collection: Collection, document_id: u32) {
        self.groups
            .entry((account_id, collection))
            .or_default()
            .insert(document_id);
    }

    pub fn is_empty(&self) -> bool {
        self.groups.is_empty()
    }

    pub async fn load(self, server: &Server) -> trc::Result<DeadContainers> {
        let mut groups = Vec::new();
        for (key @ (account_id, collection), documents) in self.groups {
            let containers = server
                .load_metadata_containers(account_id, collection, &documents)
                .await
                .caused_by(trc::location!())?;
            if !containers.is_empty() {
                groups.push((key, containers));
            }
        }
        Ok(DeadContainers { groups })
    }
}

impl DeadContainers {
    pub fn get(
        &self,
        account_id: u32,
        collection: Collection,
        document_id: u32,
    ) -> Option<&MetadataBuf> {
        self.group(account_id, collection)
            .and_then(|containers| containers.get(document_id))
    }

    pub fn stored_len(&self) -> u64 {
        self.groups
            .iter()
            .flat_map(|(_, containers)| containers.iter())
            .map(|(_, container)| u64::from(container.stored_len()))
            .sum()
    }

    pub fn without_jmap(&self) -> trc::Result<Self> {
        self.groups
            .iter()
            .map(|(key, containers)| {
                containers
                    .iter()
                    .filter_map(|(document_id, container)| {
                        container
                            .without_jmap()
                            .map(|container| Some((document_id, container?)))
                            .transpose()
                    })
                    .collect::<trc::Result<_>>()
                    .map(|containers| (*key, containers))
            })
            .collect::<trc::Result<_>>()
            .map(|groups| DeadContainers { groups })
    }

    pub fn stored_entries(
        &self,
        account_id: u32,
        collection: Collection,
    ) -> impl Iterator<Item = StoredEntry> + '_ {
        self.group(account_id, collection)
            .into_iter()
            .flat_map(MetadataContainers::iter)
            .map(|(document_id, container)| StoredEntry::from_container(document_id, container))
    }

    fn group(&self, account_id: u32, collection: Collection) -> Option<&MetadataContainers> {
        self.groups
            .iter()
            .find(|(key, _)| *key == (account_id, collection))
            .map(|(_, containers)| containers)
    }
}

impl MetadataCopy {
    pub fn from_rights(rights: Option<Bitmap<Acl>>) -> Self {
        if rights.is_none_or(|rights| rights.contains(Acl::ModifyMetadata)) {
            MetadataCopy::Full
        } else {
            MetadataCopy::WithoutJmap
        }
    }

    pub fn loaded_kinds(self, stored: MetadataKinds, is_move: bool) -> MetadataKinds {
        if is_move || self == MetadataCopy::Full {
            stored
        } else {
            stored.without(MetadataKinds::JMAP)
        }
    }
}

impl ContainerWrites {
    pub fn new(account_id: u32, collection: Collection) -> Self {
        ContainerWrites {
            account_id,
            collection,
            // SPDX-SnippetBegin
            // SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
            // SPDX-License-Identifier: LicenseRef-SEL
            #[cfg(feature = "enterprise")]
            owner: None,
            // SPDX-SnippetEnd
        }
    }

    pub async fn copy(
        &mut self,
        server: &Server,
        source: &MetadataBuf,
        document_id: impl Into<PendingId>,
        previous: Option<StoredContainer>,
        batch: &mut BatchBuilder,
    ) -> trc::Result<()> {
        self.build(
            server,
            document_id.into(),
            previous,
            EncodedMetadata::from_view(&source.view()),
            batch,
        )
        .await
    }

    pub async fn clear(
        &mut self,
        server: &Server,
        document_id: impl Into<PendingId>,
        previous: StoredContainer,
        batch: &mut BatchBuilder,
    ) -> trc::Result<()> {
        self.build(server, document_id.into(), Some(previous), None, batch)
            .await
    }

    #[cfg_attr(not(feature = "enterprise"), allow(unused_variables))]
    pub async fn release(
        &mut self,
        server: &Server,
        entry: StoredEntry,
        batch: &mut BatchBuilder,
    ) -> trc::Result<()> {
        // SPDX-SnippetBegin
        // SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
        // SPDX-License-Identifier: LicenseRef-SEL
        #[cfg(feature = "enterprise")]
        let tenant_id = self.owner(server).await?.id_tenant;
        // SPDX-SnippetEnd
        batch
            .with_account_id(self.account_id)
            .with_collection(self.collection);
        // SPDX-SnippetBegin
        // SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
        // SPDX-License-Identifier: LicenseRef-SEL
        #[cfg(feature = "enterprise")]
        entry.release(batch, tenant_id);
        // SPDX-SnippetEnd
        #[cfg(not(feature = "enterprise"))]
        entry.release(batch);
        Ok(())
    }

    // SPDX-SnippetBegin
    // SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
    // SPDX-License-Identifier: LicenseRef-SEL
    #[cfg(feature = "enterprise")]
    async fn owner(&mut self, server: &Server) -> trc::Result<&AccountCache> {
        match &mut self.owner {
            Some(owner) => Ok(owner),
            owner => Ok(owner.insert(
                server
                    .account(self.account_id)
                    .await
                    .caused_by(trc::location!())?,
            )),
        }
    }
    // SPDX-SnippetEnd

    #[cfg_attr(not(feature = "enterprise"), allow(unused_variables))]
    async fn build(
        &mut self,
        server: &Server,
        document_id: PendingId,
        previous: Option<StoredContainer>,
        next: Option<EncodedMetadata>,
        batch: &mut BatchBuilder,
    ) -> trc::Result<()> {
        // SPDX-SnippetBegin
        // SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
        // SPDX-License-Identifier: LicenseRef-SEL
        #[cfg(feature = "enterprise")]
        let tenant_id = self.owner(server).await?.id_tenant;
        // SPDX-SnippetEnd
        MetadataWrite {
            account_id: self.account_id,
            // SPDX-SnippetBegin
            // SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
            // SPDX-License-Identifier: LicenseRef-SEL
            #[cfg(feature = "enterprise")]
            tenant_id,
            // SPDX-SnippetEnd
            collection: self.collection,
            previous,
            next,
            log: MetadataLog::None,
        }
        .build(document_id, batch)
        .caused_by(trc::location!())?;
        Ok(())
    }
}

pub trait ItemQuota: Sync + Send {
    fn limit_item_quota(
        &self,
        account: &AccountCache,
        vacated_account_id: Option<u32>,
        growth: u64,
        batch: &mut BatchBuilder,
    ) -> impl Future<Output = trc::Result<()>> + Send;
}

impl ItemQuota for Server {
    #[cfg_attr(not(feature = "enterprise"), allow(unused_variables))]
    async fn limit_item_quota(
        &self,
        account: &AccountCache,
        vacated_account_id: Option<u32>,
        growth: u64,
        batch: &mut BatchBuilder,
    ) -> trc::Result<()> {
        // SPDX-SnippetBegin
        // SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
        // SPDX-License-Identifier: LicenseRef-SEL
        #[cfg(feature = "enterprise")]
        if growth > 0 && account.id_tenant.is_some() {
            let stays_in_tenant = match vacated_account_id {
                Some(account_id) => self.shares_tenant(account, account_id).await?,
                None => false,
            };
            if !stays_in_tenant {
                self.has_available_tenant_quota(account, growth)
                    .await
                    .caused_by(trc::location!())?;
            }
        }
        // SPDX-SnippetEnd

        batch.with_account_id(account.id);
        self.limit_disk_quota(batch, account);
        Ok(())
    }
}

#[derive(Debug)]
pub struct CopiedMetadata {
    account_id: u32,
    collection: Collection,
    source: Option<StoredEntry>,
    container: Option<MetadataBuf>,
}

#[derive(Debug)]
pub struct ReplacedMetadata {
    account_id: u32,
    collection: Collection,
    document_id: u32,
    kinds: MetadataKinds,
    entry: Option<StoredEntry>,
}

impl CopiedMetadata {
    pub async fn read(
        server: &Server,
        account_id: u32,
        collection: Collection,
        document_id: u32,
        kinds: MetadataKinds,
    ) -> trc::Result<Self> {
        let container = if kinds.is_empty() {
            None
        } else {
            server
                .metadata_container(account_id, collection, document_id)
                .await
                .caused_by(trc::location!())?
        };
        Ok(CopiedMetadata {
            account_id,
            collection,
            source: container
                .as_ref()
                .map(|container| StoredEntry::from_container(document_id, container)),
            container,
        })
    }

    pub async fn read_as(
        server: &Server,
        account_id: u32,
        collection: Collection,
        document_id: u32,
        stored: MetadataKinds,
        copy: MetadataCopy,
        is_move: bool,
    ) -> trc::Result<Self> {
        let kinds = copy.loaded_kinds(stored, is_move);
        let mut metadata = Self::read(server, account_id, collection, document_id, kinds).await?;
        if copy == MetadataCopy::WithoutJmap
            && let Some(container) = &metadata.container
        {
            metadata.container = container.without_jmap().caused_by(trc::location!())?;
        }
        Ok(metadata)
    }

    pub fn kinds(&self) -> MetadataKinds {
        self.container
            .as_ref()
            .map_or(MetadataKinds::NONE, MetadataBuf::kinds)
    }

    pub fn file_presence(&self) -> FilePresence {
        self.container
            .as_ref()
            .map_or(FilePresence::NONE, |container| {
                FilePresence::from_view(&container.view())
            })
    }

    pub fn stored_len(&self) -> u64 {
        self.container
            .as_ref()
            .map_or(0, |container| container.stored_len().into())
    }

    pub fn source_len(&self) -> u64 {
        self.source.map_or(0, |source| source.size.into())
    }

    pub async fn source_cleanup(
        &self,
        server: &Server,
        changed_by: ChangedBy,
    ) -> trc::Result<ContainerCleanup> {
        server
            .container_cleanup_from(changed_by, self.account_id, self.collection, self.source)
            .await
            .caused_by(trc::location!())
    }

    pub async fn write(
        &self,
        server: &Server,
        account_id: u32,
        document_id: impl Into<PendingId>,
        batch: &mut BatchBuilder,
    ) -> trc::Result<()> {
        if let Some(container) = &self.container {
            ContainerWrites::new(account_id, self.collection)
                .copy(server, container, document_id, None, batch)
                .await
                .caused_by(trc::location!())?;
        }
        Ok(())
    }

    pub async fn replace(
        &self,
        server: &Server,
        replaced: ReplacedMetadata,
        batch: &mut BatchBuilder,
    ) -> trc::Result<()> {
        let mut writes = ContainerWrites::new(replaced.account_id, replaced.collection);
        match (&self.container, replaced.entry) {
            (Some(container), _) => {
                let previous = replaced.stored_container()?;
                writes
                    .copy(server, container, replaced.document_id, previous, batch)
                    .await
            }
            (None, Some(previous)) => writes.release(server, previous, batch).await,
            (None, None) => Ok(()),
        }
        .caused_by(trc::location!())
    }
}

impl ReplacedMetadata {
    pub async fn read(
        server: &Server,
        account_id: u32,
        collection: Collection,
        document_id: u32,
        kinds: MetadataKinds,
    ) -> trc::Result<Self> {
        let entry = if kinds.is_empty() {
            None
        } else {
            server
                .stored_metadata_entries(
                    account_id,
                    collection,
                    &RoaringBitmap::from_iter([document_id]),
                )
                .await
                .caused_by(trc::location!())?
                .get(document_id)
                .copied()
        };
        Ok(ReplacedMetadata {
            account_id,
            collection,
            document_id,
            kinds,
            entry,
        })
    }

    pub fn stored_len(&self) -> u64 {
        self.entry.map_or(0, |entry| entry.size.into())
    }

    fn stored_container(&self) -> trc::Result<Option<StoredContainer>> {
        let Some(entry) = self.entry else {
            return Ok(None);
        };
        let hash = entry.hash.ok_or_else(|| {
            trc::StoreEvent::DataCorruption
                .into_err()
                .details("Metadata container carries no trailer")
                .account_id(self.account_id)
                .document_id(self.document_id)
                .caused_by(trc::location!())
        })?;
        Ok(Some(StoredContainer {
            size: entry.size,
            kinds: self.kinds,
            hash,
        }))
    }
}
