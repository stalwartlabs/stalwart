/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::NodeScope;
use crate::{api::items::MatchedItems, file::node::NodeKind};
use common::{
    GroupwareResourceRef, GroupwareResources, Server,
    storage::dav::{FILE_KIND_DIRECTORY, FILE_KIND_FILE},
};
use groupware::file::{FileNode, FileNodeRole};
use jmap_proto::{
    method::query::Filter,
    object::file_node::{FileNodeFilter, FileNodeNodeType},
    request::MaybeInvalid,
};
use std::vec::IntoIter;
use store::{
    IterateParams, U32_LEN, ValueKey,
    roaring::RoaringBitmap,
    search::{FileSearchField, SearchFilter},
    write::{BlobLink, BlobOp, SearchIndex, ValueClass, key::DeserializeBigEndian},
};
use trc::AddContext;
use types::{
    blob_hash::{BLOB_HASH_LEN, BlobHash},
    collection::Collection,
    field::Field,
    id::Id,
    media_type::MediaTypeId,
};
use utils::glob::GlobPattern;

const MAX_TREE_DEPTH: usize = 256;

pub(super) struct FileFilters<'x> {
    server: &'x Server,
    cache: &'x GroupwareResources,
    scope: &'x NodeScope,
    account_id: u32,
    metadata_matches: IntoIter<RoaringBitmap>,
    pub(super) conditions: Vec<SearchFilter>,
    pub(super) uses_fts: bool,
}

impl<'x> FileFilters<'x> {
    pub(super) fn new(
        server: &'x Server,
        cache: &'x GroupwareResources,
        scope: &'x NodeScope,
        account_id: u32,
        metadata_matches: Vec<RoaringBitmap>,
    ) -> Self {
        FileFilters {
            server,
            cache,
            scope,
            account_id,
            metadata_matches: metadata_matches.into_iter(),
            conditions: Vec::new(),
            uses_fts: false,
        }
    }

    pub(super) async fn push(&mut self, filter: Filter<FileNodeFilter>) -> trc::Result<()> {
        match filter {
            Filter::Property(condition) => return self.push_condition(condition).await,
            Filter::And => self.conditions.push(SearchFilter::And),
            Filter::Or => self.conditions.push(SearchFilter::Or),
            Filter::Not => self.conditions.push(SearchFilter::Not),
            Filter::Close => self.conditions.push(SearchFilter::End),
        }
        Ok(())
    }

    async fn push_condition(&mut self, condition: FileNodeFilter) -> trc::Result<()> {
        let document_ids = match condition {
            FileNodeFilter::Text(text) => {
                let pattern = GlobPattern::containing(&text);
                let matches = self.cache.name_matching(&pattern)
                    | self.scope.readable_only(self.cache.type_matching(&pattern));
                if self.is_content_indexed() {
                    self.conditions.push(SearchFilter::Or);
                    self.push_content(text);
                    self.conditions
                        .extend([SearchFilter::is_in_set(matches), SearchFilter::End]);
                    return Ok(());
                }
                matches
            }
            FileNodeFilter::Body(text) if self.is_content_indexed() => {
                self.push_content(text);
                return Ok(());
            }
            FileNodeFilter::Metadata(_) => self
                .scope
                .readable_only(self.metadata_matches.next().unwrap_or_default()),
            condition => self.matching(condition).await?,
        };
        self.conditions.push(SearchFilter::is_in_set(document_ids));
        Ok(())
    }

    fn is_content_indexed(&self) -> bool {
        self.server
            .core
            .email
            .index_fields
            .contains_key(&SearchIndex::File)
    }

    fn push_content(&mut self, text: String) {
        self.uses_fts = true;
        self.conditions.extend(
            SearchFilter::has_text_detect(
                FileSearchField::Content,
                text,
                self.server.core.email.default_language,
            )
            .within(self.scope.readable.clone()),
        );
    }

    async fn matching(&self, condition: FileNodeFilter) -> trc::Result<RoaringBitmap> {
        let cache = self.cache;
        let is_visible = |id: Id| self.scope.visible.contains(id.document_id());
        let readable = match condition {
            FileNodeFilter::IsTopLevel(is_top_level) => {
                return Ok(cache.matching(|r| r.parent_id().is_none() == is_top_level));
            }
            FileNodeFilter::ParentId(MaybeInvalid::Value(id)) if is_visible(id) => {
                return Ok(cache.children_ids(id.document_id()).collect());
            }
            FileNodeFilter::AncestorId(MaybeInvalid::Value(id)) if is_visible(id) => {
                return Ok(cache.descendants(id.document_id()));
            }
            FileNodeFilter::DescendantId(MaybeInvalid::Value(id)) if is_visible(id) => {
                return Ok(cache.ancestors(id.document_id()));
            }
            FileNodeFilter::NodeType(node_type) => {
                return Ok(
                    match FileNodeNodeType::parse(&node_type).map(NodeKind::kind_id) {
                        Some(kind) => cache.matching(|r| r.file_kind() == Some(kind)),
                        None => RoaringBitmap::new(),
                    },
                );
            }
            FileNodeFilter::Name(name) => {
                return Ok(cache.matching(|r| r.container_name() == Some(name.as_str())));
            }
            FileNodeFilter::NameMatch(pattern) => return Ok(cache.name_matching(&pattern)),
            FileNodeFilter::ParentId(_)
            | FileNodeFilter::AncestorId(_)
            | FileNodeFilter::DescendantId(_)
            | FileNodeFilter::BlobId(MaybeInvalid::Invalid(_)) => return Ok(RoaringBitmap::new()),
            FileNodeFilter::Role(role) => match FileNodeRole::parse(&role) {
                Some(role) => cache.matching(|r| r.is_container() && r.file_role() == role.id()),
                None => return Ok(RoaringBitmap::new()),
            },
            FileNodeFilter::HasAnyRole(has_role) => {
                cache.matching(|r| r.is_container() && (r.file_role() != 0) == has_role)
            }
            FileNodeFilter::BlobId(MaybeInvalid::Value(blob_id)) => {
                self.server
                    .linked_nodes(self.account_id, &blob_id.hash)
                    .await?
            }
            FileNodeFilter::IsExecutable(is_executable) => {
                cache.matching(|r| r.is_file() && r.is_executable() == is_executable)
            }
            FileNodeFilter::CreatedBefore(date) => {
                let date = date.timestamp();
                cache.matching(|r| r.created_at().is_some_and(|created| created < date))
            }
            FileNodeFilter::CreatedAfter(date) => {
                let date = date.timestamp();
                cache.matching(|r| r.created_at().is_some_and(|created| created >= date))
            }
            FileNodeFilter::ModifiedBefore(date) => {
                let date = date.timestamp();
                cache.matching(|r| r.modified_at().is_some_and(|modified| modified < date))
            }
            FileNodeFilter::ModifiedAfter(date) => {
                let date = date.timestamp();
                cache.matching(|r| r.modified_at().is_some_and(|modified| modified >= date))
            }
            FileNodeFilter::AccessedBefore(date) => {
                let date = date.timestamp();
                self.server
                    .accessed_nodes(self.account_id, |accessed| accessed < date)
                    .await?
            }
            FileNodeFilter::AccessedAfter(date) => {
                let date = date.timestamp();
                self.server
                    .accessed_nodes(self.account_id, |accessed| accessed >= date)
                    .await?
            }
            FileNodeFilter::MinSize(min_size) => {
                cache.matching(|r| r.size().is_some_and(|size| size as u64 >= min_size))
            }
            FileNodeFilter::MaxSize(max_size) => {
                cache.matching(|r| r.size().is_some_and(|size| (size as u64) < max_size))
            }
            FileNodeFilter::MediaType(media_type) => {
                cache.matching(|r| r.file_media_type() == Some(media_type.as_str()))
            }
            FileNodeFilter::MediaTypeMatch(pattern) => cache.type_matching(&pattern),
            unsupported @ (FileNodeFilter::Text(_)
            | FileNodeFilter::Body(_)
            | FileNodeFilter::Metadata(_)
            | FileNodeFilter::_T(_)) => {
                return Err(trc::JmapEvent::UnsupportedFilter
                    .into_err()
                    .details(unsupported.into_string()));
            }
        };
        Ok(self.scope.readable_only(readable))
    }
}

pub(super) trait FileResource<'x> {
    fn is_file(&self) -> bool;
    fn file_media_type(&self) -> Option<&'x str>;
    fn kind_rank(&self) -> u8;
}

impl<'x> FileResource<'x> for GroupwareResourceRef<'x> {
    fn is_file(&self) -> bool {
        self.file_kind() == Some(FILE_KIND_FILE)
    }

    fn file_media_type(&self) -> Option<&'x str> {
        self.is_file().then(|| self.media_type()).flatten()
    }

    fn kind_rank(&self) -> u8 {
        match self.file_kind() {
            Some(FILE_KIND_DIRECTORY) => 0,
            Some(FILE_KIND_FILE) => 2,
            _ => 1,
        }
    }
}

pub(super) trait FileResources {
    fn all_ids(&self) -> RoaringBitmap;
    fn name_matching(&self, pattern: &GlobPattern) -> RoaringBitmap;
    fn type_matching(&self, pattern: &GlobPattern) -> RoaringBitmap;
    fn ancestors(&self, document_id: u32) -> RoaringBitmap;
    fn descendants(&self, document_id: u32) -> RoaringBitmap;
    fn tree_path<'x>(&'x self, resource: &GroupwareResourceRef<'x>) -> Vec<&'x str>;
}

impl FileResources for GroupwareResources {
    fn all_ids(&self) -> RoaringBitmap {
        self.resources.iter().map(|r| r.document_id()).collect()
    }

    fn name_matching(&self, pattern: &GlobPattern) -> RoaringBitmap {
        self.matching(|r| r.container_name().is_some_and(|n| pattern.matches(n)))
    }

    fn type_matching(&self, pattern: &GlobPattern) -> RoaringBitmap {
        const UNKNOWN: u8 = 0;
        const MATCHES: u8 = 1;
        const DIFFERS: u8 = 2;

        let mut states = vec![UNKNOWN; MediaTypeId::UNCATALOGUED.raw() as usize];
        let mut ids = RoaringBitmap::new();
        for resource in self.resources.iter() {
            let Some(flags) = resource
                .file_flags()
                .filter(|flags| flags.kind() == FILE_KIND_FILE)
            else {
                continue;
            };
            let id = flags.media_type_id();
            let is_match = match states.get_mut(id.raw() as usize) {
                Some(state) => {
                    if *state == UNKNOWN {
                        *state = if resource
                            .media_type()
                            .is_some_and(|name| pattern.matches(name))
                        {
                            MATCHES
                        } else {
                            DIFFERS
                        };
                    }
                    *state == MATCHES
                }
                None => resource
                    .media_type()
                    .is_some_and(|name| pattern.matches(name)),
            };
            if is_match {
                ids.insert(resource.document_id());
            }
        }
        ids
    }

    fn ancestors(&self, document_id: u32) -> RoaringBitmap {
        let parent_of = |document_id| {
            self.resources
                .find_any(document_id)
                .and_then(|resource| resource.parent_id())
        };
        let mut ancestors = RoaringBitmap::new();
        let mut current = parent_of(document_id);
        while let Some(parent_id) = current {
            if !ancestors.insert(parent_id) {
                break;
            }
            current = parent_of(parent_id);
        }
        ancestors
    }

    fn descendants(&self, document_id: u32) -> RoaringBitmap {
        let Some(root) = self.container_resource_path_by_id(document_id) else {
            return RoaringBitmap::new();
        };
        let mut ids = self
            .subtree_of(document_id, root.path())
            .map(|r| r.document_id())
            .collect::<RoaringBitmap>();
        ids.remove(document_id);
        ids
    }

    fn tree_path<'x>(&'x self, resource: &GroupwareResourceRef<'x>) -> Vec<&'x str> {
        let mut path = Vec::with_capacity(8);
        let mut current = Some(*resource);
        while let Some(node) = current {
            if path.len() >= MAX_TREE_DEPTH {
                break;
            }
            path.push(node.container_name().unwrap_or_default());
            current = node
                .parent_id()
                .and_then(|parent_id| self.resources.find_any(parent_id));
        }
        path.reverse();
        path
    }
}

trait StoredNodes {
    async fn accessed_nodes(
        &self,
        account_id: u32,
        predicate: impl Fn(i64) -> bool + Send + Sync,
    ) -> trc::Result<RoaringBitmap>;

    async fn linked_nodes(
        &self,
        account_id: u32,
        blob_hash: &BlobHash,
    ) -> trc::Result<RoaringBitmap>;
}

impl StoredNodes for Server {
    async fn accessed_nodes(
        &self,
        account_id: u32,
        predicate: impl Fn(i64) -> bool + Send + Sync,
    ) -> trc::Result<RoaringBitmap> {
        let mut ids = RoaringBitmap::new();
        self.archives(
            account_id,
            Collection::FileNode,
            Field::ARCHIVE,
            &(),
            |document_id, archive| {
                if predicate(archive.unarchive::<FileNode>()?.accessed.to_native()) {
                    ids.insert(document_id);
                }
                Ok(true)
            },
        )
        .await
        .caused_by(trc::location!())?;
        Ok(ids)
    }

    async fn linked_nodes(
        &self,
        account_id: u32,
        blob_hash: &BlobHash,
    ) -> trc::Result<RoaringBitmap> {
        let collection = u8::from(Collection::FileNode);
        let key = |document_id| ValueKey {
            account_id,
            collection,
            document_id,
            class: ValueClass::Blob(BlobOp::Link {
                hash: blob_hash.clone(),
                to: BlobLink::Document,
            }),
        };
        let mut ids = RoaringBitmap::new();
        self.store()
            .iterate(
                IterateParams::new(key(0), key(u32::MAX)).no_values(),
                |key, _| {
                    ids.insert(key.deserialize_be_u32(BLOB_HASH_LEN + U32_LEN + 1)?);
                    Ok(true)
                },
            )
            .await
            .caused_by(trc::location!())?;
        Ok(ids)
    }
}

trait ReadableFilter {
    fn within(self, readable: Option<RoaringBitmap>) -> impl Iterator<Item = SearchFilter>;
}

impl ReadableFilter for SearchFilter {
    fn within(self, readable: Option<RoaringBitmap>) -> impl Iterator<Item = SearchFilter> {
        let (open, close) = match readable {
            Some(readable) => (
                Some(SearchFilter::And),
                Some([SearchFilter::is_in_set(readable), SearchFilter::End]),
            ),
            None => (None, None),
        };
        open.into_iter()
            .chain([self])
            .chain(close.into_iter().flatten())
    }
}
