/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::{CONTAINER_FLAG, FILE_SEGMENT, canonical_calcard_segment, canonical_path_segment};
use crate::{
    ArenaRef, DavPath, GroupwareResourceMetadata, GroupwareResourceRef, GroupwareResources, NO_ID,
    PathChunk, PathIndex, ResourceChunk, ResourceStore,
};
use ahash::{AHashMap, AHashSet};
use percent_encoding::utf8_percent_encode;
use std::borrow::Cow;
use store::roaring::RoaringBitmap;

const MAX_HIERARCHY_DEPTH: usize = 128;
const NESTED_SEGMENT_CAPACITY: usize = 16;

pub enum PathUpdate {
    Shared,
    Patched(PathIndex),
    Rebuild,
}

impl GroupwareResources {
    pub fn patch_paths(
        &self,
        previous: &ResourceStore,
        staging: &ResourceChunk,
        changes: &AHashMap<(bool, u32), Option<u32>>,
    ) -> PathUpdate {
        let mut removes: AHashSet<String> = AHashSet::with_capacity(changes.len());
        let mut adds: Vec<(String, DavPath)> = Vec::with_capacity(changes.len());

        for ((is_container, document_id), slot) in changes {
            let old = if previous.unified_id_space {
                previous.find_any(*document_id)
            } else {
                previous.find(*document_id, *is_container)
            };
            let new = slot.map(|slot| GroupwareResourceRef {
                chunk: staging,
                resource: &staging.records[slot as usize],
            });

            match (old, new) {
                (Some(old), Some(new)) => {
                    if old.is_container() != new.is_container() {
                        return PathUpdate::Rebuild;
                    }
                    if !new.has_hierarchy_changes(&old) {
                        continue;
                    }
                    if old.is_container() {
                        return PathUpdate::Rebuild;
                    }
                    let (Some(before), Some(after)) =
                        (self.materialized_paths(&old), self.materialized_paths(&new))
                    else {
                        return PathUpdate::Rebuild;
                    };
                    self.collect_owned_removes(&old, before, &mut removes);
                    adds.extend(after);
                }
                (Some(old), None) => {
                    if old.is_container() && self.has_child_paths(&old) {
                        return PathUpdate::Rebuild;
                    }
                    let Some(before) = self.materialized_paths(&old) else {
                        return PathUpdate::Rebuild;
                    };
                    self.collect_owned_removes(&old, before, &mut removes);
                }
                (None, Some(new)) => {
                    let Some(after) = self.materialized_paths(&new) else {
                        return PathUpdate::Rebuild;
                    };
                    adds.extend(after);
                }
                (None, None) => {}
            }
        }

        if removes.is_empty() && adds.is_empty() {
            PathUpdate::Shared
        } else if !removes.is_empty()
            && previous.unified_id_space
            && self.paths.len() != previous.len()
        {
            PathUpdate::Rebuild
        } else {
            PathUpdate::Patched(self.paths.patch(&removes, adds))
        }
    }

    fn collect_owned_removes(
        &self,
        owner: &GroupwareResourceRef<'_>,
        before: Vec<(String, DavPath)>,
        removes: &mut AHashSet<String>,
    ) {
        let document_id = owner.document_id();
        removes.extend(before.into_iter().map(|(path, _)| path).filter(|path| {
            !self
                .paths
                .get(path)
                .is_some_and(|(_, entry)| entry.document_id != document_id)
        }));
    }

    fn has_child_paths(&self, container: &GroupwareResourceRef<'_>) -> bool {
        match self.container_path_of(container) {
            Some(path) => self.paths.range(format!("{path}/")).next().is_some(),
            None => true,
        }
    }

    pub(crate) fn container_path_entry(&self, container_id: u32) -> Option<(&PathChunk, &DavPath)> {
        let container = self.resources.find(container_id, true)?;
        self.container_path_entry_of(&container)
    }

    pub(super) fn container_path_entry_of(
        &self,
        container: &GroupwareResourceRef<'_>,
    ) -> Option<(&PathChunk, &DavPath)> {
        let candidate = self.container_path_of(container)?;
        let entry = self.paths.get(&candidate)?;
        (entry.1.document_id == container.document_id()
            && entry.1.hierarchy_seq & CONTAINER_FLAG != 0)
            .then_some(entry)
    }

    pub(crate) fn materialized_paths(
        &self,
        resource: &GroupwareResourceRef<'_>,
    ) -> Option<Vec<(String, DavPath)>> {
        match &resource.resource.data {
            GroupwareResourceMetadata::File { .. } => {
                let (path, parent_id, parent_seq) = match Self::nesting_parent(resource) {
                    Some(parent_id) => match self.container_path_entry(parent_id) {
                        Some((parent_chunk, parent)) => (
                            format!(
                                "{}/{}",
                                parent_chunk.path_str(parent),
                                canonical_path_segment(resource.container_name()?)
                            ),
                            parent_id,
                            Some(parent.hierarchy_seq & !CONTAINER_FLAG),
                        ),
                        None if self.resources.find(parent_id, true).is_some() => return None,
                        None => (self.nested_path_of(resource)?, parent_id, None),
                    },
                    None => (self.nested_path_of(resource)?, NO_ID, None),
                };
                Some(vec![(
                    path,
                    DavPath {
                        path: ArenaRef::default(),
                        parent_id,
                        hierarchy_seq: parent_seq.map_or(0, |seq| seq + 1)
                            | if resource.is_container() {
                                CONTAINER_FLAG
                            } else {
                                0
                            },
                        document_id: resource.document_id(),
                    },
                )])
            }
            _ if resource.is_container() => Some(vec![(
                self.container_path_of(resource)?.into_owned(),
                DavPath {
                    path: ArenaRef::default(),
                    parent_id: NO_ID,
                    hierarchy_seq: 1 | CONTAINER_FLAG,
                    document_id: resource.document_id(),
                },
            )]),
            _ => {
                let mut entries = Vec::with_capacity(resource.child_names().len());
                for name in resource.child_names() {
                    let Some(container) = self.resources.find(name.parent_id, true) else {
                        continue;
                    };
                    let parent = self.container_path_of(&container)?;
                    if self
                        .paths
                        .get(&parent)
                        .is_none_or(|(_, entry)| entry.document_id != name.parent_id)
                    {
                        return None;
                    }
                    entries.push((
                        format!(
                            "{parent}/{}",
                            canonical_calcard_segment(resource.child_name_at(name))
                        ),
                        DavPath {
                            path: ArenaRef::default(),
                            parent_id: name.parent_id,
                            hierarchy_seq: 0,
                            document_id: resource.document_id(),
                        },
                    ));
                }
                Some(entries)
            }
        }
    }

    fn container_path_of<'x>(
        &'x self,
        container: &'x GroupwareResourceRef<'x>,
    ) -> Option<Cow<'x, str>> {
        match &container.resource.data {
            GroupwareResourceMetadata::File { .. } => {
                self.nested_path_of(container).map(Cow::Owned)
            }
            _ => container.container_name().map(canonical_calcard_segment),
        }
    }

    pub fn has_shadowed_files(&self) -> bool {
        self.resources.unified_id_space && self.paths.len() != self.resources.len()
    }

    pub fn shadowed_files(&self) -> Vec<u32> {
        if !self.has_shadowed_files() {
            return Vec::new();
        }
        let with_path = self
            .paths
            .iter()
            .map(|(_, path)| path.document_id)
            .collect::<RoaringBitmap>();
        self.resources
            .iter()
            .map(|resource| resource.document_id())
            .filter(|document_id| !with_path.contains(*document_id))
            .collect()
    }

    pub fn holds_any_file(&self, folder_id: u32, document_ids: &[u32]) -> bool {
        document_ids.iter().any(|&document_id| {
            document_id != folder_id && self.is_file_inside(document_id, folder_id)
        })
    }

    pub fn is_file_inside(&self, document_id: u32, folder_id: u32) -> bool {
        document_id == folder_id
            || self
                .stored_ancestors(document_id)
                .any(|ancestor_id| ancestor_id == folder_id)
    }

    pub fn file_path(&self, document_id: u32) -> Option<String> {
        self.resources
            .find_any(document_id)
            .and_then(|resource| self.nested_path_of(&resource))
    }

    fn nested_path_of(&self, resource: &GroupwareResourceRef<'_>) -> Option<String> {
        let mut chain = vec![GroupwareResourceRef {
            chunk: resource.chunk,
            resource: resource.resource,
        }];
        let mut parent = Self::nesting_parent(resource);

        while let Some(parent_id) = parent {
            if chain.len() > MAX_HIERARCHY_DEPTH {
                return None;
            }
            let Some(ancestor) = self.resources.find_any(parent_id) else {
                break;
            };
            parent = Self::nesting_parent(&ancestor);
            chain.push(ancestor);
        }

        let mut path = String::with_capacity(chain.len() * NESTED_SEGMENT_CAPACITY);
        for (idx, node) in chain.iter().rev().enumerate() {
            if idx > 0 {
                path.push('/');
            }
            path.extend(utf8_percent_encode(node.container_name()?, FILE_SEGMENT));
        }
        Some(path)
    }

    fn nesting_parent(resource: &GroupwareResourceRef<'_>) -> Option<u32> {
        match &resource.resource.data {
            GroupwareResourceMetadata::File { parent_id, .. } if *parent_id != NO_ID => {
                Some(*parent_id)
            }
            _ => None,
        }
    }
}

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../../../stalwart-tests/unit/common/src/storage/dav/hierarchy/tests.rs"]
mod tests;
