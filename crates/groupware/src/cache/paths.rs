/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::calendar::SCHEDULE_INBOX_ID;
use common::{
    ArenaRef, DavPath, GroupwareResourceMetadata, NO_ID, PathIndex, ResourceStore,
    storage::dav::{CONTAINER_FLAG, canonical_calcard_segment, canonical_path_segment},
};
use store::ahash::AHashMap;
use types::collection::SyncCollection;
use utils::topological::TopologicalSort;

pub(super) trait ResourcePaths {
    fn build_paths(&self, collection: SyncCollection) -> PathIndex;

    fn calcard_paths(&self) -> PathIndex;

    fn scheduling_paths(&self) -> PathIndex;

    fn file_paths(&self) -> PathIndex;
}

impl ResourcePaths for ResourceStore {
    fn build_paths(&self, collection: SyncCollection) -> PathIndex {
        match collection {
            SyncCollection::FileNode => self.file_paths(),
            SyncCollection::CalendarEventNotification => self.scheduling_paths(),
            _ => self.calcard_paths(),
        }
    }

    fn calcard_paths(&self) -> PathIndex {
        let mut names: AHashMap<u32, String> = AHashMap::with_capacity(16);
        for resource in self.iter() {
            if resource.is_container()
                && let Some(name) = resource.container_name()
            {
                names.insert(
                    resource.document_id(),
                    canonical_calcard_segment(name).into_owned(),
                );
            }
        }

        let mut entries: Vec<(String, DavPath)> = Vec::with_capacity(self.len());
        for resource in self.iter() {
            if resource.is_container() {
                if let Some(name) = names.get(&resource.document_id()) {
                    entries.push((
                        name.clone(),
                        DavPath {
                            path: ArenaRef::default(),
                            parent_id: NO_ID,
                            hierarchy_seq: 1 | CONTAINER_FLAG,
                            document_id: resource.document_id(),
                        },
                    ));
                }
            } else {
                for name in resource.child_names() {
                    if let Some(parent) = names.get(&name.parent_id) {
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
                }
            }
        }

        PathIndex::pack(entries)
    }

    fn scheduling_paths(&self) -> PathIndex {
        let mut entries: Vec<(String, DavPath)> = Vec::with_capacity(self.len());
        for resource in self.iter() {
            if resource.is_container() {
                entries.push((
                    if resource.document_id() == SCHEDULE_INBOX_ID {
                        "inbox".to_string()
                    } else {
                        "outbox".to_string()
                    },
                    DavPath {
                        path: ArenaRef::default(),
                        parent_id: NO_ID,
                        hierarchy_seq: 1 | CONTAINER_FLAG,
                        document_id: resource.document_id(),
                    },
                ));
            } else if resource
                .child_names()
                .iter()
                .all(|name| name.parent_id == SCHEDULE_INBOX_ID)
            {
                entries.push((
                    format!("inbox/{}.ics", resource.document_id()),
                    DavPath {
                        path: ArenaRef::default(),
                        parent_id: SCHEDULE_INBOX_ID,
                        hierarchy_seq: 0,
                        document_id: resource.document_id(),
                    },
                ));
            }
        }
        PathIndex::pack(entries)
    }

    fn file_paths(&self) -> PathIndex {
        let mut topological_sort = TopologicalSort::with_capacity(self.len());
        let mut names: AHashMap<u32, (String, u32, u32, bool)> =
            AHashMap::with_capacity(self.len());

        for resource in self.iter() {
            if let GroupwareResourceMetadata::File { parent_id, .. } = resource.resource.data {
                topological_sort.insert(
                    if parent_id != NO_ID { parent_id + 1 } else { 0 },
                    resource.document_id() + 1,
                );
                names.insert(
                    resource.document_id(),
                    (
                        canonical_path_segment(resource.container_name().unwrap_or_default())
                            .into_owned(),
                        parent_id,
                        0,
                        resource.is_container(),
                    ),
                );
            }
        }

        for (hierarchy_sequence, folder_id) in topological_sort.into_iterator().enumerate() {
            if folder_id != 0 {
                let folder_id = folder_id - 1;
                let path = names
                    .get(&folder_id)
                    .filter(|(_, parent_id, _, _)| *parent_id != NO_ID)
                    .and_then(|(name, parent_id, _, _)| {
                        names
                            .get(parent_id)
                            .map(|(parent, _, _, _)| format!("{parent}/{name}"))
                    });

                if let Some(folder) = names.get_mut(&folder_id) {
                    if let Some(path) = path {
                        folder.0 = path;
                    }
                    folder.2 = hierarchy_sequence as u32;
                }
            }
        }

        let entries = names
            .into_iter()
            .map(
                |(document_id, (path, parent_id, hierarchy_seq, is_container))| {
                    (
                        path,
                        DavPath {
                            path: ArenaRef::default(),
                            parent_id,
                            hierarchy_seq: hierarchy_seq
                                | if is_container { CONTAINER_FLAG } else { 0 },
                            document_id,
                        },
                    )
                },
            )
            .collect::<Vec<_>>();

        PathIndex::pack(entries)
    }
}
