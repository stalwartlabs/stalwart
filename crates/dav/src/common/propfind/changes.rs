/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::{
    QueryCollections,
    scope::{AccountResources, VisibleResources},
};
use crate::{
    DavError,
    common::{SyncType, uri::SyncToken},
    file::FileResourcePath,
    request::DavRequest,
};
use dav_proto::schema::response::BaseCondition;
use store::{
    query::log::{Change, Changes, Query},
    roaring::RoaringBitmap,
};
use trc::AddContext;

pub(super) struct ChangeRange {
    from: u64,
    snapshot: u64,
    offset: u64,
}

pub(super) struct ChangesPage {
    pub removed: Vec<String>,
    pub containers: RoaringBitmap,
    pub items: RoaringBitmap,
    pub next: SyncToken,
}

#[derive(Default)]
struct ChangedIds {
    containers: RoaringBitmap,
    items: RoaringBitmap,
    updates: RoaringBitmap,
    maybe_has_vanished: bool,
}

struct ChangeScope<'x> {
    account: AccountResources<'x>,
    visible: &'x VisibleResources,
    prefix: String,
    depth: usize,
    updates: RoaringBitmap,
}

enum SyncEntry {
    Removed(String),
    Container(u32),
    Item(u32),
}

impl ChangeRange {
    pub fn new(sync_type: &SyncType, highest_change_id: u64) -> Option<Self> {
        match *sync_type {
            SyncType::Token(SyncToken::State(from)) => Some(ChangeRange {
                from,
                snapshot: highest_change_id.max(from),
                offset: 0,
            }),
            SyncType::Token(SyncToken::ChangesPage {
                from,
                snapshot,
                offset,
            }) => Some(ChangeRange {
                from,
                snapshot,
                offset,
            }),
            _ => None,
        }
    }

    fn query(&self) -> Query {
        Query::Range(self.from, self.snapshot)
    }
}

impl DavRequest<'_> {
    pub(super) async fn changes_page(
        &self,
        range: ChangeRange,
        account: AccountResources<'_>,
        visible: &VisibleResources,
        path: Option<&str>,
        depth: usize,
        limit: usize,
    ) -> crate::Result<ChangesPage> {
        let AccountResources {
            account_id,
            collections,
            resources,
        } = account;
        let changes = if range.from < range.snapshot {
            let changes = self
                .server
                .store()
                .changes(account_id, collections.sync.into(), range.query())
                .await
                .caused_by(trc::location!())?;
            if changes.needs_full_rebuild(range.from) {
                return Err(DavError::forbidden(BaseCondition::ValidSyncToken));
            }
            changes
        } else {
            Changes::default()
        };
        let changed = ChangedIds::new(changes, collections, visible);

        let mut vanished: Vec<String> = match collections.sync.vanished_collection() {
            Some(vanished_collection) if changed.maybe_has_vanished => self
                .server
                .store()
                .vanished(account_id, vanished_collection.into(), range.query())
                .await
                .caused_by(trc::location!())?,
            _ => Vec::new(),
        };
        vanished.sort_unstable();
        vanished.dedup();

        let scope = ChangeScope {
            account,
            visible,
            prefix: path.map_or_else(
                || resources.base_path.clone(),
                |path| resources.format_collection(path),
            ),
            depth,
            updates: changed.updates,
        };
        if vanished
            .iter()
            .any(|href| scope.is_replaced_collection(href))
        {
            return Err(DavError::forbidden(BaseCondition::ValidSyncToken));
        }
        let relocated = if vanished.iter().any(|href| href.ends_with('/')) {
            scope.members_of(&changed.containers)
        } else {
            RoaringBitmap::new()
        };
        let total = vanished.len() as u64 + changed.containers.len() + changed.items.len();
        let mut page = ChangesPage {
            removed: Vec::new(),
            containers: RoaringBitmap::new(),
            items: RoaringBitmap::new(),
            next: SyncToken::State(range.snapshot),
        };
        let mut remaining = limit;
        for (entry, position) in vanished
            .into_iter()
            .map(SyncEntry::Removed)
            .chain(changed.containers.iter().map(SyncEntry::Container))
            .chain(changed.items.iter().map(SyncEntry::Item))
            .skip(usize::try_from(range.offset).unwrap_or(usize::MAX))
            .zip(range.offset..)
        {
            let Some(entry) = scope.visible_entry(entry) else {
                continue;
            };
            if remaining == 0 {
                page.next = SyncToken::ChangesPage {
                    from: range.from,
                    snapshot: range.snapshot,
                    offset: position,
                };
                break;
            }
            remaining -= 1;
            match entry {
                SyncEntry::Removed(href) => page.removed.push(href),
                SyncEntry::Container(document_id) => {
                    page.containers.insert(document_id);
                }
                SyncEntry::Item(document_id) => {
                    page.items.insert(document_id);
                }
            }
        }

        if !page.next.is_page() {
            if relocated.len() <= remaining as u64 {
                page.items |= relocated;
            } else if remaining < limit {
                page.next = SyncToken::ChangesPage {
                    from: range.from,
                    snapshot: range.snapshot,
                    offset: total,
                };
            } else {
                return Err(DavError::forbidden(BaseCondition::ValidSyncToken));
            }
        }

        Ok(page)
    }
}

impl ChangedIds {
    fn new(changes: Changes, collections: QueryCollections, visible: &VisibleResources) -> Self {
        let has_items = collections.has_items();
        let track_hidden_items =
            visible.containers.is_some() && (has_items || collections.is_file());
        let mut changed = ChangedIds::default();

        for change in changes.changes {
            match change {
                Change::InsertItem(id) | Change::UpdateItemMetadata(id) if has_items => {
                    changed.items.insert(id as u32);
                }
                Change::UpdateItem(id) if has_items => {
                    changed.maybe_has_vanished = true;
                    changed.items.insert(id as u32);
                    if track_hidden_items {
                        changed.updates.insert(id as u32);
                    }
                }
                Change::InsertItem(id)
                | Change::InsertContainer(id)
                | Change::UpdateItemMetadata(id) => {
                    changed.containers.insert(id as u32);
                }
                Change::UpdateContainer(id) if collections.is_file() => {
                    changed.containers.insert(id as u32);
                }
                Change::UpdateItem(id) | Change::UpdateContainer(id) => {
                    changed.maybe_has_vanished = true;
                    changed.containers.insert(id as u32);
                    if track_hidden_items && !has_items {
                        changed.updates.insert(id as u32);
                    }
                }
                Change::DeleteContainer(_) | Change::DeleteItem(_) => {
                    changed.maybe_has_vanished = true;
                }
                Change::UpdateContainerPartial(id, partial) => {
                    if partial.has_metadata() {
                        changed.containers.insert(id as u32);
                    }
                }
            }
        }

        changed
    }
}

impl ChangeScope<'_> {
    fn visible_entry(&self, entry: SyncEntry) -> Option<SyncEntry> {
        match entry {
            SyncEntry::Removed(href) => (self.is_visible_href(&href)
                && !self.is_mapped_again(&href))
            .then_some(SyncEntry::Removed(href)),
            SyncEntry::Container(document_id) => {
                if self.visible.has_container(document_id) {
                    Some(SyncEntry::Container(document_id))
                } else if self.account.collections.has_items() {
                    None
                } else {
                    self.hidden_href(document_id).map(SyncEntry::Removed)
                }
            }
            SyncEntry::Item(document_id) => {
                if self.visible.has_item(document_id) {
                    Some(SyncEntry::Item(document_id))
                } else {
                    self.hidden_href(document_id).map(SyncEntry::Removed)
                }
            }
        }
    }

    fn members_of(&self, containers: &RoaringBitmap) -> RoaringBitmap {
        if self.depth < 2
            || !self.account.collections.has_items()
            || self.prefix != self.account.resources.base_path
        {
            return RoaringBitmap::new();
        }
        containers
            .iter()
            .filter(|container_id| self.visible.has_container(*container_id))
            .flat_map(|container_id| self.account.resources.children_ids(container_id))
            .filter(|document_id| self.visible.has_item(*document_id))
            .collect()
    }

    fn is_visible_href(&self, href: &str) -> bool {
        href.starts_with(self.prefix.as_str())
            && (self.visible.containers.is_none()
                || href
                    .strip_prefix(self.account.resources.base_path.as_str())
                    .and_then(|path| path.trim_end_matches('/').rsplit_once('/'))
                    .and_then(|(parent, _)| self.account.resources.by_path(parent))
                    .is_some_and(|parent| self.visible.has_container(parent.document_id())))
    }

    fn is_replaced_collection(&self, href: &str) -> bool {
        href.ends_with('/')
            && (self.prefix.starts_with(href)
                || (self.depth > 1 && href.starts_with(self.prefix.as_str())))
            && self.is_mapped_again(href)
    }

    fn is_mapped_again(&self, href: &str) -> bool {
        let resources = self.account.resources;
        href.strip_prefix(resources.base_path.as_str())
            .and_then(|path| resources.by_path(path.trim_end_matches('/')))
            .filter(|resource| {
                resource.is_container() == href.ends_with('/') && !resource.is_symlink()
            })
            .is_some_and(|resource| {
                if self.account.collections.has_items() && !resource.is_container() {
                    self.visible.has_item(resource.document_id())
                } else {
                    self.visible.has_container(resource.document_id())
                }
            })
    }

    fn hidden_href(&self, document_id: u32) -> Option<String> {
        if !self.updates.contains(document_id) {
            return None;
        }
        let containers = self.visible.containers.as_ref()?;
        if self.account.collections.has_items() {
            let parent_id = self
                .account
                .resources
                .item_by_id(document_id)?
                .child_names()
                .iter()
                .map(|name| name.parent_id)
                .find(|parent_id| containers.contains(*parent_id))?;
            self.account
                .resources
                .format_resource_path_by_parent(document_id, parent_id)
        } else {
            let resource = self
                .account
                .resources
                .any_resource_path_by_id(document_id)?;
            resource
                .parent_id()
                .filter(|parent_id| containers.contains(*parent_id))
                .map(|_| self.account.resources.format_resource(resource))
        }
        .filter(|href| self.is_visible_href(href))
    }
}
