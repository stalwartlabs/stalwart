/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

mod changes;
mod data;
mod dead;
mod item;
mod load;
mod multiget;
mod not_found;
mod page;
mod query;
mod request;
mod scope;

pub(crate) use data::{ExpandedPrincipals, PropFindAccountQuota, PropFindData, SyncTokenUrn};
pub(crate) use scope::requested_href;

use super::{CacheFit, CachedItem, QueryOptions, uri::SyncCursor};
use common::{DavResourcePath, auth::AccountCache};
use dav_proto::schema::{property::DavProperty, response::MultiStatus};
use dead::DeadPresence;
use not_found::NotFoundNames;
use types::{
    acl::Acl,
    collection::{Collection, SyncCollection},
};

#[derive(Debug)]
pub(crate) struct PropFindItem {
    pub name: String,
    pub account_id: u32,
    pub document_id: u32,
    pub parent_id: Option<u32>,
    pub is_container: bool,
    pub is_discover_only: bool,
    pub cache_fit: CacheFit,
    pub event_flags: u16,
    pub dead: DeadPresence,
}

pub(crate) struct PropFindState<'x> {
    pub data: PropFindData,
    pub response: MultiStatus,
    pub missing: MissingProperties<'x>,
    pub ical_instances_limit: usize,
}

#[derive(Default)]
pub(crate) struct MissingProperties<'x> {
    pub not_found: NotFoundNames<'x>,
    pub forbidden: Vec<&'x DavProperty>,
    pub too_large: Vec<&'x DavProperty>,
}

#[derive(Clone, Copy)]
pub(crate) struct PropFindContext<'x> {
    pub query: &'x QueryOptions<'x>,
    pub properties: &'x [DavProperty],
    pub account_info: &'x AccountCache,
    pub collections: QueryCollections,
    pub is_scheduling: bool,
    pub skip_not_found: bool,
    pub is_allprop: bool,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct QueryCollections {
    pub container: Collection,
    pub items: Collection,
    pub sync: SyncCollection,
}

impl QueryCollections {
    pub fn new(container: Collection) -> Self {
        QueryCollections {
            container,
            items: container.child_collection().unwrap_or(container),
            sync: SyncCollection::from(container),
        }
    }

    pub fn of(&self, item: &PropFindItem) -> Collection {
        if item.is_container {
            self.container
        } else {
            self.items
        }
    }

    pub fn has_items(&self) -> bool {
        self.items != self.container
    }

    pub fn is_file(&self) -> bool {
        self.container == Collection::FileNode
    }

    fn read_acl(&self) -> Acl {
        if self.has_items() {
            Acl::ReadItems
        } else {
            Acl::Read
        }
    }
}

impl PropFindItem {
    pub fn new(name: String, account_id: u32, resource: DavResourcePath<'_>) -> Self {
        Self {
            name,
            account_id,
            document_id: resource.document_id(),
            parent_id: resource.parent_id(),
            is_container: resource.is_container(),
            is_discover_only: false,
            cache_fit: CachedItem::fit(&resource.resource),
            event_flags: resource.resource.event_flags().unwrap_or_default(),
            dead: DeadPresence::from_resource(&resource),
        }
    }

    pub fn with_discover_only(mut self, is_discover_only: bool) -> Self {
        self.is_discover_only = is_discover_only;
        self
    }

    fn storage_order(&self) -> (u32, bool, u32) {
        (self.account_id, !self.is_container, self.document_id)
    }

    fn sync_cursor(&self) -> SyncCursor {
        SyncCursor::new(
            self.account_id,
            self.is_container,
            self.document_id,
            self.parent_id,
        )
    }
}
