/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::{
    PropFindItem, QueryCollections, changes::ChangeRange, data::PropFindData, page::InitialPaging,
};
use crate::{
    common::{
        QueryOptions, SyncType,
        uri::{OwnedUri, SyncToken},
    },
    file::FileResourcePath,
    request::DavRequest,
};
use common::{DavResourcePath, GroupwareResources};
use dav_proto::schema::{
    request::PropFind,
    response::{MultiStatus, Response},
};
use groupware::calendar::privacy::{CachedEventPrivacy, EventPrivacy};
use hyper::StatusCode;
use store::roaring::RoaringBitmap;
use trc::AddContext;
use types::collection::SyncCollection;

#[derive(Default)]
pub(super) struct Selection {
    pub items: Vec<PropFindItem>,
    pub is_sync_limited: bool,
}

#[derive(Clone, Copy)]
pub(super) struct AccountResources<'x> {
    pub account_id: u32,
    pub collections: QueryCollections,
    pub resources: &'x GroupwareResources,
}

#[derive(Default)]
pub(super) struct VisibleResources {
    pub containers: Option<RoaringBitmap>,
    pub items: Option<RoaringBitmap>,
    readable_files: Option<RoaringBitmap>,
}

impl From<Vec<PropFindItem>> for Selection {
    fn from(items: Vec<PropFindItem>) -> Self {
        Selection {
            items,
            is_sync_limited: false,
        }
    }
}

impl DavRequest<'_> {
    pub(super) async fn select_resource(
        &self,
        collections: QueryCollections,
        query: &QueryOptions<'_>,
        resource: OwnedUri<'_>,
        limit: usize,
        data: &mut PropFindData,
        response: &mut MultiStatus,
    ) -> crate::Result<Selection> {
        let account_id = resource.account_id;
        let is_file = collections.is_file();
        let resources = data
            .resources(
                self,
                account_id,
                collections.sync,
                query.sync_type.min_change_id(),
            )
            .await
            .caused_by(trc::location!())?;
        let account = AccountResources {
            account_id,
            collections,
            resources: &resources,
        };
        let mut visible = self.visible_resources(account, data);
        let mut selection = Selection::default();

        let changes = ChangeRange::new(&query.sync_type, resources.highest_change_id);
        let is_sync = changes.is_some();
        if let Some(range) = changes {
            let page = self
                .changes_page(
                    range,
                    account,
                    &visible,
                    resource.resource,
                    query.depth,
                    limit,
                )
                .await?;
            for href in page.removed {
                response.add_response(Response::new_status(href, StatusCode::NOT_FOUND));
            }
            selection.is_sync_limited = page.next.is_page();
            response.set_sync_token(page.next.to_urn());
            visible.containers = Some(page.containers);
            visible.items = Some(page.items);
        }

        let mut paging = InitialPaging::new(&query.sync_type, resources.highest_change_id, limit);
        let max_items =
            if query.sync_type.is_none() && !matches!(query.propfind, PropFind::PropName) {
                limit.saturating_add(1)
            } else {
                usize::MAX
            };
        if let Some(path) = resource.resource {
            let paths = resources
                .subtree_with_depth(path, query.depth)
                .filter(|item| {
                    visible.contains(item, collections)
                        && (!query.depth_no_root || item.path() != path)
                        && (!is_file || !item.is_symlink())
                })
                .take(max_items);
            selection.items = InitialPaging::collect(paging.as_mut(), account_id, paths, |item| {
                let href = if is_file && item.path() == path {
                    requested_href(query.uri, item.is_container())
                } else {
                    resources.format_resource(item)
                };
                visible.to_item(href, account_id, item)
            });
        } else {
            if !query.depth_no_root && query.sync_type.is_none_or_initial() {
                self.prepare_principal_propfind_response(
                    collections.container,
                    [account_id].into_iter(),
                    &query.propfind,
                    query.ret,
                    response,
                )
                .await?;
            }

            if query.depth != 0 {
                let paths = resources
                    .tree_with_depth(query.depth - 1)
                    .filter(|item| {
                        visible.contains(item, collections) && (!is_file || !item.is_symlink())
                    })
                    .take(max_items);
                selection.items =
                    InitialPaging::collect(paging.as_mut(), account_id, paths, |item| {
                        visible.to_item(resources.format_resource(item), account_id, item)
                    });

                if self.server.core.groupware.assisted_discovery
                    && !is_sync
                    && account_id == self.access_token.account_id()
                    && matches!(
                        collections.sync,
                        SyncCollection::Calendar | SyncCollection::AddressBook
                    )
                {
                    self.add_shared_collections(
                        collections,
                        query.depth - 1,
                        data,
                        &mut selection.items,
                    )
                    .await?;
                }
            }
        }

        if let Some(paging) = paging {
            let next = paging.finish(&mut selection.items);
            selection.is_sync_limited = next.is_page();
            response.set_sync_token(next.to_urn());
        }

        Ok(selection)
    }

    async fn add_shared_collections(
        &self,
        collections: QueryCollections,
        depth: usize,
        data: &mut PropFindData,
        items: &mut Vec<PropFindItem>,
    ) -> trc::Result<()> {
        for account_id in self
            .access_token
            .all_ids_by_collection(collections.container)
        {
            if account_id == self.access_token.account_id() {
                continue;
            }
            let resources = data
                .resources(self, account_id, collections.sync, 0)
                .await
                .caused_by(trc::location!())?;
            let shared = (!self.access_token.is_member(account_id))
                .then(|| self.shared_containers(&resources, collections));
            if shared.as_ref().is_some_and(RoaringBitmap::is_empty) {
                continue;
            }
            items.extend(
                resources
                    .tree_with_depth(depth)
                    .filter(|item| {
                        item.is_container()
                            && shared
                                .as_ref()
                                .is_none_or(|shared| shared.contains(item.document_id()))
                    })
                    .map(|item| {
                        PropFindItem::new(resources.format_resource(item), account_id, item)
                    }),
            );
        }

        Ok(())
    }

    fn visible_resources(
        &self,
        account: AccountResources<'_>,
        data: &mut PropFindData,
    ) -> VisibleResources {
        let AccountResources {
            account_id,
            collections,
            resources,
        } = account;
        if self.access_token.is_member(account_id) {
            return VisibleResources::default();
        }
        if collections.is_file() {
            let access = resources.file_access(self.access_token);
            let visible = VisibleResources {
                containers: Some(access.discoverable.clone()),
                items: None,
                readable_files: Some(access.readable.clone()),
            };
            data.accounts.entry(account_id).or_default().file_access = Some(access);
            return visible;
        }

        let containers = self.shared_containers(resources, collections);
        let items = collections.has_items().then(|| {
            let hide_secret = collections.sync == SyncCollection::Calendar;
            containers
                .iter()
                .flat_map(|container_id| resources.children(container_id))
                .filter(|child| {
                    !hide_secret
                        || child
                            .resource
                            .event_privacy()
                            .is_none_or(|privacy| privacy != EventPrivacy::Secret)
                })
                .map(|child| child.document_id())
                .collect::<RoaringBitmap>()
        });
        VisibleResources {
            containers: Some(containers),
            items,
            readable_files: None,
        }
    }

    pub(super) fn shared_containers(
        &self,
        resources: &GroupwareResources,
        collections: QueryCollections,
    ) -> RoaringBitmap {
        resources.shared_containers(self.access_token, [collections.read_acl()], true)
    }
}

impl VisibleResources {
    pub fn has_container(&self, document_id: u32) -> bool {
        self.containers
            .as_ref()
            .is_none_or(|containers| containers.contains(document_id))
    }

    pub fn has_item(&self, document_id: u32) -> bool {
        self.items
            .as_ref()
            .is_none_or(|items| items.contains(document_id))
    }

    fn contains(&self, item: &DavResourcePath<'_>, collections: QueryCollections) -> bool {
        if self.containers.is_some() && collections.has_items() && !item.is_container() {
            self.items
                .as_ref()
                .is_some_and(|items| items.contains(item.document_id()))
        } else {
            self.has_container(item.document_id())
        }
    }

    fn to_item(&self, href: String, account_id: u32, item: DavResourcePath<'_>) -> PropFindItem {
        PropFindItem::new(href, account_id, item).with_discover_only(
            self.readable_files
                .as_ref()
                .is_some_and(|readable| !readable.contains(item.document_id())),
        )
    }
}

impl SyncType {
    fn min_change_id(&self) -> u64 {
        match *self {
            SyncType::Token(
                SyncToken::State(snapshot)
                | SyncToken::ChangesPage { snapshot, .. }
                | SyncToken::InitialPage { snapshot, .. },
            ) => snapshot,
            SyncType::None | SyncType::Initial => 0,
        }
    }
}

pub(crate) fn requested_href(uri: &str, is_container: bool) -> String {
    if is_container && !uri.ends_with('/') {
        format!("{uri}/")
    } else {
        uri.to_string()
    }
}
