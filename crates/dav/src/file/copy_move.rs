/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::transfer::{FileSource, FileTarget, FileTransfer};
use crate::{
    DavError, DavMethod,
    common::precondition::{ResourceState, RootedLocks},
    file::{DavFileResource, FileResourcePath, file_name_from_uri},
    request::DavRequest,
};
use common::storage::{dav::MAX_FILE_NODE_DEPTH, parent_ref::ParentRef};
use dav_proto::Depth;
use http_proto::HttpResponse;
use hyper::StatusCode;
use types::{
    acl::Acl,
    collection::{Collection, SyncCollection},
};

impl<'r> DavRequest<'r> {
    pub(crate) async fn handle_file_copy_move_request(
        &self,
        is_move: bool,
        rooted_locks: &mut RootedLocks<'r>,
    ) -> crate::Result<HttpResponse> {
        let from_resource_ = self.request_uri().await?;
        let from_account_id = from_resource_.account_id;
        let from_resources = self
            .groupware_resources(from_account_id, SyncCollection::FileNode)
            .await?;
        let from_tree = self.file_tree(from_account_id, &from_resources).await?;
        let from_resource_name = from_resource_
            .resource
            .ok_or(DavError::Code(StatusCode::NOT_FOUND))?;
        from_resources.hide_undiscoverable(
            &from_tree,
            from_resource_name,
            StatusCode::NOT_FOUND,
            StatusCode::NOT_FOUND,
        )?;
        let from_node = from_resources
            .by_path(from_resource_name)
            .filter(|node| !node.is_symlink())
            .ok_or(DavError::Code(StatusCode::NOT_FOUND))?;

        let destination_uri = self
            .headers
            .destination
            .ok_or(DavError::Code(StatusCode::BAD_GATEWAY))?;
        let destination = self
            .validate_uri_with_status(destination_uri, StatusCode::BAD_GATEWAY)
            .await?;
        if destination.collection != Collection::FileNode {
            return Err(DavError::Code(StatusCode::BAD_GATEWAY));
        }
        let to_account_id = destination
            .account_id
            .ok_or(DavError::Code(StatusCode::BAD_GATEWAY))?;
        let is_same_account = to_account_id == from_account_id;
        let to_resources = if is_same_account {
            from_resources.clone()
        } else {
            self.groupware_resources(to_account_id, SyncCollection::FileNode)
                .await?
        };

        let to_resource_name = destination
            .resource
            .ok_or(DavError::Code(StatusCode::BAD_GATEWAY))?;
        if is_same_account {
            if is_same_or_descendant(from_resource_name, to_resource_name) {
                return Ok(HttpResponse::new(StatusCode::BAD_GATEWAY));
            } else if is_same_or_descendant(to_resource_name, from_resource_name) {
                return Err(DavError::Code(StatusCode::FORBIDDEN));
            }
        }
        let other_tree = if is_same_account {
            None
        } else {
            Some(self.file_tree(to_account_id, &to_resources).await?)
        };
        let to_tree = other_tree.as_ref().unwrap_or(&from_tree);
        to_resources.hide_undiscoverable(
            to_tree,
            to_resource_name,
            StatusCode::FORBIDDEN,
            StatusCode::CONFLICT,
        )?;

        let parent = to_resources
            .map_directory_parent(to_resource_name)?
            .map_or(ParentRef::Root, |parent| {
                ParentRef::Node(parent.document_id())
            });
        let overwritten = to_resources.by_path(to_resource_name);
        if let Some(existing) = &overwritten {
            if existing.is_symlink() {
                return Err(DavError::Code(StatusCode::CONFLICT));
            } else if self.headers.overwrite_fail {
                return Ok(HttpResponse::new(StatusCode::PRECONDITION_FAILED));
            }
        }
        let name = file_name_from_uri(destination_uri)?;
        let depth = match (is_move, self.headers.depth) {
            (false, Depth::Zero) => 0,
            (false, Depth::One) => 1,
            _ => usize::MAX,
        };
        if to_resource_name.split('/').count() + from_resources.subtree_height(from_node, depth)
            > MAX_FILE_NODE_DEPTH
        {
            return Err(DavError::Code(StatusCode::FORBIDDEN));
        }

        let changes_parent = !is_same_account || from_node.parent_id() != parent.document_id();
        let removes_source = is_move && !is_same_account;
        let may_take = from_tree.is_owner()
            || (from_resources
                .subtree_of(from_node.document_id(), from_resource_name)
                .all(|node| {
                    from_tree.has_right(node.document_id(), Acl::Read)
                        && (!removes_source || from_tree.may_delete(node.document_id()))
                })
                && (!is_move
                    || (from_tree.has_right(from_node.document_id(), Acl::Modify)
                        && (!changes_parent
                            || removes_source
                            || from_node.parent_id().is_some_and(|parent_id| {
                                from_tree.has_right(parent_id, Acl::RemoveItems)
                            })))));
        let may_place = (is_move && !changes_parent) || to_tree.can_add_to(parent);
        if !may_take
            || !may_place
            || overwritten
                .as_ref()
                .is_some_and(|existing| !to_tree.may_delete_subtree(existing.document_id()))
        {
            return Err(DavError::Code(StatusCode::FORBIDDEN));
        }

        *rooted_locks = self
            .validate_removal(
                if is_move {
                    DavMethod::MOVE
                } else {
                    DavMethod::COPY
                },
                &mut [
                    ResourceState::located(
                        from_account_id,
                        Collection::FileNode,
                        Some(from_node),
                        from_resource_name,
                    ),
                    ResourceState::located(
                        to_account_id,
                        Collection::FileNode,
                        overwritten,
                        to_resource_name,
                    ),
                ],
            )
            .await?;

        FileTransfer {
            request: self,
            tree: other_tree.unwrap_or(from_tree),
            from: FileSource {
                account_id: from_account_id,
                resources: &from_resources,
                node: from_node,
            },
            to: FileTarget {
                account_id: to_account_id,
                resources: &to_resources,
                parent,
                name,
                overwritten,
            },
            depth,
            is_move,
        }
        .commit()
        .await
    }
}

fn is_same_or_descendant(path: &str, ancestor: &str) -> bool {
    path.strip_prefix(ancestor)
        .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
}
