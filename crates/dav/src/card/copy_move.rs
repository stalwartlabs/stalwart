/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{
    DavError, DavMethod,
    common::{
        ContainerOperation,
        container::{ContainerSource, ContainerTarget, ContainerTransfer},
        precondition::{ResourceState, RootedLocks},
    },
    request::DavRequest,
};
use common::{DavResourcePath, GroupwareResources};
use dav_proto::Depth;
use groupware::{
    contact::transfer::CardTransfer,
    transfer::{TransferMode, TransferSource, TransferTarget},
};
use http_proto::HttpResponse;
use hyper::StatusCode;
use std::sync::Arc;
use types::{
    acl::Acl,
    collection::{Collection, SyncCollection},
};

impl<'r> DavRequest<'r> {
    pub(crate) async fn handle_card_copy_move_request(
        &self,
        is_move: bool,
        rooted_locks: &mut RootedLocks<'r>,
    ) -> crate::Result<HttpResponse> {
        let from_resource_ = self.request_uri().await?;
        let from_account_id = from_resource_.account_id;
        let from_resources = self
            .groupware_resources(from_account_id, SyncCollection::AddressBook)
            .await?;
        let from_resource_name = from_resource_
            .resource
            .ok_or(DavError::Code(StatusCode::FORBIDDEN))?;
        let from_resource = from_resources
            .by_path(from_resource_name)
            .ok_or(DavError::Code(StatusCode::NOT_FOUND))?;

        if !self.access_token.is_member(from_account_id)
            && !from_resources.has_access_to_container(
                self.access_token,
                if from_resource.is_container() {
                    from_resource.document_id()
                } else {
                    from_resource
                        .parent_id()
                        .ok_or(DavError::Code(StatusCode::NOT_FOUND))?
                },
                Acl::ReadItems,
            )
        {
            return Err(DavError::Code(StatusCode::FORBIDDEN));
        }

        let destination = self
            .validate_uri_with_status(
                self.headers
                    .destination
                    .ok_or(DavError::Code(StatusCode::BAD_GATEWAY))?,
                StatusCode::BAD_GATEWAY,
            )
            .await?;
        if destination.collection != Collection::AddressBook {
            return Err(DavError::Code(StatusCode::BAD_GATEWAY));
        }
        let to_account_id = destination
            .account_id
            .ok_or(DavError::Code(StatusCode::BAD_GATEWAY))?;
        let to_resources = if to_account_id == from_account_id {
            from_resources.clone()
        } else {
            self.groupware_resources(to_account_id, SyncCollection::AddressBook)
                .await?
        };

        let destination_resource_name = destination
            .resource
            .ok_or(DavError::Code(StatusCode::BAD_GATEWAY))?;
        let to_resource = to_resources.by_path(destination_resource_name);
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
                        Collection::AddressBook,
                        Some(from_resource),
                        from_resource_name,
                    ),
                    ResourceState::located(
                        to_account_id,
                        Collection::AddressBook,
                        to_resource,
                        destination_resource_name,
                    ),
                ],
            )
            .await?;

        if let Some(to_resource) = to_resource {
            if from_account_id == to_account_id && from_resource.path() == to_resource.path() {
                return Err(DavError::Code(StatusCode::BAD_GATEWAY));
            }
            let new_name = destination_resource_name
                .rsplit_once('/')
                .map(|(_, name)| name)
                .unwrap_or(destination_resource_name);

            match (from_resource.is_container(), to_resource.is_container()) {
                (true, true) => {
                    let to = ContainerTarget {
                        account_id: to_account_id,
                        overwritten: Some(to_resource.document_id()),
                        name: new_name,
                        resources: &to_resources,
                    };
                    self.transfer_address_book(
                        &from_resources,
                        from_account_id,
                        from_resource,
                        to,
                        is_move,
                    )
                    .await
                }
                (false, false) => {
                    let to = TransferTarget {
                        account_id: to_account_id,
                        container_id: to_resource
                            .parent_id()
                            .ok_or(DavError::Code(StatusCode::NOT_FOUND))?,
                        name: new_name,
                        overwritten: Some(to_resource.document_id()),
                        resources: &to_resources,
                    };
                    self.transfer_card(&from_resources, from_account_id, from_resource, to, is_move)
                        .await
                }
                _ => Err(DavError::Code(StatusCode::BAD_GATEWAY)),
            }
        } else if let Some((parent_resource, new_name)) =
            to_resources.map_parent(destination_resource_name)
        {
            if let Some(parent_resource) = parent_resource {
                if !parent_resource.is_container() || from_resource.is_container() {
                    return Err(DavError::Code(StatusCode::BAD_GATEWAY));
                }

                let to = TransferTarget {
                    account_id: to_account_id,
                    container_id: parent_resource.document_id(),
                    name: new_name,
                    overwritten: None,
                    resources: &to_resources,
                };
                self.transfer_card(&from_resources, from_account_id, from_resource, to, is_move)
                    .await
            } else {
                if !from_resource.is_container() {
                    return Err(DavError::Code(StatusCode::BAD_GATEWAY));
                }

                let to = ContainerTarget {
                    account_id: to_account_id,
                    overwritten: None,
                    name: new_name,
                    resources: &to_resources,
                };
                self.transfer_address_book(
                    &from_resources,
                    from_account_id,
                    from_resource,
                    to,
                    is_move,
                )
                .await
            }
        } else {
            Err(DavError::Code(StatusCode::CONFLICT))
        }
    }

    async fn transfer_address_book(
        &self,
        from_resources: &Arc<GroupwareResources>,
        from_account_id: u32,
        from_resource: DavResourcePath<'_>,
        to: ContainerTarget<'_>,
        is_move: bool,
    ) -> crate::Result<HttpResponse> {
        let operation = ContainerOperation::from_move(is_move);
        let is_from_owner = self.access_token.is_member(from_account_id);
        if !self.access_token.is_member(to.account_id)
            || (!is_from_owner
                && !from_resources
                    .container_acl(self.access_token, from_resource.document_id())
                    .contains_all(operation.required_acls()))
        {
            return Err(DavError::Code(StatusCode::FORBIDDEN));
        }

        let is_shallow = self.headers.depth == Depth::Zero;
        let item_ids = if is_move || !is_shallow {
            from_resources
                .subtree(from_resource.path())
                .filter(|resource| !resource.is_container())
                .map(|resource| resource.document_id())
                .collect()
        } else {
            Vec::new()
        };
        let transfer = ContainerTransfer {
            server: self.server,
            access_token: self.access_token,
            from: ContainerSource {
                account_id: from_account_id,
                document_id: from_resource.document_id(),
                item_ids,
                vanished_path: from_resources.format_collection(from_resource.path()),
                resources: from_resources,
            },
            to,
            is_move,
        };
        if is_shallow && is_move && to.overwritten.is_none() && transfer.is_cross_account() {
            return Err(DavError::Code(StatusCode::BAD_GATEWAY));
        }
        transfer.commit_address_book().await
    }

    async fn transfer_card(
        &self,
        from_resources: &GroupwareResources,
        from_account_id: u32,
        from_resource: DavResourcePath<'_>,
        to: TransferTarget<'_>,
        is_move: bool,
    ) -> crate::Result<HttpResponse> {
        let from = TransferSource {
            account_id: from_account_id,
            document_id: from_resource.document_id(),
            container_id: from_resource
                .parent_id()
                .ok_or(DavError::Code(StatusCode::NOT_FOUND))?,
        };
        let is_overwrite = to.overwritten.is_some();

        let may_take = self.access_token.is_member(from.account_id)
            || from_resources.has_access_to_container(
                self.access_token,
                from.container_id,
                if is_move {
                    Acl::RemoveItems
                } else {
                    Acl::ReadItems
                },
            );
        let may_add = self.access_token.is_member(to.account_id) || {
            let grants = to
                .resources
                .container_acl(self.access_token, to.container_id);
            grants.contains(Acl::AddItems) && (!is_overwrite || grants.contains(Acl::RemoveItems))
        };
        if !may_take || !may_add {
            return Err(DavError::Code(StatusCode::FORBIDDEN));
        }

        CardTransfer::new(
            self.server,
            self.access_token,
            from,
            to,
            if is_move {
                TransferMode::Move {
                    vanished_path: from_resources.format_item(from_resource.path()),
                }
            } else {
                TransferMode::Copy
            },
        )
        .commit()
        .await?;

        Ok(HttpResponse::new(if is_overwrite {
            StatusCode::NO_CONTENT
        } else {
            StatusCode::CREATED
        }))
    }
}
