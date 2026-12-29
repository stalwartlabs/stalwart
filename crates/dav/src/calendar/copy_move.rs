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
use common::{DavResourcePath, GroupwareResources, Server, auth::AccessToken};
use dav_proto::Depth;
use groupware::{
    calendar::{
        attendee_view::AttendeeView,
        event::transfer::EventTransfer,
        identity::{CalendarAddresses, ParticipantIdentityAddresses},
        privacy::{CachedEventPrivacy, EventPrivacy, EventViewer},
        rights::{EventAcl, StoredEventOwnership},
    },
    transfer::{TransferMode, TransferSource, TransferTarget},
};
use http_proto::HttpResponse;
use hyper::StatusCode;
use std::sync::Arc;
use trc::AddContext;
use types::{
    acl::Acl,
    collection::{Collection, SyncCollection},
};

impl<'r> DavRequest<'r> {
    pub(crate) async fn handle_calendar_copy_move_request(
        &self,
        is_move: bool,
        rooted_locks: &mut RootedLocks<'r>,
    ) -> crate::Result<HttpResponse> {
        let from_resource_ = self.request_uri().await?;
        let from_account_id = from_resource_.account_id;
        let from_resources = self
            .groupware_resources(from_account_id, SyncCollection::Calendar)
            .await?;
        let from_resource_name = from_resource_
            .resource
            .ok_or(DavError::Code(StatusCode::FORBIDDEN))?;
        let from_resource = from_resources
            .by_path(from_resource_name)
            .ok_or(DavError::Code(StatusCode::NOT_FOUND))?;

        let is_from_owner = self.access_token.is_member(from_account_id);
        if !from_resource.is_container() {
            EventViewer::new(is_from_owner)
                .assert_access(from_resource.resource.event_privacy())?;
        }
        if !is_from_owner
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
        if destination.collection != Collection::Calendar {
            return Err(DavError::Code(StatusCode::BAD_GATEWAY));
        }
        let to_account_id = destination
            .account_id
            .ok_or(DavError::Code(StatusCode::BAD_GATEWAY))?;
        let is_to_owner = self.access_token.is_member(to_account_id);
        if !from_resource.is_container()
            && !is_to_owner
            && !from_resource
                .resource
                .event_privacy()
                .is_some_and(EventPrivacy::is_public)
        {
            return Err(DavError::Code(StatusCode::FORBIDDEN));
        }
        let to_resources = if to_account_id == from_account_id {
            from_resources.clone()
        } else {
            self.groupware_resources(to_account_id, SyncCollection::Calendar)
                .await?
        };

        let destination_resource_name = destination
            .resource
            .ok_or(DavError::Code(StatusCode::BAD_GATEWAY))?;
        let to_resource = to_resources.by_path(destination_resource_name);
        let visible_to_resource = to_resource.filter(|resource| {
            is_to_owner
                || resource
                    .resource
                    .event_privacy()
                    .is_none_or(|privacy| privacy != EventPrivacy::Secret)
        });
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
                        Collection::Calendar,
                        Some(from_resource),
                        from_resource_name,
                    ),
                    ResourceState::located(
                        to_account_id,
                        Collection::Calendar,
                        visible_to_resource,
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
                    self.transfer_calendar(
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
                    self.transfer_event(
                        &from_resources,
                        from_account_id,
                        from_resource,
                        to,
                        is_move,
                    )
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
                self.transfer_event(&from_resources, from_account_id, from_resource, to, is_move)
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
                self.transfer_calendar(&from_resources, from_account_id, from_resource, to, is_move)
                    .await
            }
        } else {
            Err(DavError::Code(StatusCode::CONFLICT))
        }
    }

    async fn transfer_calendar(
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
            || (is_move
                && AttendeeView::removable_calendars(
                    EventViewer::new(is_from_owner),
                    from_resources,
                    self.access_token,
                    [from_resource.document_id()],
                )
                .is_empty())
        {
            return Err(DavError::Code(StatusCode::FORBIDDEN));
        }

        let is_shallow = self.headers.depth == Depth::Zero;
        let item_ids = if is_move || !is_shallow {
            operation.event_ids(
                from_resources,
                from_resource.path(),
                EventViewer::new(is_from_owner),
            )?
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
        transfer.commit_calendar().await
    }

    async fn transfer_event(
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

        let mut own_events = OwnEventAccess::new(self.server, self.access_token);
        let may_take = self.access_token.is_member(from.account_id)
            || from_resources.has_access_to_container(
                self.access_token,
                from.container_id,
                if is_move {
                    Acl::RemoveItems
                } else {
                    Acl::ReadItems
                },
            )
            || (is_move
                && own_events
                    .may_manage(
                        from_resources,
                        from.container_id,
                        from.account_id,
                        from.document_id,
                    )
                    .await?);
        let may_add = may_take
            && (self.access_token.is_member(to.account_id)
                || {
                    let grants = to
                        .resources
                        .container_acl(self.access_token, to.container_id);
                    grants.contains(Acl::AddItems)
                        && (!is_overwrite || grants.contains(Acl::RemoveItems))
                }
                || (match to.overwritten {
                    Some(document_id) => {
                        own_events
                            .may_manage(to.resources, to.container_id, to.account_id, document_id)
                            .await?
                    }
                    None => true,
                } && own_events
                    .may_manage(
                        to.resources,
                        to.container_id,
                        from.account_id,
                        from.document_id,
                    )
                    .await?));
        if !may_add {
            return Err(DavError::Code(StatusCode::FORBIDDEN));
        }
        if let Some(document_id) = to.overwritten {
            EventViewer::of(self.access_token, to.account_id).assert_access(
                to.resources
                    .item_by_id(document_id)
                    .and_then(|event| event.event_privacy()),
            )?;
        }

        let calendar_ids = from_resource
            .resource
            .child_names()
            .iter()
            .map(|name| name.parent_id);
        if is_move
            && from.account_id != to.account_id
            && AttendeeView::is_widened_by_refiling(
                from_resource.resource.event_flags().unwrap_or_default(),
                EventViewer::of(self.access_token, from.account_id),
                from_resources,
                self.access_token,
                calendar_ids.clone(),
                calendar_ids.filter(|calendar_id| *calendar_id != from.container_id),
            )
        {
            return Err(DavError::Code(StatusCode::FORBIDDEN));
        }

        let schedule_tag = EventTransfer::new(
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
        .if_schedule_tag(self.headers.if_schedule_tag)
        .commit()
        .await?;

        Ok(HttpResponse::new(if is_overwrite {
            StatusCode::NO_CONTENT
        } else {
            StatusCode::CREATED
        })
        .with_schedule_tag_opt(schedule_tag))
    }
}

struct OwnEventAccess<'x> {
    server: &'x Server,
    access_token: &'x AccessToken,
    identities: Option<CalendarAddresses>,
}

impl<'x> OwnEventAccess<'x> {
    fn new(server: &'x Server, access_token: &'x AccessToken) -> Self {
        OwnEventAccess {
            server,
            access_token,
            identities: None,
        }
    }

    async fn may_manage(
        &mut self,
        resources: &GroupwareResources,
        calendar_id: u32,
        account_id: u32,
        document_id: u32,
    ) -> crate::Result<bool> {
        if !EventAcl::for_calendar(resources, self.access_token, calendar_id).may_manage_own_items()
        {
            return Ok(false);
        }
        let identities = match self.identities.as_ref() {
            Some(identities) => identities,
            None => self.identities.get_or_insert(
                self.server
                    .account_identity_addresses(self.access_token.account_id())
                    .await
                    .caused_by(trc::location!())?,
            ),
        };

        Ok(self
            .server
            .stored_event_ownership(account_id, document_id, identities)
            .await
            .caused_by(trc::location!())?
            .may_write_own())
    }
}
