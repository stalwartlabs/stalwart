/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::assert_is_unique_uid;
use crate::{
    DavError, DavErrorCondition, DavMethod,
    common::{
        ContainerOperation, assert_parent_limit,
        dead::{
            ContainerRequest, ContainerWrites, DeadContainers, check_growth, container_kinds,
            copy_growth, read_container,
        },
        lock::{LockRequestHandler, ResourceState},
        uri::DavUriResource,
    },
    file::DavFileResource,
};
use common::{
    DavName, GroupwareResources, Server,
    auth::AccessToken,
    storage::{
        batch::MAX_BATCH_DOCUMENTS, create_lock::CreateLock, index::PresenceFlags,
        metadata::StoredEntry,
    },
};
use dav_proto::{Depth, RequestHeaders, schema::response::CardCondition};
use groupware::{
    DestroyArchive, Disposal,
    cache::GroupwareCache,
    contact::{
        AddressBook, AddressBookPreferences, ArchivedContactCard, ContactCard, ContactCardContent,
    },
};
use http_proto::HttpResponse;
use hyper::StatusCode;
use registry::schema::enums::StorageQuota;
use store::write::{BatchBuilder, PendingId};
use store::{
    ValueKey,
    write::{Archive, ArchiveBytes},
};
use trc::AddContext;
use types::{
    acl::Acl,
    collection::{Collection, SyncCollection, VanishedCollection},
    field::{ContactField, PrincipalField},
    metadata::MetadataKinds,
};

pub(crate) trait CardCopyMoveRequestHandler: Sync + Send {
    fn handle_card_copy_move_request(
        &self,
        access_token: &AccessToken,
        headers: &RequestHeaders<'_>,
        is_move: bool,
    ) -> impl Future<Output = crate::Result<HttpResponse>> + Send;
}

impl CardCopyMoveRequestHandler for Server {
    async fn handle_card_copy_move_request(
        &self,
        access_token: &AccessToken,
        headers: &RequestHeaders<'_>,
        is_move: bool,
    ) -> crate::Result<HttpResponse> {
        // Validate source
        let from_resource_ = self
            .validate_uri(access_token, headers.uri)
            .await?
            .into_owned_uri()?;
        let from_account_id = from_resource_.account_id;
        let from_resources = self
            .fetch_groupware_resources(
                access_token.account_id(),
                from_account_id,
                SyncCollection::AddressBook,
            )
            .await
            .caused_by(trc::location!())?;
        let from_resource_name = from_resource_
            .resource
            .ok_or(DavError::Code(StatusCode::FORBIDDEN))?;
        let from_resource = from_resources
            .by_path(from_resource_name)
            .ok_or(DavError::Code(StatusCode::NOT_FOUND))?;

        // Validate ACL
        if !access_token.is_member(from_account_id)
            && !from_resources.has_access_to_container(
                access_token,
                if from_resource.is_container() {
                    from_resource.document_id()
                } else {
                    from_resource.parent_id().unwrap()
                },
                Acl::ReadItems,
            )
        {
            return Err(DavError::Code(StatusCode::FORBIDDEN));
        }

        // Validate destination
        let destination = self
            .validate_uri_with_status(
                access_token,
                headers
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
            self.fetch_groupware_resources(
                access_token.account_id(),
                to_account_id,
                SyncCollection::AddressBook,
            )
            .await
            .caused_by(trc::location!())?
        };

        // Validate headers
        let destination_resource_name = destination
            .resource
            .ok_or(DavError::Code(StatusCode::BAD_GATEWAY))?;
        let to_resource = to_resources.by_path(destination_resource_name);
        self.validate_headers(
            access_token,
            headers,
            vec![
                ResourceState {
                    account_id: from_account_id,
                    collection: if from_resource.is_container() {
                        Collection::AddressBook
                    } else {
                        Collection::ContactCard
                    },
                    document_id: Some(from_resource.document_id()),
                    path: from_resource_name,
                    ..Default::default()
                },
                ResourceState {
                    account_id: to_account_id,
                    collection: to_resource
                        .map(|r| {
                            if r.is_container() {
                                Collection::AddressBook
                            } else {
                                Collection::ContactCard
                            }
                        })
                        .unwrap_or(Collection::AddressBook),
                    document_id: Some(to_resource.map(|r| r.document_id()).unwrap_or(u32::MAX)),
                    path: destination_resource_name,
                    ..Default::default()
                },
            ],
            Default::default(),
            if is_move {
                DavMethod::MOVE
            } else {
                DavMethod::COPY
            },
        )
        .await?;

        // Map destination
        if let Some(to_resource) = to_resource {
            if from_resource.path() == to_resource.path() {
                // Same resource
                return Err(DavError::Code(StatusCode::BAD_GATEWAY));
            }
            let new_name = destination_resource_name
                .rsplit_once('/')
                .map(|(_, name)| name)
                .unwrap_or(destination_resource_name);

            match (from_resource.is_container(), to_resource.is_container()) {
                (true, true) => {
                    let from_children_ids = from_resources
                        .subtree(from_resource_name)
                        .filter(|r| !r.is_container())
                        .map(|r| r.document_id())
                        .collect::<Vec<_>>();
                    let to_children = to_resources
                        .subtree(destination_resource_name)
                        .filter(|r| !r.is_container())
                        .map(|r| (r.document_id(), r.resource.metadata_kinds()))
                        .collect::<Vec<_>>();

                    // Validate ACLs
                    if !access_token.is_member(to_account_id)
                        || (!access_token.is_member(from_account_id)
                            && !from_resources
                                .container_acl(access_token, from_resource.document_id())
                                .contains_all(
                                    ContainerOperation::from_move(is_move).required_acls(),
                                ))
                    {
                        return Err(DavError::Code(StatusCode::FORBIDDEN));
                    }

                    // Overwrite container
                    copy_container(
                        self,
                        access_token,
                        &from_resources,
                        &to_resources,
                        from_account_id,
                        from_resource.document_id(),
                        from_children_ids,
                        from_resources.format_collection(from_resource_name),
                        to_account_id,
                        to_resource.document_id().into(),
                        to_children,
                        new_name,
                        is_move,
                    )
                    .await
                }
                (false, false) => {
                    // Overwrite card
                    let from_addressbook_id = from_resource.parent_id().unwrap();
                    let to_addressbook_id = to_resource.parent_id().unwrap();

                    // Validate ACL
                    if (!access_token.is_member(from_account_id)
                        && !from_resources.has_access_to_container(
                            access_token,
                            from_addressbook_id,
                            if is_move {
                                Acl::RemoveItems
                            } else {
                                Acl::ReadItems
                            },
                        ))
                        || (!access_token.is_member(to_account_id)
                            && !to_resources
                                .container_acl(access_token, to_addressbook_id)
                                .contains_all([Acl::AddItems, Acl::RemoveItems].into_iter()))
                    {
                        return Err(DavError::Code(StatusCode::FORBIDDEN));
                    }

                    if is_move {
                        move_card(
                            self,
                            access_token,
                            &to_resources,
                            from_account_id,
                            from_resource.document_id(),
                            from_addressbook_id,
                            from_resources.format_item(from_resource_name),
                            to_account_id,
                            to_resource.document_id().into(),
                            to_addressbook_id,
                            new_name,
                        )
                        .await
                    } else {
                        copy_card(
                            self,
                            access_token,
                            &to_resources,
                            from_account_id,
                            from_resource.document_id(),
                            to_account_id,
                            to_resource.document_id().into(),
                            to_addressbook_id,
                            new_name,
                        )
                        .await
                    }
                }
                _ => Err(DavError::Code(StatusCode::BAD_GATEWAY)),
            }
        } else if let Some((parent_resource, new_name)) =
            to_resources.map_parent(destination_resource_name)
        {
            if let Some(parent_resource) = parent_resource {
                // Creating items under a card is not allowed
                // Copying/moving containers under a container is not allowed
                if !parent_resource.is_container() || from_resource.is_container() {
                    return Err(DavError::Code(StatusCode::BAD_GATEWAY));
                }

                // Validate ACL
                let from_addressbook_id = from_resource.parent_id().unwrap();
                let to_addressbook_id = parent_resource.document_id();
                if (!access_token.is_member(from_account_id)
                    && !from_resources.has_access_to_container(
                        access_token,
                        from_addressbook_id,
                        if is_move {
                            Acl::RemoveItems
                        } else {
                            Acl::ReadItems
                        },
                    ))
                    || (!access_token.is_member(to_account_id)
                        && !to_resources.has_access_to_container(
                            access_token,
                            to_addressbook_id,
                            Acl::AddItems,
                        ))
                {
                    return Err(DavError::Code(StatusCode::FORBIDDEN));
                }

                // Copy/move card
                if is_move {
                    if from_account_id != to_account_id
                        || parent_resource.document_id() != from_addressbook_id
                    {
                        move_card(
                            self,
                            access_token,
                            &to_resources,
                            from_account_id,
                            from_resource.document_id(),
                            from_addressbook_id,
                            from_resources.format_item(from_resource_name),
                            to_account_id,
                            None,
                            to_addressbook_id,
                            new_name,
                        )
                        .await
                    } else {
                        rename_card(
                            self,
                            access_token,
                            from_account_id,
                            from_resource.document_id(),
                            from_addressbook_id,
                            new_name,
                            from_resources.format_item(from_resource_name),
                        )
                        .await
                    }
                } else {
                    copy_card(
                        self,
                        access_token,
                        &to_resources,
                        from_account_id,
                        from_resource.document_id(),
                        to_account_id,
                        None,
                        to_addressbook_id,
                        new_name,
                    )
                    .await
                }
            } else {
                // Copying/moving cards to the root is not allowed
                if !from_resource.is_container() {
                    return Err(DavError::Code(StatusCode::BAD_GATEWAY));
                }

                // Shared users cannot create containers
                if !access_token.is_member(to_account_id) {
                    return Err(DavError::Code(StatusCode::FORBIDDEN));
                }

                // Validate ACLs
                if !access_token.is_member(from_account_id)
                    && !from_resources
                        .container_acl(access_token, from_resource.document_id())
                        .contains_all(ContainerOperation::from_move(is_move).required_acls())
                {
                    return Err(DavError::Code(StatusCode::FORBIDDEN));
                }

                // Copy/move container
                let from_children_ids = from_resources
                    .subtree(from_resource_name)
                    .filter(|r| !r.is_container())
                    .map(|r| r.document_id())
                    .collect::<Vec<_>>();
                if is_move {
                    if from_account_id != to_account_id {
                        copy_container(
                            self,
                            access_token,
                            &from_resources,
                            &to_resources,
                            from_account_id,
                            from_resource.document_id(),
                            if headers.depth != Depth::Zero {
                                from_children_ids
                            } else {
                                return Err(DavError::Code(StatusCode::BAD_GATEWAY));
                            },
                            from_resources.format_collection(from_resource_name),
                            to_account_id,
                            None,
                            vec![],
                            new_name,
                            true,
                        )
                        .await
                    } else {
                        rename_container(
                            self,
                            access_token,
                            from_account_id,
                            from_resource.document_id(),
                            new_name,
                            from_resources.format_collection(from_resource_name),
                        )
                        .await
                    }
                } else {
                    copy_container(
                        self,
                        access_token,
                        &from_resources,
                        &to_resources,
                        from_account_id,
                        from_resource.document_id(),
                        if headers.depth != Depth::Zero {
                            from_children_ids
                        } else {
                            vec![]
                        },
                        from_resources.format_collection(from_resource_name),
                        to_account_id,
                        None,
                        vec![],
                        new_name,
                        false,
                    )
                    .await
                }
            }
        } else {
            Err(DavError::Code(StatusCode::CONFLICT))
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn copy_card(
    server: &Server,
    access_token: &AccessToken,
    to_resources: &GroupwareResources,
    from_account_id: u32,
    from_document_id: u32,
    to_account_id: u32,
    to_document_id: Option<u32>,
    to_addressbook_id: u32,
    new_name: &str,
) -> crate::Result<HttpResponse> {
    // Fetch card
    let card_ = server
        .store()
        .get_value::<Archive<ArchiveBytes>>(ValueKey::archive(
            from_account_id,
            Collection::ContactCard,
            from_document_id,
        ))
        .await
        .caused_by(trc::location!())?
        .ok_or(DavError::Code(StatusCode::NOT_FOUND))?;
    let card = card_
        .to_unarchived::<ContactCard>()
        .caused_by(trc::location!())?;
    let uid = Some(card.inner.uid.as_str()).filter(|uid| !uid.is_empty());
    let locks = server
        .acquire_create_locks(
            uid.map(|uid| CreateLock::uid(to_account_id, Collection::ContactCard, uid))
                .into_iter()
                .collect(),
        )
        .await?;
    let result = copy_card_locked(
        server,
        access_token,
        to_resources,
        card,
        uid,
        from_account_id,
        from_document_id,
        to_account_id,
        to_document_id,
        to_addressbook_id,
        new_name,
    )
    .await;
    server.release_create_locks(locks).await;
    result
}

#[allow(clippy::too_many_arguments)]
async fn copy_card_locked(
    server: &Server,
    access_token: &AccessToken,
    to_resources: &GroupwareResources,
    card: Archive<&ArchivedContactCard>,
    uid: Option<&str>,
    from_account_id: u32,
    from_document_id: u32,
    to_account_id: u32,
    to_document_id: Option<u32>,
    to_addressbook_id: u32,
    new_name: &str,
) -> crate::Result<HttpResponse> {
    let mut batch = BatchBuilder::new();

    // Validate UID
    if uid.is_some() {
        let current = server
            .fetch_locked_groupware_resources(
                access_token.account_id(),
                to_account_id,
                SyncCollection::AddressBook,
            )
            .await
            .caused_by(trc::location!())?;
        assert_is_unique_uid(&current, to_addressbook_id, uid)?;
    }
    if from_account_id == to_account_id
        && card
            .inner
            .names
            .iter()
            .any(|name| name.parent_id == to_addressbook_id)
    {
        return Err(DavError::Condition(DavErrorCondition::new(
            StatusCode::FORBIDDEN,
            CardCondition::NoUidConflict(
                to_resources
                    .format_resource_path_by_parent(from_document_id, to_addressbook_id)
                    .unwrap_or_default()
                    .into(),
            ),
        )));
    }

    if from_account_id == to_account_id {
        let mut new_card = card
            .deserialize::<ContactCard>()
            .caused_by(trc::location!())?;
        new_card.names.push(DavName {
            name: new_name.to_string(),
            parent_id: to_addressbook_id,
        });
        assert_parent_limit(
            card.inner.names.len(),
            new_card.names.len(),
            server.core.groupware.max_address_books_per_card,
        )?;
        new_card
            .update_meta(
                access_token.changed_by(),
                card,
                from_account_id,
                from_document_id,
                None,
                &mut batch,
            )
            .caused_by(trc::location!())?;
    } else {
        let mut new_card = card
            .deserialize::<ContactCard>()
            .caused_by(trc::location!())?;
        new_card.names = vec![DavName {
            name: new_name.to_string(),
            parent_id: to_addressbook_id,
        }];
        let container = read_container(
            server,
            from_account_id,
            Collection::ContactCard,
            from_document_id,
            new_card.metadata_kinds(),
        )
        .await
        .caused_by(trc::location!())?;
        check_growth(
            server,
            to_account_id,
            container
                .as_ref()
                .map_or(0, |container| copy_growth(container, None)),
        )
        .await
        .caused_by(trc::location!())?;
        new_card.set_metadata_kinds(container_kinds(container.as_ref()));
        let content_ = server
            .store()
            .get_value::<Archive<ArchiveBytes>>(ValueKey::property(
                from_account_id,
                Collection::ContactCard,
                from_document_id,
                ContactField::Content,
            ))
            .await
            .caused_by(trc::location!())?
            .ok_or(DavError::Code(StatusCode::NOT_FOUND))?;
        let new_content = content_
            .deserialize::<ContactCardContent>()
            .caused_by(trc::location!())?;

        if to_document_id.is_none() {
            server.assert_object_quota(
                &*server.account(to_account_id).await?,
                StorageQuota::MaxContactCards,
                1,
                || to_resources.resources.count(false),
            )?;
        }

        let to_document_id = batch.reserve_document_id(to_account_id, Collection::ContactCard);
        if let Some(container) = &container {
            let mut copies = ContainerWrites::new(to_account_id, Collection::ContactCard);
            copies
                .copy(server, container, to_document_id, None, &mut batch)
                .await
                .caused_by(trc::location!())?;
        }
        new_card
            .insert(
                new_content,
                server.core.groupware.vcard_version,
                access_token.changed_by(),
                to_account_id,
                to_document_id,
                None,
                &mut batch,
            )
            .caused_by(trc::location!())?;
    }

    let response = if let Some(to_document_id) = to_document_id {
        // Overwrite card on destination
        let card_ = server
            .store()
            .get_value::<Archive<ArchiveBytes>>(ValueKey::archive(
                to_account_id,
                Collection::ContactCard,
                to_document_id,
            ))
            .await
            .caused_by(trc::location!())?;
        if let Some(card_) = card_ {
            let card = card_
                .to_unarchived::<ContactCard>()
                .caused_by(trc::location!())?;

            DestroyArchive(card)
                .delete(
                    server,
                    access_token.changed_by(),
                    to_account_id,
                    to_document_id,
                    to_addressbook_id,
                    None,
                    &mut batch,
                )
                .await
                .caused_by(trc::location!())?;
        }

        Ok(HttpResponse::new(StatusCode::NO_CONTENT))
    } else {
        Ok(HttpResponse::new(StatusCode::CREATED))
    };

    server
        .commit_batch(batch)
        .await
        .caused_by(trc::location!())?;

    response
}

#[allow(clippy::too_many_arguments)]
async fn move_card(
    server: &Server,
    access_token: &AccessToken,
    to_resources: &GroupwareResources,
    from_account_id: u32,
    from_document_id: u32,
    from_addressbook_id: u32,
    from_resource_path: String,
    to_account_id: u32,
    to_document_id: Option<u32>,
    to_addressbook_id: u32,
    new_name: &str,
) -> crate::Result<HttpResponse> {
    // Fetch card
    let card_ = server
        .store()
        .get_value::<Archive<ArchiveBytes>>(ValueKey::archive(
            from_account_id,
            Collection::ContactCard,
            from_document_id,
        ))
        .await
        .caused_by(trc::location!())?
        .ok_or(DavError::Code(StatusCode::NOT_FOUND))?;
    let card = card_
        .to_unarchived::<ContactCard>()
        .caused_by(trc::location!())?;

    // Validate UID
    let uid = Some(card.inner.uid.as_str()).filter(|uid| {
        !uid.is_empty()
            && (from_account_id != to_account_id
                || from_addressbook_id != to_addressbook_id
                || to_document_id.is_none())
    });
    let locks = server
        .acquire_create_locks(
            uid.map(|uid| CreateLock::uid(to_account_id, Collection::ContactCard, uid))
                .into_iter()
                .collect(),
        )
        .await?;
    let result = move_card_locked(
        server,
        access_token,
        to_resources,
        card,
        uid,
        from_account_id,
        from_document_id,
        from_addressbook_id,
        from_resource_path,
        to_account_id,
        to_document_id,
        to_addressbook_id,
        new_name,
    )
    .await;
    server.release_create_locks(locks).await;
    result
}

#[allow(clippy::too_many_arguments)]
async fn move_card_locked(
    server: &Server,
    access_token: &AccessToken,
    to_resources: &GroupwareResources,
    card: Archive<&ArchivedContactCard>,
    uid: Option<&str>,
    from_account_id: u32,
    from_document_id: u32,
    from_addressbook_id: u32,
    from_resource_path: String,
    to_account_id: u32,
    to_document_id: Option<u32>,
    to_addressbook_id: u32,
    new_name: &str,
) -> crate::Result<HttpResponse> {
    if uid.is_some() {
        let current = server
            .fetch_locked_groupware_resources(
                access_token.account_id(),
                to_account_id,
                SyncCollection::AddressBook,
            )
            .await
            .caused_by(trc::location!())?;
        assert_is_unique_uid(&current, to_addressbook_id, uid)?;
    }

    let mut batch = BatchBuilder::new();
    if from_account_id == to_account_id {
        let mut name_idx = None;
        for (idx, name) in card.inner.names.iter().enumerate() {
            if name.parent_id == from_addressbook_id {
                name_idx = Some(idx);
                break;
            }
        }

        let name_idx = if let Some(name_idx) = name_idx {
            name_idx
        } else {
            return Err(DavError::Code(StatusCode::NOT_FOUND));
        };

        let mut new_card = card
            .deserialize::<ContactCard>()
            .caused_by(trc::location!())?;
        new_card.names.swap_remove(name_idx);
        new_card.names.push(DavName {
            name: new_name.to_string(),
            parent_id: to_addressbook_id,
        });
        new_card
            .update_meta(
                access_token.changed_by(),
                card.clone(),
                from_account_id,
                from_document_id,
                None,
                &mut batch,
            )
            .caused_by(trc::location!())?;
        batch.log_vanished_item(VanishedCollection::AddressBook, from_resource_path);
    } else {
        let mut new_card = card
            .deserialize::<ContactCard>()
            .caused_by(trc::location!())?;
        new_card.names = vec![DavName {
            name: new_name.to_string(),
            parent_id: to_addressbook_id,
        }];
        let container = read_container(
            server,
            from_account_id,
            Collection::ContactCard,
            from_document_id,
            new_card.metadata_kinds(),
        )
        .await
        .caused_by(trc::location!())?;
        check_growth(
            server,
            to_account_id,
            container
                .as_ref()
                .map_or(0, |container| copy_growth(container, None)),
        )
        .await
        .caused_by(trc::location!())?;
        new_card.set_metadata_kinds(container_kinds(container.as_ref()));

        let source_cleanup = server
            .container_cleanup_from(
                access_token.changed_by(),
                from_account_id,
                Collection::ContactCard,
                container
                    .as_ref()
                    .map(|container| StoredEntry::from_container(from_document_id, container)),
            )
            .await
            .caused_by(trc::location!())?;
        DestroyArchive(card)
            .delete_with_cleanup(
                server,
                access_token.changed_by(),
                from_account_id,
                from_document_id,
                from_addressbook_id,
                None,
                from_resource_path.into(),
                &source_cleanup,
                Disposal::Discard,
                &mut batch,
            )
            .await
            .caused_by(trc::location!())?;

        let content_ = server
            .store()
            .get_value::<Archive<ArchiveBytes>>(ValueKey::property(
                from_account_id,
                Collection::ContactCard,
                from_document_id,
                ContactField::Content,
            ))
            .await
            .caused_by(trc::location!())?
            .ok_or(DavError::Code(StatusCode::NOT_FOUND))?;
        let new_content = content_
            .deserialize::<ContactCardContent>()
            .caused_by(trc::location!())?;

        let to_account = server.account(to_account_id).await?;
        if to_document_id.is_none()
            && server
                .object_quota_limit(&to_account, StorageQuota::MaxContactCards)
                .is_some()
        {
            server.assert_object_quota(&to_account, StorageQuota::MaxContactCards, 1, || {
                to_resources.resources.count(false)
            })?;
        }

        let to_document_id = batch.reserve_document_id(to_account_id, Collection::ContactCard);
        if let Some(container) = &container {
            let mut copies = ContainerWrites::new(to_account_id, Collection::ContactCard);
            copies
                .copy(server, container, to_document_id, None, &mut batch)
                .await
                .caused_by(trc::location!())?;
        }
        new_card
            .insert(
                new_content,
                server.core.groupware.vcard_version,
                access_token.changed_by(),
                to_account_id,
                to_document_id,
                None,
                &mut batch,
            )
            .caused_by(trc::location!())?;
    }

    let response = if let Some(to_document_id) = to_document_id {
        // Overwrite card on destination
        let card_ = server
            .store()
            .get_value::<Archive<ArchiveBytes>>(ValueKey::archive(
                to_account_id,
                Collection::ContactCard,
                to_document_id,
            ))
            .await
            .caused_by(trc::location!())?;
        if let Some(card_) = card_ {
            let card = card_
                .to_unarchived::<ContactCard>()
                .caused_by(trc::location!())?;

            DestroyArchive(card)
                .delete(
                    server,
                    access_token.changed_by(),
                    to_account_id,
                    to_document_id,
                    to_addressbook_id,
                    None,
                    &mut batch,
                )
                .await
                .caused_by(trc::location!())?;
        }

        Ok(HttpResponse::new(StatusCode::NO_CONTENT))
    } else {
        Ok(HttpResponse::new(StatusCode::CREATED))
    };

    server
        .commit_batch(batch)
        .await
        .caused_by(trc::location!())?;

    response
}

#[allow(clippy::too_many_arguments)]
async fn rename_card(
    server: &Server,
    access_token: &AccessToken,
    account_id: u32,
    document_id: u32,
    addressbook_id: u32,
    new_name: &str,
    from_resource_path: String,
) -> crate::Result<HttpResponse> {
    // Fetch card
    let card_ = server
        .store()
        .get_value::<Archive<ArchiveBytes>>(ValueKey::archive(
            account_id,
            Collection::ContactCard,
            document_id,
        ))
        .await
        .caused_by(trc::location!())?
        .ok_or(DavError::Code(StatusCode::NOT_FOUND))?;
    let card = card_
        .to_unarchived::<ContactCard>()
        .caused_by(trc::location!())?;

    let name_idx = card
        .inner
        .names
        .iter()
        .position(|n| n.parent_id == addressbook_id)
        .ok_or(DavError::Code(StatusCode::NOT_FOUND))?;
    let mut new_card = card
        .deserialize::<ContactCard>()
        .caused_by(trc::location!())?;
    new_card.names[name_idx].name = new_name.to_string();

    let mut batch = BatchBuilder::new();
    new_card
        .update_meta(
            access_token.changed_by(),
            card,
            account_id,
            document_id,
            None,
            &mut batch,
        )
        .caused_by(trc::location!())?;
    batch.log_vanished_item(VanishedCollection::AddressBook, from_resource_path);
    server
        .commit_batch(batch)
        .await
        .caused_by(trc::location!())?;

    Ok(HttpResponse::new(StatusCode::CREATED))
}

#[allow(clippy::too_many_arguments)]
async fn copy_container(
    server: &Server,
    access_token: &AccessToken,
    from_resources: &GroupwareResources,
    to_resources: &GroupwareResources,
    from_account_id: u32,
    from_document_id: u32,
    from_children_ids: Vec<u32>,
    from_resource_path: String,
    to_account_id: u32,
    to_document_id: Option<u32>,
    to_children: Vec<(u32, MetadataKinds)>,
    new_name: &str,
    remove_source: bool,
) -> crate::Result<HttpResponse> {
    // Fetch book
    let book_ = server
        .store()
        .get_value::<Archive<ArchiveBytes>>(ValueKey::archive(
            from_account_id,
            Collection::AddressBook,
            from_document_id,
        ))
        .await
        .caused_by(trc::location!())?
        .ok_or(DavError::Code(StatusCode::NOT_FOUND))?;
    let old_book = book_
        .to_unarchived::<AddressBook>()
        .caused_by(trc::location!())?;
    let mut book = old_book
        .deserialize::<AddressBook>()
        .caused_by(trc::location!())?;
    let book_container = read_container(
        server,
        from_account_id,
        Collection::AddressBook,
        from_document_id,
        old_book.inner.metadata_kinds(),
    )
    .await
    .caused_by(trc::location!())?;
    book.set_metadata_kinds(container_kinds(book_container.as_ref()));
    let card_containers = if from_account_id != to_account_id {
        let mut request = ContainerRequest::default();
        for &document_id in &from_children_ids {
            if from_resources
                .item_by_id(document_id)
                .is_some_and(|item| !item.metadata_kinds().is_empty())
            {
                request.insert(from_account_id, Collection::ContactCard, document_id);
            }
        }
        request.load(server).await.caused_by(trc::location!())?
    } else {
        DeadContainers::default()
    };
    let mut card_copies = ContainerWrites::new(to_account_id, Collection::ContactCard);
    let source_cleanup = server
        .container_cleanup_from(
            access_token.changed_by(),
            from_account_id,
            Collection::ContactCard,
            card_containers
                .stored_entries(from_account_id, Collection::ContactCard)
                .filter(|_| remove_source),
        )
        .await
        .caused_by(trc::location!())?;
    check_growth(
        server,
        to_account_id,
        book_container
            .as_ref()
            .map_or(0, |container| copy_growth(container, None))
            + card_containers.stored_len(),
    )
    .await
    .caused_by(trc::location!())?;

    // Validate quota
    let to_account = server.account(to_account_id).await?;
    let has_container_quota = to_document_id.is_none()
        && server
            .object_quota_limit(&to_account, StorageQuota::MaxAddressBooks)
            .is_some();
    let has_item_quota = from_account_id != to_account_id
        && server
            .object_quota_limit(&to_account, StorageQuota::MaxContactCards)
            .is_some();
    let to_resources = (has_container_quota || has_item_quota).then_some(to_resources);
    if has_container_quota && let Some(to_resources) = &to_resources {
        server.assert_object_quota(&to_account, StorageQuota::MaxAddressBooks, 1, || {
            to_resources.resources.count(true)
        })?;
    }
    let deleted_cards = match &to_resources {
        Some(to_resources) if has_item_quota => to_children
            .iter()
            .filter(|(document_id, _)| {
                to_resources
                    .resources
                    .find(*document_id, false)
                    .is_some_and(|item| item.child_names().len() <= 1)
            })
            .count(),
        _ => 0,
    };

    // Prepare write batch
    let mut batch = BatchBuilder::new();

    let preference = book.preferences.into_iter().next().unwrap();
    book.name = new_name.to_string();
    book.subscribers.clear();
    book.acls.clear();
    book.preferences = vec![AddressBookPreferences {
        account_id: to_account_id,
        name: preference.name,
        description: preference.description,
        sort_order: 0,
    }];

    let is_overwrite = to_document_id.is_some();
    let to_document_id = if let Some(to_document_id) = to_document_id {
        // Overwrite destination
        let book_ = server
            .store()
            .get_value::<Archive<ArchiveBytes>>(ValueKey::archive(
                to_account_id,
                Collection::AddressBook,
                to_document_id,
            ))
            .await
            .caused_by(trc::location!())?;
        if let Some(book_) = book_ {
            let book = book_
                .to_unarchived::<AddressBook>()
                .caused_by(trc::location!())?;
            let cleanup = server
                .preload_container_cleanup(
                    access_token.changed_by(),
                    to_account_id,
                    Collection::ContactCard,
                    &to_children
                        .iter()
                        .filter(|(_, kinds)| !kinds.is_empty())
                        .map(|(document_id, _)| *document_id)
                        .collect(),
                )
                .await
                .caused_by(trc::location!())?;

            DestroyArchive(book)
                .delete_with_cards(
                    server,
                    access_token.changed_by(),
                    to_account_id,
                    to_document_id,
                    to_children
                        .into_iter()
                        .map(|(document_id, _)| document_id)
                        .collect(),
                    &cleanup,
                    None,
                    &mut batch,
                )
                .await
                .caused_by(trc::location!())?;
        }

        PendingId::Assigned(to_document_id)
    } else {
        PendingId::Slot(batch.reserve_document_id(to_account_id, Collection::AddressBook))
    };
    let parent_id = to_document_id;
    if let Some(container) = &book_container {
        let mut copies = ContainerWrites::new(to_account_id, Collection::AddressBook);
        copies
            .copy(server, container, to_document_id, None, &mut batch)
            .await
            .caused_by(trc::location!())?;
    }
    book.insert(
        access_token.changed_by(),
        to_account_id,
        to_document_id,
        &mut batch,
    )
    .caused_by(trc::location!())?;

    // Copy children
    let mut required_space = 0;
    let mut created_cards = 0;
    let mut from_children_ids = from_children_ids;
    from_children_ids.sort_unstable();
    from_children_ids.dedup();
    let is_cross_account = from_account_id != to_account_id;
    for chunk in from_children_ids.chunks(MAX_BATCH_DOCUMENTS) {
        let mut archives = server
            .archive_chunk(
                from_account_id,
                Collection::ContactCard,
                chunk,
                is_cross_account.then_some((ContactField::Content.field(), chunk)),
            )
            .await
            .caused_by(trc::location!())?;
        for &from_child_document_id in chunk {
            if let Some(card_) = archives.take_archive(from_child_document_id) {
                let card = card_
                    .to_unarchived::<ContactCard>()
                    .caused_by(trc::location!())?;
                let mut new_name = None;

                for name in card.inner.names.iter() {
                    if parent_id
                        .assigned()
                        .is_some_and(|parent| name.parent_id == parent)
                    {
                        continue;
                    } else if name.parent_id == from_document_id {
                        new_name = Some(name.name.to_string());
                    }
                }
                let new_name = if let Some(new_name) = new_name {
                    DavName {
                        name: new_name,
                        parent_id: parent_id.assigned().unwrap_or_default(),
                    }
                } else {
                    continue;
                };
                let mut new_card = card
                    .deserialize::<ContactCard>()
                    .caused_by(trc::location!())?;

                if from_account_id == to_account_id {
                    if remove_source {
                        new_card
                            .names
                            .retain(|name| name.parent_id != from_document_id);
                    }

                    new_card.names.push(new_name);
                    assert_parent_limit(
                        card.inner.names.len(),
                        new_card.names.len(),
                        server.core.groupware.max_address_books_per_card,
                    )?;
                    new_card
                        .update_meta(
                            access_token.changed_by(),
                            card,
                            from_account_id,
                            from_child_document_id,
                            parent_id.slot(),
                            &mut batch,
                        )
                        .caused_by(trc::location!())?;
                } else {
                    let content_ = archives
                        .take_value(from_child_document_id)
                        .ok_or(DavError::Code(StatusCode::NOT_FOUND))?;
                    let new_content = content_
                        .deserialize::<ContactCardContent>()
                        .caused_by(trc::location!())?;

                    if remove_source {
                        DestroyArchive(card)
                            .delete_with_cleanup(
                                server,
                                access_token.changed_by(),
                                from_account_id,
                                from_child_document_id,
                                from_document_id,
                                Some(content_),
                                None,
                                &source_cleanup,
                                Disposal::Discard,
                                &mut batch,
                            )
                            .await
                            .caused_by(trc::location!())?;
                    }

                    let to_document_id =
                        batch.reserve_document_id(to_account_id, Collection::ContactCard);
                    let container = card_containers.get(
                        from_account_id,
                        Collection::ContactCard,
                        from_child_document_id,
                    );
                    new_card.set_metadata_kinds(container_kinds(container));
                    if let Some(container) = container {
                        card_copies
                            .copy(server, container, to_document_id, None, &mut batch)
                            .await
                            .caused_by(trc::location!())?;
                    }
                    new_card.names = vec![new_name];
                    required_space += new_card.size as u64;
                    created_cards += 1;
                    new_card
                        .insert(
                            new_content,
                            server.core.groupware.vcard_version,
                            access_token.changed_by(),
                            to_account_id,
                            to_document_id,
                            parent_id.slot(),
                            &mut batch,
                        )
                        .caused_by(trc::location!())?;
                }
            }
        }
    }

    if has_item_quota
        && created_cards > deleted_cards
        && let Some(to_resources) = &to_resources
    {
        server.assert_object_quota(
            &to_account,
            StorageQuota::MaxContactCards,
            created_cards - deleted_cards,
            || to_resources.resources.count(false),
        )?;
    }

    if from_account_id != to_account_id && required_space > 0 {
        server
            .has_available_quota(&to_account, required_space)
            .await?;
    }

    if remove_source {
        let book_cleanup = server
            .container_cleanup_from(
                access_token.changed_by(),
                from_account_id,
                Collection::AddressBook,
                book_container
                    .as_ref()
                    .map(|container| StoredEntry::from_container(from_document_id, container)),
            )
            .await
            .caused_by(trc::location!())?;
        DestroyArchive(old_book)
            .delete_with_cleanup(
                server,
                access_token.changed_by(),
                from_account_id,
                from_document_id,
                from_resource_path.into(),
                &book_cleanup,
                &mut batch,
            )
            .await
            .caused_by(trc::location!())?;

        batch
            .with_account_id(from_account_id)
            .with_collection(Collection::Principal)
            .with_document(0)
            .clear_if_equals(PrincipalField::DefaultAddressBookId, from_document_id);
    }

    server
        .commit_batch(batch)
        .await
        .caused_by(trc::location!())?;

    if !is_overwrite {
        Ok(HttpResponse::new(StatusCode::CREATED))
    } else {
        Ok(HttpResponse::new(StatusCode::NO_CONTENT))
    }
}

#[allow(clippy::too_many_arguments)]
async fn rename_container(
    server: &Server,
    access_token: &AccessToken,
    account_id: u32,
    document_id: u32,
    new_name: &str,
    from_resource_path: String,
) -> crate::Result<HttpResponse> {
    // Fetch book
    let book_ = server
        .store()
        .get_value::<Archive<ArchiveBytes>>(ValueKey::archive(
            account_id,
            Collection::AddressBook,
            document_id,
        ))
        .await
        .caused_by(trc::location!())?
        .ok_or(DavError::Code(StatusCode::NOT_FOUND))?;
    let book = book_
        .to_unarchived::<AddressBook>()
        .caused_by(trc::location!())?;
    let mut new_book = book
        .deserialize::<AddressBook>()
        .caused_by(trc::location!())?;
    new_book.name = new_name.to_string();

    let mut batch = BatchBuilder::new();
    new_book
        .update(
            access_token.changed_by(),
            book,
            account_id,
            document_id,
            &mut batch,
        )
        .caused_by(trc::location!())?;
    batch.log_vanished_item(VanishedCollection::AddressBook, from_resource_path);
    server
        .commit_batch(batch)
        .await
        .caused_by(trc::location!())?;

    Ok(HttpResponse::new(StatusCode::CREATED))
}
