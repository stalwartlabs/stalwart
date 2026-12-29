/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

mod aces;
mod privileges;

pub(crate) use privileges::{AclPrivileges, Privileges};

use super::{ArchivedResource, quoted_etag, uri::OwnedUri};
use crate::{
    DavError, DavMethod, common::precondition::ResourceState, file::FileResourcePath,
    request::DavRequest,
};
use common::{
    DavResourcePath, GroupwareResources,
    sharing::{
        EffectiveAcl,
        grants::{ShareUpdate, ShareViolation},
    },
};
use dav_proto::schema::{
    property::{DavProperty, WebDavProperty},
    request::{Acl as AclRequest, AclPrincipalPropSet, PropFind},
    response::{BaseCondition, MultiStatus},
};
use groupware::{
    calendar::Calendar,
    contact::AddressBook,
    file::{FileNode, storage::ModifiedTime, write::NodeRef},
};
use http_proto::HttpResponse;
use hyper::StatusCode;
use store::{
    ValueKey,
    roaring::RoaringBitmap,
    write::{Archive, ArchiveBytes, BatchBuilder},
};
use trc::AddContext;
use types::{acl::Acl, collection::Collection};

impl DavRequest<'_> {
    pub(crate) async fn handle_acl_request(
        &self,
        request: AclRequest,
    ) -> crate::Result<HttpResponse> {
        let resource_ = self.request_uri().await?;
        let account_id = resource_.account_id;
        let collection = resource_.collection;

        if !matches!(
            collection,
            Collection::AddressBook | Collection::Calendar | Collection::FileNode
        ) {
            return Err(DavError::Code(StatusCode::FORBIDDEN));
        }
        let resources = self
            .groupware_resources(account_id, collection.into())
            .await?;
        let path = resource_
            .resource
            .ok_or(DavError::Code(StatusCode::NOT_FOUND))?;
        let resource = self
            .find_shareable(&resources, &resource_)
            .ok_or(DavError::Code(StatusCode::NOT_FOUND))?;
        if !resource.resource.is_container() {
            return Err(DavError::Code(StatusCode::FORBIDDEN));
        }

        let archive = self
            .server
            .store()
            .get_value::<Archive<ArchiveBytes>>(ValueKey::archive(
                account_id,
                collection,
                resource.document_id(),
            ))
            .await
            .caused_by(trc::location!())?
            .ok_or(DavError::Code(StatusCode::NOT_FOUND))?;

        let container = ArchivedResource::from_archive(&archive, None, collection)
            .caused_by(trc::location!())?;

        let acls = container
            .acls()
            .ok_or(DavError::Code(StatusCode::FORBIDDEN))?;
        let actor = (!self.access_token.is_member(account_id)).then(|| {
            if collection == Collection::FileNode {
                resources.file_acl(self.access_token, resource.document_id())
            } else {
                acls.effective_acl(self.access_token)
            }
        });
        if actor.is_some_and(|actor| !actor.contains(Acl::Share)) {
            return Err(DavError::Code(StatusCode::FORBIDDEN));
        }

        self.validate_headers(
            DavMethod::ACL,
            &mut [
                ResourceState::existing(account_id, collection, resource.document_id(), path)
                    .with_etag(quoted_etag(container.etag())),
            ],
        )
        .await?;

        let grants = self
            .validate_and_map_aces(account_id, acls, request, collection)
            .await?;
        ShareUpdate {
            collection,
            owner_id: account_id,
            actor,
            current: acls,
            max_shares: self.server.core.groupware.max_shares_per_item,
        }
        .validate(&grants)
        .map_err(|violation| {
            DavError::forbidden(match violation {
                ShareViolation::TooManyShares(_) => BaseCondition::LimitedNumberOfAces,
                ShareViolation::OwnerShared => BaseCondition::AllowedPrincipal,
                ShareViolation::RightNotHeld => BaseCondition::NoAceConflict,
            })
        })?;

        if grants.len() != acls.len() || acls.iter().zip(grants.iter()).any(|(a, b)| a != b) {
            let changed_by = self.changed_by(account_id).await?;
            let mut batch = BatchBuilder::new();
            match container {
                ArchivedResource::Calendar(calendar) => {
                    let mut new_calendar = calendar
                        .deserialize::<Calendar>()
                        .caused_by(trc::location!())?;
                    new_calendar.acls = grants;
                    new_calendar
                        .update(
                            changed_by,
                            calendar,
                            account_id,
                            resource.document_id(),
                            &mut batch,
                        )
                        .caused_by(trc::location!())?;
                }
                ArchivedResource::AddressBook(book) => {
                    let mut new_book = book
                        .deserialize::<AddressBook>()
                        .caused_by(trc::location!())?;
                    new_book.acls = grants;
                    new_book
                        .update(
                            changed_by,
                            book,
                            account_id,
                            resource.document_id(),
                            &mut batch,
                        )
                        .caused_by(trc::location!())?;
                }
                ArchivedResource::FileNode(node) => {
                    let mut new_node =
                        node.deserialize::<FileNode>().caused_by(trc::location!())?;
                    let mut tree = self.file_tree(account_id, &resources).await?;
                    tree.register_shares(NodeRef::Node(resource.document_id()), &grants);
                    new_node.acls = grants;
                    new_node
                        .update(
                            changed_by,
                            node,
                            account_id,
                            resource.document_id(),
                            ModifiedTime::Keep,
                            &mut batch,
                        )
                        .caused_by(trc::location!())?;
                    tree.relist_subtree(resource.document_id());
                    tree.log_relisted(&mut batch);
                }
                _ => return Err(DavError::Code(StatusCode::FORBIDDEN)),
            }

            self.server
                .commit_batch(batch)
                .await
                .caused_by(trc::location!())?;
        }

        Ok(HttpResponse::new(StatusCode::OK))
    }

    pub(crate) async fn handle_acl_prop_set(
        &self,
        mut request: AclPrincipalPropSet,
    ) -> crate::Result<HttpResponse> {
        let uri = self.request_uri().await?;
        let account_id = uri.account_id;
        let collection = uri.collection;
        if uri.resource.is_none() {
            return Err(DavError::Code(StatusCode::NOT_FOUND));
        }
        if !matches!(
            collection,
            Collection::Calendar | Collection::AddressBook | Collection::FileNode
        ) {
            return Err(DavError::Code(StatusCode::FORBIDDEN));
        }
        self.enforce_propfind_permission(collection)?;

        let resources = self
            .groupware_resources(account_id, collection.into())
            .await?;
        let resource = self
            .find_shareable(&resources, &uri)
            .ok_or(DavError::Code(StatusCode::NOT_FOUND))?;
        let document_id = resource.document_id();
        let is_member = self.access_token.is_member(account_id);
        let may_list = if !resource.is_container() {
            is_member && collection == Collection::FileNode
        } else if collection == Collection::FileNode {
            is_member
                || resources
                    .file_acl(self.access_token, document_id)
                    .contains(Acl::Share)
        } else {
            is_member
                || resources.has_access_to_container(self.access_token, document_id, Acl::Share)
        };
        if !may_list {
            return Err(DavError::Code(StatusCode::FORBIDDEN));
        }

        let archive = self
            .server
            .store()
            .get_value::<Archive<ArchiveBytes>>(ValueKey::archive(
                account_id,
                collection,
                document_id,
            ))
            .await
            .caused_by(trc::location!())?
            .ok_or(DavError::Code(StatusCode::NOT_FOUND))?;
        let container = ArchivedResource::from_archive(&archive, None, collection)
            .caused_by(trc::location!())?;

        let account_ids = container
            .acls()
            .into_iter()
            .flat_map(|acls| acls.iter())
            .map(|grant| u32::from(grant.account_id))
            .collect::<RoaringBitmap>();
        let mut response = MultiStatus::default();

        if !account_ids.is_empty() {
            if request.properties.is_empty() {
                request
                    .properties
                    .push(DavProperty::WebDav(WebDavProperty::DisplayName));
            }
            let request = PropFind::Prop(request.properties);
            self.prepare_principal_propfind_response(
                Collection::Principal,
                account_ids.into_iter(),
                &request,
                self.headers.ret,
                &mut response,
            )
            .await?;
        }

        Ok(HttpResponse::new(StatusCode::MULTI_STATUS).with_xml_body(response.into_xml()))
    }

    fn find_shareable<'x>(
        &self,
        resources: &'x GroupwareResources,
        uri: &OwnedUri<'_>,
    ) -> Option<DavResourcePath<'x>> {
        uri.resource
            .and_then(|path| resources.by_path(path))
            .filter(|resource| {
                uri.collection != Collection::FileNode
                    || (!resource.is_symlink()
                        && (self.access_token.is_member(uri.account_id)
                            || resources
                                .file_discoverable(self.access_token, resource.document_id())))
            })
    }
}
