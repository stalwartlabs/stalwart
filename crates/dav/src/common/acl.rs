/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::ArchivedResource;
use crate::{
    DavError, DavErrorCondition, DavResourceName,
    common::{assert_propfind_permission, propfind::ExpandedPrincipals, uri::DavUriResource},
    file::{DavFileResource, is_symlink},
    principal::propfind::PrincipalPropFind,
};
use common::{
    Server,
    auth::AccessToken,
    sharing::{
        EffectiveAcl,
        grants::{ShareUpdate, ShareViolation},
    },
};
use dav_proto::{
    RequestHeaders,
    schema::{
        property::{DavProperty, Privilege, WebDavProperty},
        request::{AclPrincipalPropSet, PropFind},
        response::{Ace, BaseCondition, GrantDeny, Href, MultiStatus, Principal},
    },
};
use groupware::RFC_3986;
use groupware::{cache::GroupwareCache, calendar::Calendar, contact::AddressBook, file::FileNode};
use http_proto::HttpResponse;
use hyper::StatusCode;
use registry::schema::enums::Permission;
use rkyv::vec::ArchivedVec;
use store::{
    ValueKey,
    write::{Archive, ArchiveBytes},
};
use store::{roaring::RoaringBitmap, write::BatchBuilder};
use trc::AddContext;
use types::{
    acl::{Acl, AclGrant, ArchivedAclGrant},
    collection::Collection,
};
use utils::map::bitmap::Bitmap;

pub(crate) trait DavAclHandler: Sync + Send {
    fn handle_acl_request(
        &self,
        access_token: &AccessToken,
        headers: &RequestHeaders<'_>,
        request: dav_proto::schema::request::Acl,
    ) -> impl Future<Output = crate::Result<HttpResponse>> + Send;

    fn handle_acl_prop_set(
        &self,
        access_token: &AccessToken,
        headers: &RequestHeaders<'_>,
        request: AclPrincipalPropSet,
    ) -> impl Future<Output = crate::Result<HttpResponse>> + Send;

    fn validate_and_map_aces(
        &self,
        access_token: &AccessToken,
        owner_id: u32,
        current: &ArchivedVec<ArchivedAclGrant>,
        acl: dav_proto::schema::request::Acl,
        collection: Collection,
    ) -> impl Future<Output = crate::Result<Vec<AclGrant>>> + Send;

    fn resolve_ace(
        &self,
        access_token: &AccessToken,
        account_id: u32,
        grants: &ArchivedVec<ArchivedAclGrant>,
        expand: Option<(&PropFind, &mut ExpandedPrincipals)>,
    ) -> impl Future<Output = crate::Result<Vec<Ace>>> + Send;
}

impl DavAclHandler for Server {
    async fn handle_acl_request(
        &self,
        access_token: &AccessToken,
        headers: &RequestHeaders<'_>,
        request: dav_proto::schema::request::Acl,
    ) -> crate::Result<HttpResponse> {
        // Validate URI
        let resource_ = self
            .validate_uri(access_token, headers.uri)
            .await?
            .into_owned_uri()?;
        let account_id = resource_.account_id;
        let collection = resource_.collection;

        if !matches!(
            collection,
            Collection::AddressBook | Collection::Calendar | Collection::FileNode
        ) {
            return Err(DavError::Code(StatusCode::FORBIDDEN));
        }
        let resources = self
            .fetch_groupware_resources(access_token.account_id(), account_id, collection.into())
            .await
            .caused_by(trc::location!())?;
        let resource = resource_
            .resource
            .and_then(|r| resources.by_path(r))
            .filter(|r| {
                collection != Collection::FileNode
                    || (!is_symlink(r)
                        && (access_token.is_member(account_id)
                            || resources.file_discoverable(access_token, r.document_id())))
            })
            .ok_or(DavError::Code(StatusCode::NOT_FOUND))?;
        if !resource.resource.is_container() {
            return Err(DavError::Code(StatusCode::FORBIDDEN));
        }

        // Fetch node
        let archive = self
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

        // Validate ACL
        let acls = container
            .acls()
            .ok_or(DavError::Code(StatusCode::FORBIDDEN))?;
        let actor = (!access_token.is_member(account_id)).then(|| {
            if collection == Collection::FileNode {
                resources.file_acl(access_token, resource.document_id())
            } else {
                acls.effective_acl(access_token)
            }
        });
        if actor.is_some_and(|actor| !actor.contains(Acl::Share)) {
            return Err(DavError::Code(StatusCode::FORBIDDEN));
        }

        // Validate ACEs
        let grants = self
            .validate_and_map_aces(access_token, account_id, acls, request, collection)
            .await?;
        ShareUpdate {
            collection,
            owner_id: account_id,
            actor,
            current: acls,
            max_shares: self.core.groupware.max_shares_per_item,
        }
        .validate(&grants)
        .map_err(|violation| {
            DavError::Condition(DavErrorCondition::new(
                StatusCode::FORBIDDEN,
                match violation {
                    ShareViolation::TooManyShares(_) => BaseCondition::LimitedNumberOfAces,
                    ShareViolation::OwnerShared => BaseCondition::AllowedPrincipal,
                    ShareViolation::RightNotHeld => BaseCondition::NoAceConflict,
                },
            ))
        })?;

        if grants.len() != acls.len() || acls.iter().zip(grants.iter()).any(|(a, b)| a != b) {
            let mut batch = BatchBuilder::new();
            match container {
                ArchivedResource::Calendar(calendar) => {
                    let mut new_calendar = calendar
                        .deserialize::<Calendar>()
                        .caused_by(trc::location!())?;
                    new_calendar.acls = grants;
                    new_calendar
                        .update(
                            access_token.changed_by(),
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
                            access_token.changed_by(),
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
                    new_node.acls = grants;
                    new_node
                        .update(
                            access_token.changed_by(),
                            node,
                            account_id,
                            resource.document_id(),
                            true,
                            &mut batch,
                        )
                        .caused_by(trc::location!())?;
                    if resource.is_container() {
                        resources.log_descendant_updates(&mut batch, account_id, resource.path());
                    }
                }
                _ => unreachable!(),
            }

            self.commit_batch(batch).await.caused_by(trc::location!())?;
        }

        Ok(HttpResponse::new(StatusCode::OK))
    }

    async fn handle_acl_prop_set(
        &self,
        access_token: &AccessToken,
        headers: &RequestHeaders<'_>,
        mut request: AclPrincipalPropSet,
    ) -> crate::Result<HttpResponse> {
        let uri = self
            .validate_uri(access_token, headers.uri)
            .await
            .and_then(|uri| uri.into_owned_uri())?;
        let uri = self
            .map_uri_resource(access_token, uri)
            .await
            .caused_by(trc::location!())?
            .ok_or(DavError::Code(StatusCode::NOT_FOUND))?;

        if !matches!(
            uri.collection,
            Collection::Calendar | Collection::AddressBook | Collection::FileNode
        ) {
            return Err(DavError::Code(StatusCode::FORBIDDEN));
        }
        assert_propfind_permission(access_token, uri.collection)?;

        let archive = self
            .store()
            .get_value::<Archive<ArchiveBytes>>(ValueKey::archive(
                uri.account_id,
                uri.collection,
                uri.resource,
            ))
            .await
            .caused_by(trc::location!())?
            .ok_or(DavError::Code(StatusCode::NOT_FOUND))?;

        let acls = match uri.collection {
            Collection::FileNode => {
                &archive
                    .unarchive::<FileNode>()
                    .caused_by(trc::location!())?
                    .acls
            }
            Collection::AddressBook => {
                &archive
                    .unarchive::<AddressBook>()
                    .caused_by(trc::location!())?
                    .acls
            }
            Collection::Calendar => {
                &archive
                    .unarchive::<Calendar>()
                    .caused_by(trc::location!())?
                    .acls
            }
            _ => unreachable!(),
        };

        // Validate ACLs
        if !access_token.is_member(uri.account_id)
            && !acls.effective_acl(access_token).contains(Acl::Share)
        {
            return Err(DavError::Code(StatusCode::FORBIDDEN));
        }

        // Validate
        let account_ids = RoaringBitmap::from_iter(acls.iter().map(|a| u32::from(a.account_id)));
        let mut response = MultiStatus::new(Vec::with_capacity(16));

        if !account_ids.is_empty() {
            if request.properties.is_empty() {
                request
                    .properties
                    .push(DavProperty::WebDav(WebDavProperty::DisplayName));
            }
            let request = PropFind::Prop(request.properties);
            self.prepare_principal_propfind_response(
                access_token,
                Collection::Principal,
                account_ids.into_iter(),
                &request,
                headers.ret,
                &mut response,
            )
            .await?;
        }

        Ok(HttpResponse::new(StatusCode::MULTI_STATUS).with_xml_body(response.to_string()))
    }

    #[cfg_attr(not(feature = "enterprise"), allow(unused_variables))]
    async fn validate_and_map_aces(
        &self,
        access_token: &AccessToken,
        owner_id: u32,
        current: &ArchivedVec<ArchivedAclGrant>,
        acl: dav_proto::schema::request::Acl,
        collection: Collection,
    ) -> crate::Result<Vec<AclGrant>> {
        if acl.aces.len() > self.core.groupware.max_shares_per_item {
            return Err(DavError::Condition(DavErrorCondition::new(
                StatusCode::FORBIDDEN,
                BaseCondition::LimitedNumberOfAces,
            )));
        }
        let mut grants = Vec::with_capacity(acl.aces.len());
        // SPDX-SnippetBegin
        // SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
        // SPDX-License-Identifier: LicenseRef-SEL
        #[cfg(feature = "enterprise")]
        let mut owner_tenant_id = None;
        // SPDX-SnippetEnd
        for ace in acl.aces {
            if ace.invert {
                return Err(DavError::Condition(DavErrorCondition::new(
                    StatusCode::FORBIDDEN,
                    BaseCondition::NoInvert,
                )));
            }
            let privileges = match ace.grant_deny {
                GrantDeny::Grant(list) => list.0,
                GrantDeny::Deny(_) => {
                    return Err(DavError::Condition(DavErrorCondition::new(
                        StatusCode::FORBIDDEN,
                        BaseCondition::GrantOnly,
                    )));
                }
            };
            let principal_uri = match ace.principal {
                Principal::Href(href) => href.0,
                _ => {
                    return Err(DavError::Condition(DavErrorCondition::new(
                        StatusCode::FORBIDDEN,
                        BaseCondition::AllowedPrincipal,
                    )));
                }
            };

            let mut acls = Bitmap::<Acl>::default();
            for privilege in &privileges {
                match privilege {
                    Privilege::Read => {
                        acls.insert(Acl::Read);
                        acls.insert(Acl::ReadItems);
                    }
                    Privilege::Write => {
                        acls.insert(Acl::Modify);
                        acls.insert(Acl::AddItems);
                        acls.insert(Acl::ModifyItems);
                        acls.insert(Acl::RemoveItems);
                    }
                    Privilege::WriteContent => {
                        acls.insert(Acl::ModifyItems);
                    }
                    Privilege::WriteProperties => {
                        acls.insert(Acl::Modify);
                    }
                    Privilege::Bind => {
                        acls.insert(Acl::AddItems);
                    }
                    Privilege::Unbind => {
                        acls.insert(Acl::RemoveItems);
                    }
                    Privilege::ReadCurrentUserPrivilegeSet | Privilege::Unlock => {}
                    Privilege::All => {
                        return Err(DavError::Condition(DavErrorCondition::new(
                            StatusCode::FORBIDDEN,
                            BaseCondition::NoAbstract,
                        )));
                    }
                    Privilege::ReadAcl => {}
                    Privilege::WriteAcl => {
                        acls.insert(Acl::Share);
                    }
                    Privilege::ReadFreeBusy
                    | Privilege::ScheduleQueryFreeBusy
                    | Privilege::ScheduleSendFreeBusy => {
                        if collection == Collection::Calendar {
                            acls.insert(Acl::SchedulingReadFreeBusy);
                        } else {
                            return Err(DavError::Condition(DavErrorCondition::new(
                                StatusCode::FORBIDDEN,
                                BaseCondition::NotSupportedPrivilege,
                            )));
                        }
                    }
                    Privilege::ScheduleDeliver | Privilege::ScheduleSend => {
                        if collection == Collection::Calendar {
                            acls.insert(Acl::SchedulingReadFreeBusy);
                            acls.insert(Acl::SchedulingInvite);
                            acls.insert(Acl::SchedulingReply);
                        } else {
                            return Err(DavError::Condition(DavErrorCondition::new(
                                StatusCode::FORBIDDEN,
                                BaseCondition::NotSupportedPrivilege,
                            )));
                        }
                    }
                    Privilege::ScheduleDeliverInvite | Privilege::ScheduleSendInvite => {
                        if collection == Collection::Calendar {
                            acls.insert(Acl::SchedulingInvite);
                        } else {
                            return Err(DavError::Condition(DavErrorCondition::new(
                                StatusCode::FORBIDDEN,
                                BaseCondition::NotSupportedPrivilege,
                            )));
                        }
                    }
                    Privilege::ScheduleDeliverReply | Privilege::ScheduleSendReply => {
                        if collection == Collection::Calendar {
                            acls.insert(Acl::SchedulingReply);
                        } else {
                            return Err(DavError::Condition(DavErrorCondition::new(
                                StatusCode::FORBIDDEN,
                                BaseCondition::NotSupportedPrivilege,
                            )));
                        }
                    }
                }
            }

            if acls.is_empty() {
                continue;
            }

            let principal_id = self
                .validate_uri(access_token, &principal_uri)
                .await
                .map_err(|_| {
                    DavError::Condition(DavErrorCondition::new(
                        StatusCode::FORBIDDEN,
                        BaseCondition::AllowedPrincipal,
                    ))
                })?
                .account_id
                .filter(|&principal_id| {
                    !is_principal_id_href(&principal_uri)
                        || may_resolve_principal_id(self, access_token, principal_id)
                        || current
                            .iter()
                            .any(|grant| u32::from(grant.account_id) == principal_id)
                })
                .ok_or_else(|| {
                    DavError::Condition(DavErrorCondition::new(
                        StatusCode::FORBIDDEN,
                        BaseCondition::AllowedPrincipal,
                    ))
                })?;

            #[cfg_attr(not(feature = "enterprise"), allow(unused_variables))]
            let grantee = self
                .try_account(principal_id)
                .await
                .caused_by(trc::location!())?
                .ok_or_else(|| {
                    DavError::Condition(DavErrorCondition::new(
                        StatusCode::FORBIDDEN,
                        BaseCondition::RecognizedPrincipal,
                    ))
                })?;

            // SPDX-SnippetBegin
            // SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
            // SPDX-License-Identifier: LicenseRef-SEL
            #[cfg(feature = "enterprise")]
            {
                let grantee_tenant_id = grantee.tenant_id();
                let owner_tenant_id = match owner_tenant_id {
                    Some(tenant_id) => tenant_id,
                    None if access_token.is_account_id(owner_id) => {
                        *owner_tenant_id.insert(access_token.tenant_id())
                    }
                    None => *owner_tenant_id.insert(
                        self.account(owner_id)
                            .await
                            .caused_by(trc::location!())?
                            .tenant_id(),
                    ),
                };
                if grantee_tenant_id != owner_tenant_id {
                    if privileges.iter().all(|privilege| {
                        matches!(
                            privilege,
                            Privilege::ScheduleDeliver
                                | Privilege::ScheduleSend
                                | Privilege::ScheduleDeliverInvite
                                | Privilege::ScheduleSendInvite
                                | Privilege::ScheduleDeliverReply
                                | Privilege::ScheduleSendReply
                                | Privilege::ScheduleQueryFreeBusy
                                | Privilege::ScheduleSendFreeBusy
                                | Privilege::ReadCurrentUserPrivilegeSet
                                | Privilege::ReadAcl
                                | Privilege::Unlock
                        )
                    }) {
                        continue;
                    }
                    return Err(DavError::Condition(DavErrorCondition::new(
                        StatusCode::FORBIDDEN,
                        BaseCondition::AllowedPrincipal,
                    )));
                }
            }
            // SPDX-SnippetEnd

            grants.push(AclGrant {
                account_id: principal_id,
                grants: acls,
            });
        }

        Ok(grants)
    }

    async fn resolve_ace(
        &self,
        access_token: &AccessToken,
        account_id: u32,
        grants: &ArchivedVec<ArchivedAclGrant>,
        mut expand: Option<(&PropFind, &mut ExpandedPrincipals)>,
    ) -> crate::Result<Vec<Ace>> {
        let mut aces = Vec::with_capacity(grants.len());
        if access_token.is_member(account_id)
            || grants.effective_acl(access_token).contains(Acl::Share)
        {
            for grant in grants.iter() {
                let privileges = current_user_privilege_set(Bitmap::<Acl>::from(&grant.grants));
                if privileges.is_empty() {
                    continue;
                }
                let grant_account_id = u32::from(grant.account_id);
                let principal = if let Some((propfind, principals)) = &mut expand {
                    principals
                        .expand(self, access_token, grant_account_id, propfind)
                        .await?
                        .map(Principal::Response)
                        .unwrap_or_else(|| {
                            Principal::Href(Href(format!(
                                "{}/_{grant_account_id}/",
                                DavResourceName::Principal.base_path(),
                            )))
                        })
                } else if let Some(grant_account) = self
                    .try_account(grant_account_id)
                    .await
                    .caused_by(trc::location!())?
                {
                    Principal::Href(Href(format!(
                        "{}/{}/",
                        DavResourceName::Principal.base_path(),
                        percent_encoding::utf8_percent_encode(grant_account.name(), RFC_3986),
                    )))
                } else {
                    Principal::Href(Href(format!(
                        "{}/_{grant_account_id}/",
                        DavResourceName::Principal.base_path(),
                    )))
                };

                aces.push(Ace::new(principal, GrantDeny::grant(privileges)));
            }
        }

        Ok(aces)
    }
}

fn is_principal_id_href(href: &str) -> bool {
    href.split_once("/dav/")
        .and_then(|(_, path)| path.split('/').filter(|part| !part.is_empty()).nth(1))
        .is_some_and(|account| account.starts_with('_'))
}

fn may_resolve_principal_id(server: &Server, access_token: &AccessToken, account_id: u32) -> bool {
    access_token.has_account_access(account_id)
        || access_token.may_query_any_account()
        || (server.core.groupware.allow_directory_query
            && access_token.has_permission(Permission::DavPrincipalList))
}

pub(crate) trait Privileges {
    fn current_privilege_set(
        &self,
        account_id: u32,
        grants: &ArchivedVec<ArchivedAclGrant>,
        is_calendar: bool,
    ) -> Vec<Privilege>;
}

impl Privileges for AccessToken {
    fn current_privilege_set(
        &self,
        account_id: u32,
        grants: &ArchivedVec<ArchivedAclGrant>,
        is_calendar: bool,
    ) -> Vec<Privilege> {
        if self.is_member(account_id) {
            Privilege::all(is_calendar)
        } else {
            let acl = grants.effective_acl(self);
            let mut privileges = current_user_privilege_set(acl);
            if is_calendar && acl.contains(Acl::Read) && !acl.contains(Acl::Modify) {
                privileges.push(Privilege::WriteProperties);
            }
            privileges
        }
    }
}

pub(crate) fn current_user_privilege_set(acl_bitmap: Bitmap<Acl>) -> Vec<Privilege> {
    let mut privileges = Vec::with_capacity(13);
    if acl_bitmap.contains(Acl::Read) || acl_bitmap.contains(Acl::ReadItems) {
        privileges.push(Privilege::Read);
        privileges.push(Privilege::ReadCurrentUserPrivilegeSet);
    }
    let mut write = true;
    for (acl, privilege) in [
        (Acl::Modify, Privilege::WriteProperties),
        (Acl::ModifyItems, Privilege::WriteContent),
        (Acl::AddItems, Privilege::Bind),
        (Acl::RemoveItems, Privilege::Unbind),
    ] {
        if acl_bitmap.contains(acl) {
            privileges.push(privilege);
        } else {
            write = false;
        }
    }
    if write {
        privileges.push(Privilege::Write);
    }
    if acl_bitmap.contains(Acl::Share) {
        privileges.push(Privilege::ReadAcl);
        privileges.push(Privilege::WriteAcl);
    }
    let free_busy = acl_bitmap.contains(Acl::SchedulingReadFreeBusy);
    let invite = acl_bitmap.contains(Acl::SchedulingInvite);
    let reply = acl_bitmap.contains(Acl::SchedulingReply);
    if free_busy {
        privileges.push(Privilege::ReadFreeBusy);
    }
    if invite {
        privileges.push(Privilege::ScheduleDeliverInvite);
    }
    if reply {
        privileges.push(Privilege::ScheduleDeliverReply);
    }
    if free_busy && invite && reply {
        privileges.push(Privilege::ScheduleDeliver);
    }
    privileges
}

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../../stalwart-tests/unit/dav/src/common/acl/tests.rs"]
mod tests;
