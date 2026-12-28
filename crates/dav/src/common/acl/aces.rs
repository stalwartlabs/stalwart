/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::privileges::{AclPrivileges, PrivilegeAcls};
use crate::{
    DavError, DavResourceName, common::propfind::ExpandedPrincipals, principal::AccountHrefs,
    request::DavRequest,
};
use common::sharing::EffectiveAcl;
use dav_proto::schema::{
    request::{Acl as AclRequest, PropFind},
    response::{Ace, BaseCondition, GrantDeny, Href, Principal},
};
use registry::schema::enums::Permission;
use rkyv::vec::ArchivedVec;
use trc::AddContext;
use types::{
    acl::{Acl, AclGrant, ArchivedAclGrant},
    collection::Collection,
};
use utils::map::bitmap::Bitmap;

impl DavRequest<'_> {
    #[cfg_attr(not(feature = "enterprise"), allow(unused_variables))]
    pub(super) async fn validate_and_map_aces(
        &self,
        owner_id: u32,
        current: &ArchivedVec<ArchivedAclGrant>,
        request: AclRequest,
        collection: Collection,
    ) -> crate::Result<Vec<AclGrant>> {
        if request.aces.len() > self.server.core.groupware.max_shares_per_item {
            return Err(DavError::forbidden(BaseCondition::LimitedNumberOfAces));
        }
        let mut grants = Vec::with_capacity(request.aces.len());
        // SPDX-SnippetBegin
        // SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
        // SPDX-License-Identifier: LicenseRef-SEL
        #[cfg(feature = "enterprise")]
        let mut owner_tenant_id = None;
        // SPDX-SnippetEnd
        for ace in request.aces {
            if ace.invert {
                return Err(DavError::forbidden(BaseCondition::NoInvert));
            }
            let GrantDeny::Grant(privileges) = ace.grant_deny else {
                return Err(DavError::forbidden(BaseCondition::GrantOnly));
            };
            let Principal::Href(principal) = ace.principal else {
                return Err(DavError::forbidden(BaseCondition::AllowedPrincipal));
            };

            let mut acls = Bitmap::<Acl>::default();
            for privilege in &privileges.0 {
                for acl in privilege
                    .acls(collection == Collection::Calendar)
                    .map_err(DavError::forbidden)?
                {
                    acls.insert(*acl);
                }
            }
            if acls.is_empty() {
                continue;
            }

            let principal_id = self.resolve_grantee(&principal, current).await?;
            #[cfg_attr(not(feature = "enterprise"), allow(unused_variables))]
            let grantee = self
                .server
                .try_account(principal_id)
                .await
                .caused_by(trc::location!())?
                .ok_or_else(|| DavError::forbidden(BaseCondition::RecognizedPrincipal))?;

            // SPDX-SnippetBegin
            // SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
            // SPDX-License-Identifier: LicenseRef-SEL
            #[cfg(feature = "enterprise")]
            {
                let owner_tenant_id = match owner_tenant_id {
                    Some(tenant_id) => tenant_id,
                    None if self.access_token.is_account_id(owner_id) => {
                        *owner_tenant_id.insert(self.access_token.tenant_id())
                    }
                    None => *owner_tenant_id.insert(
                        self.server
                            .account(owner_id)
                            .await
                            .caused_by(trc::location!())?
                            .tenant_id(),
                    ),
                };
                if grantee.tenant_id() != owner_tenant_id {
                    if privileges
                        .0
                        .iter()
                        .all(|privilege| privilege.is_ignored_for_other_tenant())
                    {
                        continue;
                    }
                    return Err(DavError::forbidden(BaseCondition::AllowedPrincipal));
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

    async fn resolve_grantee(
        &self,
        principal: &Href,
        current: &ArchivedVec<ArchivedAclGrant>,
    ) -> crate::Result<u32> {
        self.validate_uri(&principal.0)
            .await
            .ok()
            .and_then(|uri| uri.account_id)
            .filter(|&principal_id| {
                !is_principal_id_href(&principal.0)
                    || self.may_resolve_principal_id(principal_id)
                    || current
                        .iter()
                        .any(|grant| u32::from(grant.account_id) == principal_id)
            })
            .ok_or_else(|| DavError::forbidden(BaseCondition::AllowedPrincipal))
    }

    fn may_resolve_principal_id(&self, account_id: u32) -> bool {
        self.access_token.has_account_access(account_id)
            || self.access_token.may_query_any_account()
            || (self.server.core.groupware.allow_directory_query
                && self
                    .access_token
                    .has_permission(Permission::DavPrincipalList))
    }

    pub(crate) async fn resolve_ace(
        &self,
        account_id: u32,
        grants: &ArchivedVec<ArchivedAclGrant>,
        mut expand: Option<(&PropFind, &mut ExpandedPrincipals)>,
    ) -> crate::Result<Vec<Ace>> {
        if !self.access_token.is_member(account_id)
            && !grants.effective_acl(self.access_token).contains(Acl::Share)
        {
            return Ok(Vec::new());
        }

        let mut aces = Vec::with_capacity(grants.len());
        for grant in grants.iter() {
            let privileges = Bitmap::<Acl>::from(&grant.grants).privileges();
            if privileges.is_empty() {
                continue;
            }
            let grantee_id = u32::from(grant.account_id);
            let principal = if let Some((propfind, principals)) = &mut expand {
                principals
                    .expand(self, grantee_id, propfind)
                    .await?
                    .map(Principal::Response)
            } else {
                self.server
                    .try_account(grantee_id)
                    .await
                    .caused_by(trc::location!())?
                    .map(|grantee| Principal::Href(grantee.principal_href()))
            }
            .unwrap_or_else(|| {
                Principal::Href(Href(format!(
                    "{}/_{grantee_id}/",
                    DavResourceName::Principal.base_path(),
                )))
            });

            aces.push(Ace::new(principal, GrantDeny::grant(privileges)));
        }

        Ok(aces)
    }
}

fn is_principal_id_href(href: &str) -> bool {
    href.split_once("/dav/")
        .and_then(|(_, path)| path.split('/').filter(|part| !part.is_empty()).nth(1))
        .is_some_and(|account| account.starts_with('_'))
}
