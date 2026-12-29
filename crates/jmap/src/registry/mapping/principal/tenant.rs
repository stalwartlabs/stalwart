/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: LicenseRef-SEL
 *
 * This file is subject to the Stalwart Enterprise License Agreement (SEL) and
 * is NOT open source software.
 *
 */

use crate::api::set::SetFailure;
use common::Server;
use jmap_proto::error::set::SetError;
use registry::schema::{
    enums::TenantStorageQuota,
    prelude::{ObjectInner, Property},
    structs::Account,
};

pub(crate) trait TenantObject {
    fn tenant_quota(&self) -> Option<TenantStorageQuota>;
}

pub(crate) trait TenantQuota {
    fn validate_tenant_quota(
        &self,
        tenant_id: u32,
        quota: TenantStorageQuota,
    ) -> impl Future<Output = Result<(), SetFailure<Property>>> + Send;
}

impl TenantObject for ObjectInner {
    fn tenant_quota(&self) -> Option<TenantStorageQuota> {
        match self {
            ObjectInner::Account(account) => Some(match account.as_ref() {
                Account::User(_) => TenantStorageQuota::MaxAccounts,
                Account::Group(_) => TenantStorageQuota::MaxGroups,
                Account::Resource(_) => TenantStorageQuota::MaxAccounts,
            }),
            ObjectInner::Domain(_) => Some(TenantStorageQuota::MaxDomains),
            ObjectInner::MailingList(_) => Some(TenantStorageQuota::MaxMailingLists),
            ObjectInner::Role(_) => Some(TenantStorageQuota::MaxRoles),
            ObjectInner::OAuthClient(_) => Some(TenantStorageQuota::MaxOauthClients),
            ObjectInner::DkimSignature(_) => Some(TenantStorageQuota::MaxDkimKeys),
            ObjectInner::DnsServer(_) => Some(TenantStorageQuota::MaxDnsServers),
            ObjectInner::Directory(_) => Some(TenantStorageQuota::MaxDirectories),
            ObjectInner::AcmeProvider(_) => Some(TenantStorageQuota::MaxAcmeProviders),
            ObjectInner::VideoProvider(_) => Some(TenantStorageQuota::MaxVideoProviders),
            _ => None,
        }
    }
}

impl TenantQuota for Server {
    async fn validate_tenant_quota(
        &self,
        tenant_id: u32,
        quota: TenantStorageQuota,
    ) -> Result<(), SetFailure<Property>> {
        match self.tenant_quota_reached(tenant_id, quota).await? {
            Some(reached) => Err(SetError::over_quota()
                .with_description(format!(
                    "You have exceeded your quota of {} {}.",
                    reached.limit, reached.objects
                ))
                .into()),
            None => Ok(()),
        }
    }
}
