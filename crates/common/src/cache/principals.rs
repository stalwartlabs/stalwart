/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{
    Server,
    auth::{
        ACCOUNT_IS_EQUIPMENT, ACCOUNT_IS_ROOM, ACCOUNT_IS_USER, ACCOUNT_TYPE_MASK, AccountCache,
        AccountInfo, AccountStorage, ChangedBy, DOMAIN_FLAG_DISABLED, DOMAIN_FLAG_DKIM2_STRICT,
        DOMAIN_FLAG_DNS_MANAGED, DOMAIN_FLAG_RELAY, DOMAIN_FLAG_SUB_ADDRESSING,
        DOMAIN_FLAG_SUB_ADDRESSING_LOCAL_LOOKUP, DOMAIN_FLAG_WEB_KEY_DIRECTORY, DomainCache,
        EmailAddress, EmailAddressRef, EmailCache, MailingListCache, PermissionsGroup,
        RECOVERY_ADMIN_ID, RoleCache, permissions::BuildPermissions,
    },
    config::smtp::auth::DkimSigners,
    expr::{
        ExpressionItem,
        functions::{F_IS_LOCAL_ADDRESS, FUNCTIONS},
        if_block::BootstrapExprExt,
    },
    network::masked::MaskedAddress,
    storage::{
        ObjectQuota,
        encryption::{AccountEncryption, EncryptionKeys},
    },
};
// SPDX-SnippetBegin
// SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
// SPDX-License-Identifier: LicenseRef-SEL
#[cfg(feature = "enterprise")]
use crate::{auth::TenantCache, storage::TenantQuota};
#[cfg(feature = "enterprise")]
use registry::schema::{
    enums::TenantStorageQuota,
    structs::{Permissions, Tenant},
};
// SPDX-SnippetEnd
use compact_str::{CompactString, ToCompactString};
use registry::{
    schema::{
        enums::{DkimRotationStage, Locale, ResourceKind, StorageQuota},
        prelude::{ObjectType, Property},
        structs::{
            Account, DkimSignature, DnsManagement, Domain, EmailAlias, EncryptionAtRest,
            EncryptionSettings, MailingList, MaskedEmail, PublicKey, Role, SubAddressing,
        },
    },
    types::{id::ObjectId, list::List},
};
use std::{borrow::Cow, sync::Arc};
use store::{
    U32_LEN,
    registry::{RegistryQuery, bootstrap::Bootstrap},
    write::{key::KeySerializer, now},
};
use trc::{AddContext, CacheEvent};
use types::id::Id;
use utils::{DomainPart, map::vec_map::VecMap};

impl Server {
    pub async fn domain(&self, domain: &str) -> trc::Result<Option<Arc<DomainCache>>> {
        let Some(domain) = domain.to_ascii_domain() else {
            return Ok(None);
        };
        let domain = domain.as_ref();
        let domain_names = &self.inner.cache.domain_names;

        if let Some(domain_id) = domain_names.get(domain) {
            trc::event!(
                Cache(CacheEvent::Hit),
                Key = CompactString::from(domain),
                Name = "domainName",
            );

            let result = self.domain_by_id(domain_id).await?;
            if result.is_none() {
                // Domain no longer exists, remove from name cache
                domain_names.remove(domain);
            }
            Ok(result.filter(|domain| domain.is_enabled()))
        } else {
            let domain_names_negative = &self.inner.cache.domain_names_negative;
            if domain_names_negative.get(domain).is_none() {
                let object = self
                    .registry()
                    .first_primary_key(
                        ObjectType::Domain.into(),
                        &[
                            (Property::Name, domain.as_bytes()),
                            (Property::Aliases, domain.as_bytes()),
                        ],
                    )
                    .await
                    .caused_by(trc::location!())?
                    .map(|(_, object)| object);

                if let Some(domain) = object {
                    // Cache positive result
                    let domain_id = domain.id().document_id();
                    let domain = self.domain_by_id(domain_id).await?;
                    if let Some(domain) = &domain {
                        for name in domain.names.iter() {
                            domain_names.insert(CompactString::from(name.as_ref()), domain_id);
                        }
                    }

                    Ok(domain.filter(|domain| domain.is_enabled()))
                } else {
                    // Cache negative result
                    domain_names_negative.insert(
                        domain.into(),
                        (),
                        self.inner.cache.negative_cache_ttl,
                    );

                    trc::event!(
                        Cache(CacheEvent::Miss),
                        Key = CompactString::from(domain),
                        Name = "domainName",
                    );

                    Ok(None)
                }
            } else {
                trc::event!(
                    Cache(CacheEvent::Hit),
                    Key = CompactString::from(domain),
                    Name = "domainNameNegative",
                );

                Ok(None)
            }
        }
    }

    pub async fn domain_by_id(&self, domain_id: u32) -> trc::Result<Option<Arc<DomainCache>>> {
        match self
            .inner
            .cache
            .domains
            .get_value_or_guard_async(&domain_id)
            .await
        {
            Ok(domain) => {
                trc::event!(Cache(CacheEvent::Hit), Key = domain_id, Name = "domainId",);

                Ok(Some(domain))
            }
            Err(guard) => {
                trc::event!(Cache(CacheEvent::Miss), Key = domain_id, Name = "domainId",);
                let Some(domain) = self.registry().object::<Domain>(domain_id.into()).await? else {
                    return Ok(None);
                };
                let mut flags = 0;
                if !domain.enable {
                    flags |= DOMAIN_FLAG_DISABLED;
                }
                if domain.allow_relaying {
                    flags |= DOMAIN_FLAG_RELAY;
                }
                if !domain.dns_management.allows_subdomain_signing() {
                    flags |= DOMAIN_FLAG_DKIM2_STRICT;
                }
                if matches!(domain.dns_management, DnsManagement::Automatic(_)) {
                    flags |= DOMAIN_FLAG_DNS_MANAGED;
                }
                if domain.web_key_directory {
                    flags |= DOMAIN_FLAG_WEB_KEY_DIRECTORY;
                }

                // SPDX-SnippetBegin
                // SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
                // SPDX-License-Identifier: LicenseRef-SEL
                #[cfg(feature = "enterprise")]
                if domain.allow_scim_provisioning {
                    flags |= crate::auth::DOMAIN_FLAG_SCIM_PROVISIONING;
                }
                // SPDX-SnippetEnd

                let sub_addressing_custom = match domain.sub_addressing {
                    SubAddressing::Enabled => {
                        flags |= DOMAIN_FLAG_SUB_ADDRESSING;
                        None
                    }
                    SubAddressing::Custom(custom) => {
                        flags |= DOMAIN_FLAG_SUB_ADDRESSING;
                        let mut bp = Bootstrap::new_uninitialized(self.registry().clone());
                        let custom = bp.compile_expr(
                            ObjectId::new(ObjectType::Domain, domain_id.into()),
                            &custom.ctx_custom_rule(),
                        );
                        if bp.errors.is_empty() {
                            if custom.all_items().any(|item| {
                                matches!(item, ExpressionItem::Function { id, .. }
                                    if *id == FUNCTIONS.len() as u32 + F_IS_LOCAL_ADDRESS)
                            }) {
                                flags |= DOMAIN_FLAG_SUB_ADDRESSING_LOCAL_LOOKUP;
                            }
                            Some(Box::new(custom))
                        } else {
                            bp.log_errors();
                            None
                        }
                    }
                    SubAddressing::Disabled => None,
                };

                let cache = Arc::new(DomainCache {
                    names: [domain.name.into_boxed_str()]
                        .into_iter()
                        .chain(
                            domain
                                .aliases
                                .into_iter()
                                .map(|alias| alias.into_boxed_str()),
                        )
                        .collect(),
                    id: domain_id,
                    // SPDX-SnippetBegin
                    // SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
                    // SPDX-License-Identifier: LicenseRef-SEL
                    #[cfg(feature = "enterprise")]
                    id_directory: domain.directory_id.map(|id| id.document_id()),
                    #[cfg(feature = "enterprise")]
                    id_tenant: domain.member_tenant_id.map(|id| id.document_id()),
                    // SPDX-SnippetEnd
                    catch_all: domain.catch_all_address.map(|s| s.into_boxed_str()),
                    sub_addressing_custom,
                    flags,
                });

                let _ = guard.insert(cache.clone());
                Ok(Some(cache))
            }
        }
    }

    pub async fn rcpt_id_from_parts(
        &self,
        local_part: &str,
        domain_id: u32,
    ) -> trc::Result<Option<EmailCache>> {
        let emails = &self.inner.cache.emails;

        if let Some(email) = emails.get(&EmailAddressRef::new(local_part, domain_id)) {
            trc::event!(
                Cache(CacheEvent::Hit),
                Key = CompactString::from(local_part),
                Domain = domain_id,
                Name = "email",
            );

            Ok(Some(email))
        } else {
            let emails_negative = &self.inner.cache.emails_negative;
            if emails_negative
                .get(&EmailAddressRef::new(local_part, domain_id))
                .is_none()
            {
                trc::event!(
                    Cache(CacheEvent::Miss),
                    Key = CompactString::from(local_part),
                    Domain = domain_id,
                    Name = "email",
                );

                if let Some(object) = self
                    .registry()
                    .primary_key(
                        None,
                        Property::Email,
                        KeySerializer::new(local_part.len() + U32_LEN)
                            .write(local_part.as_bytes())
                            .write(domain_id)
                            .finalize(),
                    )
                    .await
                    .caused_by(trc::location!())?
                {
                    let item_id = object.id().document_id();
                    let result = match object.object() {
                        ObjectType::Account => {
                            if self
                                .account(item_id)
                                .await
                                .caused_by(trc::location!())?
                                .addresses
                                .iter()
                                .any(|address| {
                                    address.domain_id == domain_id
                                        && address.local_part == local_part
                                })
                            {
                                EmailCache::Account(item_id)
                            } else {
                                EmailCache::DisabledAccountAddress(item_id)
                            }
                        }
                        ObjectType::MailingList => {
                            if let Some(list) = self.try_list(item_id).await?
                                && !list.addresses.iter().any(|address| {
                                    address.domain_id == domain_id
                                        && address.local_part == local_part
                                })
                            {
                                EmailCache::DisabledListAddress(item_id)
                            } else {
                                EmailCache::MailingList(item_id)
                            }
                        }
                        _ => {
                            return Err(trc::AuthEvent::Error
                                .into_err()
                                .details(
                                    "Object with email property is not an account or mailing list.",
                                )
                                .ctx(trc::Key::Id, object.to_compact_string())
                                .caused_by(trc::location!()));
                        }
                    };
                    emails.insert(EmailAddress::new(local_part, domain_id), result);

                    Ok(Some(result))
                } else {
                    // Cache negative result
                    emails_negative.insert(
                        EmailAddress::new(local_part, domain_id),
                        (),
                        self.inner.cache.negative_cache_ttl,
                    );
                    Ok(None)
                }
            } else {
                trc::event!(
                    Cache(CacheEvent::Hit),
                    Key = CompactString::from(local_part),
                    Domain = domain_id,
                    Name = "emailNegative",
                );
                Ok(None)
            }
        }
    }

    pub async fn rcpt_id_from_email(&self, address: &str) -> trc::Result<Option<EmailCache>> {
        let address = address.to_canonical_address();
        if let Some((local_part, domain)) = address.split_once('@') {
            if let Some(domain) = self.domain(domain).await? {
                let local_part = if domain.flags & DOMAIN_FLAG_SUB_ADDRESSING_LOCAL_LOOKUP == 0 {
                    self.resolve_sub_address(&domain, local_part, 0).await
                } else {
                    Cow::Borrowed(local_part)
                };
                self.rcpt_id_from_parts(&local_part, domain.id).await
            } else {
                Ok(None)
            }
        } else {
            Ok(None)
        }
    }

    pub async fn account(&self, account_id: u32) -> trc::Result<Arc<AccountCache>> {
        if let Some(account) = self.try_account(account_id).await? {
            Ok(account)
        } else if account_id == RECOVERY_ADMIN_ID {
            Ok(Arc::new(AccountCache {
                name: self
                    .registry()
                    .recovery_admin()
                    .map(|(name, _)| name.as_str())
                    .unwrap_or("recovery-admin")
                    .into(),
                id: RECOVERY_ADMIN_ID,
                addresses: Default::default(),
                // SPDX-SnippetBegin
                // SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
                // SPDX-License-Identifier: LicenseRef-SEL
                #[cfg(feature = "enterprise")]
                id_tenant: Default::default(),
                // SPDX-SnippetEnd
                id_member_of: Default::default(),
                quota_disk: Default::default(),
                description: Some("Recovery admin account".into()),
                storage: Default::default(),
                locale: Default::default(),
                flags: Default::default(),
                active_script: Default::default(),
            }))
        } else {
            Err(trc::AuthEvent::Error
                .into_err()
                .details("Account not found.")
                .ctx(trc::Key::AccountId, account_id)
                .caused_by(trc::location!()))
        }
    }

    pub async fn charged_to(
        &self,
        changed_by: ChangedBy,
        account_id: u32,
    ) -> trc::Result<ChangedBy> {
        // SPDX-SnippetBegin
        // SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
        // SPDX-License-Identifier: LicenseRef-SEL
        #[cfg(feature = "enterprise")]
        if changed_by.account_id != account_id {
            return self
                .account(account_id)
                .await
                .caused_by(trc::location!())
                .map(|account| changed_by.charged_to(&account));
        }
        // SPDX-SnippetEnd
        #[cfg(not(feature = "enterprise"))]
        let _ = account_id;
        Ok(changed_by)
    }

    pub async fn try_account(&self, account_id: u32) -> trc::Result<Option<Arc<AccountCache>>> {
        match self
            .inner
            .cache
            .accounts
            .get_value_or_guard_async(&account_id)
            .await
        {
            Ok(account) => {
                trc::event!(Cache(CacheEvent::Hit), Key = account_id, Name = "account",);

                Ok(Some(account))
            }
            Err(guard) => {
                trc::event!(Cache(CacheEvent::Miss), Key = account_id, Name = "account",);

                let Some(account) = self.registry().object::<Account>(account_id.into()).await?
                else {
                    return Ok(None);
                };

                let cache = Arc::new(match account {
                    Account::User(account) => {
                        let domain = self
                            .domain_by_id(account.domain_id.document_id())
                            .await?
                            .ok_or_else(|| {
                                trc::AuthEvent::Error
                                    .into_err()
                                    .details("Domain not found for user account.")
                                    .ctx(trc::Key::AccountId, account_id)
                                    .ctx(trc::Key::Id, account.domain_id.document_id())
                                    .caused_by(trc::location!())
                            })?;
                        let mut name =
                            String::with_capacity(domain.names[0].len() + account.name.len() + 1);
                        name.push_str(account.name.as_ref());
                        name.push('@');
                        name.push_str(domain.names[0].as_ref());

                        let mut quota_objects: Option<ObjectQuota> = None;
                        let mut quota_disk = 0;
                        for (resource, limit) in account.quotas {
                            if resource == StorageQuota::MaxDiskQuota {
                                quota_disk = limit;
                            } else {
                                quota_objects
                                    .get_or_insert_with(|| self.core.email.max_objects.clone())
                                    .set(resource, limit as u32);
                            }
                        }

                        let encryption = match account.encryption_at_rest {
                            EncryptionAtRest::Disabled => None,
                            EncryptionAtRest::Enabled(settings) => Some(Arc::new(
                                self.build_account_encryption(account_id, settings)
                                    .await
                                    .caused_by(trc::location!())?,
                            )),
                        };

                        AccountCache {
                            id: account_id,
                            name: name.into_boxed_str(),
                            addresses: [EmailAddress {
                                local_part: account.name.into(),
                                domain_id: account.domain_id.document_id(),
                            }]
                            .into_iter()
                            .chain(
                                account
                                    .aliases
                                    .into_iter()
                                    .filter(|alias| alias.enable)
                                    .map(|alias| EmailAddress {
                                        local_part: alias.name.into(),
                                        domain_id: alias.domain_id.document_id(),
                                    }),
                            )
                            .collect(),
                            // SPDX-SnippetBegin
                            // SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
                            // SPDX-License-Identifier: LicenseRef-SEL
                            #[cfg(feature = "enterprise")]
                            id_tenant: account.member_tenant_id.map(|id| id.document_id()),
                            // SPDX-SnippetEnd
                            id_member_of: account
                                .member_group_ids
                                .into_iter()
                                .map(|id| id.document_id())
                                .collect(),
                            quota_disk,
                            description: account.description.map(Into::into),
                            storage: AccountStorage::boxed(quota_objects, encryption),
                            locale: account.locale,
                            flags: ACCOUNT_IS_USER,
                            active_script: Default::default(),
                        }
                    }
                    Account::Group(account) => {
                        self.build_shared_account_cache(
                            account_id,
                            SharedAccount {
                                name: account.name,
                                domain_id: account.domain_id,
                                aliases: account.aliases,
                                quotas: account.quotas,
                                description: account.description,
                                locale: account.locale,
                                // SPDX-SnippetBegin
                                // SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
                                // SPDX-License-Identifier: LicenseRef-SEL
                                #[cfg(feature = "enterprise")]
                                member_tenant_id: account.member_tenant_id,
                                // SPDX-SnippetEnd
                                flags: 0,
                            },
                        )
                        .await?
                    }
                    Account::Resource(account) => {
                        self.build_shared_account_cache(
                            account_id,
                            SharedAccount {
                                name: account.name,
                                domain_id: account.domain_id,
                                aliases: account.aliases,
                                quotas: account.quotas,
                                description: account.description,
                                locale: account.locale,
                                // SPDX-SnippetBegin
                                // SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
                                // SPDX-License-Identifier: LicenseRef-SEL
                                #[cfg(feature = "enterprise")]
                                member_tenant_id: account.member_tenant_id,
                                // SPDX-SnippetEnd
                                flags: AccountCache::resource_flags(account.kind),
                            },
                        )
                        .await?
                    }
                });

                let _ = guard.insert(cache.clone());
                Ok(Some(cache))
            }
        }
    }

    pub async fn account_id_from_parts(
        &self,
        local_part: &str,
        domain_id: u32,
    ) -> trc::Result<Option<u32>> {
        self.rcpt_id_from_parts(local_part, domain_id)
            .await
            .map(|result| {
                if let Some(EmailCache::Account(account_id)) = result {
                    Some(account_id)
                } else {
                    None
                }
            })
    }

    pub async fn account_id_from_email(
        &self,
        address: &str,
        resolve: bool,
    ) -> trc::Result<Option<u32>> {
        let address = address.to_canonical_address();
        if let Some((local_part, domain)) = address.split_once('@') {
            if let Some(domain) = self.domain(domain).await? {
                let local_part = if resolve {
                    let local_part = self.resolve_sub_address(&domain, local_part, 0).await;
                    if let Some(masked_id) = MaskedAddress::parse(local_part.as_ref())
                        && let Some(masked_entry) = self
                            .registry()
                            .object::<MaskedEmail>(Id::new(masked_id))
                            .await
                            .caused_by(trc::location!())?
                        && MaskedAddress::is_deliverable(
                            &masked_entry,
                            local_part.as_ref(),
                            &domain,
                        )
                    {
                        return Ok(Some(masked_entry.account_id.document_id()));
                    }
                    local_part
                } else {
                    Cow::Borrowed(local_part)
                };

                let mut result = self
                    .rcpt_id_from_parts(local_part.as_ref(), domain.id)
                    .await?;
                if resolve
                    && result.is_none()
                    && let Some(catch_all) = &domain.catch_all
                {
                    result = self.rcpt_id_from_email(catch_all).await?;
                }

                Ok(result.and_then(|result| {
                    if let EmailCache::Account(account_id) = result {
                        Some(account_id)
                    } else {
                        None
                    }
                }))
            } else {
                Ok(None)
            }
        } else {
            Ok(None)
        }
    }

    pub async fn account_info(&self, id: u32) -> trc::Result<AccountInfo> {
        let account = self.account(id).await?;
        self.build_account_info(account).await
    }

    pub async fn build_account_info(&self, account: Arc<AccountCache>) -> trc::Result<AccountInfo> {
        let mut addresses =
            Vec::with_capacity(account.id_member_of.len() + account.addresses.len());
        self.push_email_addresses(&account.addresses, &mut addresses)
            .await?;

        for &group_id in &account.id_member_of {
            if let Some(group) = self.try_account(group_id).await? {
                self.push_email_addresses(&group.addresses, &mut addresses)
                    .await?;
            }
        }

        Ok(AccountInfo {
            account_id: account.id,
            account,
            addresses,
        })
    }

    pub async fn push_email_addresses(
        &self,
        addresses: &[EmailAddress],
        out: &mut Vec<String>,
    ) -> trc::Result<()> {
        for address in addresses {
            if let Some(domain) = self.domain_by_id(address.domain_id).await? {
                for name in domain.names.iter() {
                    let mut addr = String::with_capacity(name.len() + address.local_part.len() + 1);
                    addr.push_str(&address.local_part);
                    addr.push('@');
                    addr.push_str(name.as_ref());
                    out.push(addr);
                }
            }
        }
        Ok(())
    }

    pub async fn role(&self, id: u32) -> trc::Result<Arc<RoleCache>> {
        let cache = &self.inner.cache.roles;
        match cache.get_value_or_guard_async(&id).await {
            Ok(role) => {
                trc::event!(Cache(CacheEvent::Hit), Key = id, Name = "role");

                Ok(role)
            }
            Err(guard) => {
                trc::event!(Cache(CacheEvent::Miss), Key = id, Name = "role");

                let Some(role) = self.registry().object::<Role>(id.into()).await? else {
                    return Err(trc::AuthEvent::Error
                        .into_err()
                        .details("Role not found.")
                        .ctx(trc::Key::Id, id)
                        .caused_by(trc::location!()));
                };

                let cache = Arc::new(RoleCache {
                    id_roles: role
                        .role_ids
                        .into_iter()
                        .map(|id| id.document_id())
                        .collect(),
                    permissions: PermissionsGroup {
                        enabled: crate::auth::Permissions::from_permission(
                            role.enabled_permissions.as_slice(),
                        ),
                        disabled: crate::auth::Permissions::from_permission(
                            role.disabled_permissions.as_slice(),
                        ),
                        merge: false,
                    },
                });

                let _ = guard.insert(cache.clone());
                Ok(cache)
            }
        }
    }

    // SPDX-SnippetBegin
    // SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
    // SPDX-License-Identifier: LicenseRef-SEL
    #[cfg(feature = "enterprise")]
    pub async fn tenant(&self, id: u32) -> trc::Result<Arc<TenantCache>> {
        let cache = &self.inner.cache.tenants;
        match cache.get_value_or_guard_async(&id).await {
            Ok(tenant) => {
                trc::event!(Cache(CacheEvent::Hit), Key = id, Name = "tenant");

                Ok(tenant)
            }
            Err(guard) => {
                trc::event!(Cache(CacheEvent::Miss), Key = id, Name = "tenant");

                let Some(tenant) = self.registry().object::<Tenant>(id.into()).await? else {
                    return Err(trc::AuthEvent::Error
                        .into_err()
                        .details("Tenant not found.")
                        .ctx(trc::Key::Id, id)
                        .caused_by(trc::location!()));
                };

                let mut quota_objects: Option<TenantQuota> = None;
                let mut quota_disk = 0;
                for (resource, limit) in tenant.quotas {
                    if resource == TenantStorageQuota::MaxDiskQuota {
                        quota_disk = limit;
                    } else {
                        quota_objects
                            .get_or_insert_default()
                            .set(resource, limit as u32);
                    }
                }

                // Calculate effective permissions
                let permissions = match tenant.permissions {
                    Permissions::Inherit => None,
                    Permissions::Merge(permissions) => Some(Box::new(
                        PermissionsGroup::from(permissions).with_merge(true),
                    )),
                    Permissions::Replace(permissions) => Some(Box::new(
                        PermissionsGroup::from(permissions).with_merge(false),
                    )),
                };

                let cache = Arc::new(TenantCache {
                    id_roles: tenant
                        .roles
                        .role_ids()
                        .unwrap_or(
                            self.core
                                .network
                                .security
                                .default_role_ids_tenant
                                .as_slice(),
                        )
                        .iter()
                        .map(|id| id.document_id())
                        .collect(),
                    quota_disk,
                    quota_objects: quota_objects.map(Box::new),
                    permissions,
                });

                let _ = guard.insert(cache.clone());
                Ok(cache)
            }
        }
    }
    // SPDX-SnippetEnd

    pub async fn try_list(&self, id: u32) -> trc::Result<Option<Arc<MailingListCache>>> {
        let cache = &self.inner.cache.lists;
        match cache.get_value_or_guard_async(&id).await {
            Ok(list) => {
                trc::event!(Cache(CacheEvent::Hit), Key = id, Name = "list");

                Ok(Some(list))
            }
            Err(guard) => {
                trc::event!(Cache(CacheEvent::Miss), Key = id, Name = "list");

                let Some(list) = self.registry().object::<MailingList>(id.into()).await? else {
                    return Ok(None);
                };
                let cache = Arc::new(MailingListCache {
                    addresses: [EmailAddress {
                        local_part: list.name.into(),
                        domain_id: list.domain_id.document_id(),
                    }]
                    .into_iter()
                    .chain(
                        list.aliases
                            .into_iter()
                            .filter(|alias| alias.enable)
                            .map(|alias| EmailAddress {
                                local_part: alias.name.into(),
                                domain_id: alias.domain_id.document_id(),
                            }),
                    )
                    .collect(),
                    recipients: list.recipients.into_iter().map(Into::into).collect(),
                });
                let _ = guard.insert(cache.clone());
                Ok(Some(cache))
            }
        }
    }

    pub async fn dkim_signers(&self, domain: &str) -> trc::Result<Option<Arc<DkimSigners>>> {
        let Some(domain) = self.domain(domain).await? else {
            return Ok(None);
        };
        let cache = &self.inner.cache.dkim_signers;
        match cache.get_value_or_guard_async(&domain.id).await {
            Ok(signers) => {
                trc::event!(
                    Cache(CacheEvent::Hit),
                    Key = domain.id,
                    Name = "dkimSigners",
                );

                Ok(has_dkim_signers(&signers).then_some(signers))
            }
            Err(guard) => {
                trc::event!(
                    Cache(CacheEvent::Miss),
                    Key = domain.id,
                    Name = "dkimSigners",
                );

                let ids = self
                    .registry()
                    .query::<Vec<Id>>(
                        RegistryQuery::new(ObjectType::DkimSignature)
                            .equal(Property::DomainId, domain.id),
                    )
                    .await?;
                let domain_name = &domain.names[0];
                let mut signers = DkimSigners {
                    dkim1: Vec::with_capacity(ids.len()),
                    ..Default::default()
                };
                for id in ids {
                    if let Some(signature) = self.registry().object::<DkimSignature>(id).await?
                        && matches!(signature.stage(), DkimRotationStage::Active)
                        && let Err(err) = signers.insert(domain_name.to_string(), signature).await
                    {
                        trc::error!(err.ctx(trc::Key::Id, id.id()).caused_by(trc::location!()));
                    }
                }

                let signers = Arc::new(signers);
                let _ = guard.insert(signers.clone());
                Ok(has_dkim_signers(&signers).then_some(signers))
            }
        }
    }
}

fn has_dkim_signers(signers: &DkimSigners) -> bool {
    !signers.dkim1.is_empty() || signers.dkim2.is_some()
}

impl AccountInfo {
    #[inline(always)]
    pub fn account_id(&self) -> u32 {
        self.account_id
    }

    pub fn name(&self) -> &str {
        self.account.name.as_ref()
    }

    #[inline(always)]
    pub fn description(&self) -> Option<&str> {
        self.account.description.as_deref()
    }

    // SPDX-SnippetBegin
    // SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
    // SPDX-License-Identifier: LicenseRef-SEL
    #[cfg(feature = "enterprise")]
    #[inline(always)]
    pub fn tenant_id(&self) -> Option<u32> {
        self.account.id_tenant
    }
    // SPDX-SnippetEnd

    #[inline(always)]
    pub fn changed_by(&self) -> ChangedBy {
        ChangedBy {
            account_id: self.account_id,
            // SPDX-SnippetBegin
            // SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
            // SPDX-License-Identifier: LicenseRef-SEL
            #[cfg(feature = "enterprise")]
            tenant_id: self.account.id_tenant,
            // SPDX-SnippetEnd
        }
    }

    pub fn addresses(&self) -> &[String] {
        &self.addresses
    }

    #[inline(always)]
    pub fn is_user_account(&self) -> bool {
        self.account.flags & ACCOUNT_IS_USER != 0
    }

    #[inline(always)]
    pub fn locale(&self) -> Locale {
        self.account.locale
    }

    #[inline(always)]
    pub fn object_quotas(&self) -> Option<&ObjectQuota> {
        self.account.object_quotas()
    }

    #[inline(always)]
    pub fn account(&self) -> &AccountCache {
        &self.account
    }
}

impl ChangedBy {
    pub fn charged_to(self, account: &AccountCache) -> ChangedBy {
        let mut changed_by = account.changed_by();
        changed_by.account_id = self.account_id;
        changed_by
    }
}

impl AccountCache {
    #[inline(always)]
    pub fn account_id(&self) -> u32 {
        self.id
    }

    #[inline(always)]
    pub fn name(&self) -> &str {
        self.name.as_ref()
    }

    #[inline(always)]
    pub fn description(&self) -> Option<&str> {
        self.description.as_deref()
    }

    // SPDX-SnippetBegin
    // SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
    // SPDX-License-Identifier: LicenseRef-SEL
    #[cfg(feature = "enterprise")]
    #[inline(always)]
    pub fn tenant_id(&self) -> Option<u32> {
        self.id_tenant
    }
    // SPDX-SnippetEnd

    #[inline(always)]
    pub fn is_user_account(&self) -> bool {
        self.flags & ACCOUNT_IS_USER != 0
    }

    #[inline(always)]
    pub fn is_group_account(&self) -> bool {
        self.flags & ACCOUNT_TYPE_MASK == 0
    }

    #[inline(always)]
    pub fn resource_kind(&self) -> Option<ResourceKind> {
        if self.flags & ACCOUNT_IS_ROOM != 0 {
            Some(ResourceKind::Room)
        } else if self.flags & ACCOUNT_IS_EQUIPMENT != 0 {
            Some(ResourceKind::Equipment)
        } else {
            None
        }
    }

    pub fn resource_flags(kind: ResourceKind) -> u64 {
        match kind {
            ResourceKind::Room => ACCOUNT_IS_ROOM,
            ResourceKind::Equipment => ACCOUNT_IS_EQUIPMENT,
        }
    }

    #[inline(always)]
    pub fn disk_quota(&self) -> u64 {
        self.quota_disk
    }

    #[inline(always)]
    pub fn object_quotas(&self) -> Option<&ObjectQuota> {
        self.storage
            .as_ref()
            .and_then(|storage| storage.quota_objects.as_ref())
    }

    #[inline(always)]
    pub fn encryption(&self) -> Option<&AccountEncryption> {
        self.storage
            .as_ref()
            .and_then(|storage| storage.encryption.as_deref())
    }

    #[inline(always)]
    pub fn changed_by(&self) -> ChangedBy {
        ChangedBy {
            account_id: self.id,
            // SPDX-SnippetBegin
            // SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
            // SPDX-License-Identifier: LicenseRef-SEL
            #[cfg(feature = "enterprise")]
            tenant_id: self.id_tenant,
            // SPDX-SnippetEnd
        }
    }
}

impl Server {
    async fn build_account_encryption(
        &self,
        account_id: u32,
        settings: EncryptionSettings,
    ) -> trc::Result<AccountEncryption> {
        let public_key = self
            .registry()
            .object::<PublicKey>(settings.public_key)
            .await
            .caused_by(trc::location!())?;
        let encryption = AccountEncryption::build(&settings, public_key.as_ref(), now());
        if let EncryptionKeys::Unusable(reason) = &encryption.keys {
            trc::event!(
                Encryption(trc::EncryptionEvent::KeyUnusable),
                AccountId = account_id,
                Id = settings.public_key.id(),
                Reason = reason.as_str(),
            );
        }
        Ok(encryption)
    }
}

struct SharedAccount {
    name: String,
    domain_id: Id,
    aliases: List<EmailAlias>,
    quotas: VecMap<StorageQuota, u64>,
    description: Option<String>,
    locale: Locale,
    // SPDX-SnippetBegin
    // SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
    // SPDX-License-Identifier: LicenseRef-SEL
    #[cfg(feature = "enterprise")]
    member_tenant_id: Option<Id>,
    // SPDX-SnippetEnd
    flags: u64,
}

impl Server {
    async fn build_shared_account_cache(
        &self,
        account_id: u32,
        account: SharedAccount,
    ) -> trc::Result<AccountCache> {
        let domain = self
            .domain_by_id(account.domain_id.document_id())
            .await?
            .ok_or_else(|| {
                trc::AuthEvent::Error
                    .into_err()
                    .details("Domain not found for account.")
                    .ctx(trc::Key::AccountId, account_id)
                    .ctx(trc::Key::Id, account.domain_id.document_id())
                    .caused_by(trc::location!())
            })?;
        let mut name = String::with_capacity(domain.names[0].len() + account.name.len() + 1);
        name.push_str(account.name.as_ref());
        name.push('@');
        name.push_str(domain.names[0].as_ref());

        let mut quota_objects: Option<ObjectQuota> = None;
        let mut quota_disk = 0;
        for (resource, limit) in account.quotas {
            if resource == StorageQuota::MaxDiskQuota {
                quota_disk = limit;
            } else {
                quota_objects
                    .get_or_insert_with(|| self.core.email.max_objects.clone())
                    .set(resource, limit as u32);
            }
        }

        Ok(AccountCache {
            id: account_id,
            name: name.into_boxed_str(),
            addresses: [EmailAddress {
                local_part: account.name.into(),
                domain_id: account.domain_id.document_id(),
            }]
            .into_iter()
            .chain(
                account
                    .aliases
                    .into_iter()
                    .filter(|alias| alias.enable)
                    .map(|alias| EmailAddress {
                        local_part: alias.name.into(),
                        domain_id: alias.domain_id.document_id(),
                    }),
            )
            .collect(),
            // SPDX-SnippetBegin
            // SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
            // SPDX-License-Identifier: LicenseRef-SEL
            #[cfg(feature = "enterprise")]
            id_tenant: account.member_tenant_id.map(|id| id.document_id()),
            // SPDX-SnippetEnd
            id_member_of: Default::default(),
            quota_disk,
            description: account.description.map(Into::into),
            storage: AccountStorage::boxed(quota_objects, None),
            locale: account.locale,
            flags: account.flags,
            active_script: Default::default(),
        })
    }
}
