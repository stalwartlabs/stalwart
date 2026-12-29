/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::AccountHrefs;
use crate::{
    DavResourceName,
    common::{
        DavCollection,
        propfind::{PropFindAccountQuota, SyncTokenUrn},
    },
    request::DavRequest,
};
use common::{GroupwareResources, auth::AccountCache};
use dav_proto::{
    Return,
    schema::{
        property::{
            DavProperty, DavValue, PrincipalProperty, Privilege, ResourceType, WebDavProperty,
        },
        request::{DavPropertyValue, PropFind},
        response::{
            CalendarUserAddresses, EmailAddress, Href, List, MultiStatus, PropStat,
            RenderedResponse, Response,
        },
    },
};
use hyper::StatusCode;
use registry::schema::enums::ResourceKind;
use std::{borrow::Cow, sync::Arc};
use trc::AddContext;
use types::collection::Collection;

struct PrincipalView<'x> {
    request: &'x DavRequest<'x>,
    account_id: u32,
    account: &'x AccountCache,
    current_user: &'x AccountCache,
    collection: Collection,
    quota: Option<PropFindAccountQuota>,
    addresses: &'x [String],
}

impl DavRequest<'_> {
    pub(crate) async fn prepare_principal_propfind_response(
        &self,
        collection: Collection,
        account_ids: impl Iterator<Item = u32> + Sync + Send,
        request: &PropFind,
        ret: Return,
        response: &mut MultiStatus,
    ) -> crate::Result<()> {
        let resource_name = DavResourceName::from(collection);
        let properties = match request {
            PropFind::PropName => {
                let props = collection.principal_props(None);
                for property in &props {
                    response.set_namespace(property.namespace());
                }
                for account_id in account_ids {
                    let Some(account) = self
                        .server
                        .try_account(account_id)
                        .await
                        .caused_by(trc::location!())?
                    else {
                        continue;
                    };
                    response.add_response(Response::new_propstat(
                        account.href(resource_name),
                        vec![PropStat::new_list(
                            props.iter().cloned().map(DavPropertyValue::empty).collect(),
                        )],
                    ));
                }
                return Ok(());
            }
            PropFind::AllProp(items) => Cow::Owned(collection.principal_props(Some(items))),
            PropFind::Prop(items) => Cow::Borrowed(items),
        };
        for property in properties.as_slice() {
            response.set_namespace(property.namespace());
        }
        response.set_namespace(collection.namespace());

        let current_user = self
            .server
            .account(self.access_token.account_id())
            .await
            .caused_by(trc::location!())?;
        let needs_quota =
            collection != Collection::Principal && properties.iter().any(DavProperty::is_quota);
        let needs_addresses = properties.iter().any(|property| {
            matches!(
                property,
                DavProperty::Principal(
                    PrincipalProperty::CalendarUserAddressSet | PrincipalProperty::EmailAddressSet
                )
            )
        });
        let mut addresses = Vec::new();

        for account_id in account_ids {
            let Some(account) = self
                .server
                .try_account(account_id)
                .await
                .caused_by(trc::location!())?
            else {
                continue;
            };
            if !account.is_same_tenant(self.access_token)
                && !self.access_token.is_member(account_id)
                && !self.access_token.may_query_any_account()
            {
                continue;
            }

            let quota = if needs_quota && self.access_token.is_member(account_id) {
                Some(
                    self.dav_quota(account_id)
                        .await
                        .caused_by(trc::location!())?,
                )
            } else {
                None
            };

            addresses.clear();
            if needs_addresses {
                self.server
                    .push_email_addresses(&account.addresses, &mut addresses)
                    .await
                    .caused_by(trc::location!())?;
            }

            let view = PrincipalView {
                request: self,
                account_id,
                account: &account,
                current_user: &current_user,
                collection,
                quota,
                addresses: &addresses,
            };
            let mut fields = Vec::with_capacity(properties.len());
            let mut fields_not_found = Vec::new();
            let mut fields_forbidden = Vec::new();
            for property in properties.as_slice() {
                match view.property(property).await? {
                    Some(value) => fields.push(DavPropertyValue::new(property.clone(), value)),
                    None if view.is_forbidden(property) => {
                        fields_forbidden.push(DavPropertyValue::empty(property.clone()))
                    }
                    None => fields_not_found.push(DavPropertyValue::empty(property.clone())),
                }
            }

            let mut prop_stats = Vec::with_capacity(2);

            if !fields_not_found.is_empty() && ret != Return::Minimal {
                prop_stats
                    .push(PropStat::new_list(fields_not_found).with_status(StatusCode::NOT_FOUND));
            }

            if !fields_forbidden.is_empty() {
                prop_stats
                    .push(PropStat::new_list(fields_forbidden).with_status(StatusCode::FORBIDDEN));
            }

            if !fields.is_empty() || prop_stats.is_empty() {
                prop_stats.push(PropStat::new_list(fields));
            }

            response.add_response(Response::new_propstat(
                account.href(resource_name),
                prop_stats,
            ));
        }

        Ok(())
    }

    pub(crate) async fn expand_principal(
        &self,
        account_id: u32,
        propfind: &PropFind,
    ) -> crate::Result<Option<RenderedResponse>> {
        let mut status = MultiStatus::default();
        self.prepare_principal_propfind_response(
            Collection::Principal,
            [account_id].into_iter(),
            propfind,
            Return::Default,
            &mut status,
        )
        .await?;

        Ok(status.into_rendered())
    }

    pub(crate) async fn owner_href(
        &self,
        account_info: &AccountCache,
        account_id: u32,
    ) -> trc::Result<Href> {
        if account_info.account_id() == account_id {
            Ok(account_info.principal_href())
        } else if let Some(account_info) = self
            .server
            .try_account(account_id)
            .await
            .caused_by(trc::location!())?
        {
            Ok(account_info.principal_href())
        } else {
            Ok(Href(format!(
                "{}/_{account_id}/",
                DavResourceName::Principal.base_path(),
            )))
        }
    }

    pub(crate) async fn home_set(
        &self,
        account: &AccountCache,
        resource_name: DavResourceName,
    ) -> trc::Result<Vec<Href>> {
        let mut hrefs = vec![account.href(resource_name)];

        if !self.server.core.groupware.assisted_discovery
            && account.account_id() == self.access_token.account_id()
        {
            for account_id in self
                .access_token
                .all_ids_by_collection(resource_name.into())
            {
                if account_id != self.access_token.account_id() {
                    hrefs.push(
                        self.server
                            .account(account_id)
                            .await
                            .caused_by(trc::location!())?
                            .href(resource_name),
                    );
                }
            }
        }

        Ok(hrefs)
    }
}

impl PrincipalView<'_> {
    fn is_forbidden(&self, property: &DavProperty) -> bool {
        self.quota.is_none() && self.collection != Collection::Principal && property.is_quota()
    }

    async fn property(&self, property: &DavProperty) -> crate::Result<Option<DavValue>> {
        match property {
            DavProperty::WebDav(property) => self.webdav_property(property).await,
            DavProperty::Principal(property) => self.principal_property(property).await,
            _ => Ok(None),
        }
    }

    async fn webdav_property(&self, property: &WebDavProperty) -> crate::Result<Option<DavValue>> {
        let is_principal = self.collection == Collection::Principal;

        Ok(Some(match property {
            WebDavProperty::DisplayName => self
                .account
                .description()
                .unwrap_or(self.account.name())
                .into(),
            WebDavProperty::ResourceType if is_principal => {
                vec![ResourceType::Principal, ResourceType::Collection].into()
            }
            WebDavProperty::ResourceType => vec![ResourceType::Collection].into(),
            WebDavProperty::SupportedReportSet => self.collection.report_set().into(),
            WebDavProperty::CurrentUserPrincipal => vec![self.current_user.principal_href()].into(),
            WebDavProperty::Owner => vec![self.account.principal_href()].into(),
            WebDavProperty::PrincipalCollectionSet => vec![Href(
                DavResourceName::Principal.collection_path().to_string(),
            )]
            .into(),
            _ if is_principal => return Ok(None),
            WebDavProperty::QuotaAvailableBytes => {
                return Ok(self
                    .quota
                    .as_ref()
                    .and_then(|quota| quota.available)
                    .map(Into::into));
            }
            WebDavProperty::QuotaUsedBytes => {
                return Ok(self.quota.as_ref().map(|quota| quota.used.into()));
            }
            WebDavProperty::SyncToken => self.resources().await?.sync_token().into(),
            WebDavProperty::GetCTag => DavValue::ETag(self.resources().await?.highest_change_id),
            WebDavProperty::Group => DavValue::Null,
            WebDavProperty::CurrentUserPrivilegeSet => {
                if self.request.access_token.is_member(self.account_id) {
                    Privilege::all(matches!(
                        self.collection,
                        Collection::Calendar | Collection::CalendarEvent
                    ))
                } else {
                    vec![Privilege::Read]
                }
                .into()
            }
            _ => return Ok(None),
        }))
    }

    async fn principal_property(
        &self,
        property: &PrincipalProperty,
    ) -> crate::Result<Option<DavValue>> {
        Ok(Some(match property {
            PrincipalProperty::AlternateURISet
            | PrincipalProperty::GroupMemberSet
            | PrincipalProperty::GroupMembership => DavValue::Null,
            PrincipalProperty::PrincipalURL => vec![self.account.principal_href()].into(),
            PrincipalProperty::CalendarHomeSet => self.home_set(DavResourceName::Cal).await?,
            PrincipalProperty::AddressbookHomeSet => self.home_set(DavResourceName::Card).await?,
            PrincipalProperty::PrincipalAddress => return Ok(None),
            PrincipalProperty::CalendarUserAddressSet => self.calendar_user_addresses().into(),
            PrincipalProperty::EmailAddressSet => self
                .addresses
                .iter()
                .cloned()
                .map(EmailAddress)
                .collect::<Vec<_>>()
                .into(),
            PrincipalProperty::CalendarUserType => match self.account.resource_kind() {
                Some(ResourceKind::Room) => "ROOM",
                Some(ResourceKind::Equipment) => "RESOURCE",
                None if self.account.is_user_account() => "INDIVIDUAL",
                None => "GROUP",
            }
            .into(),
            PrincipalProperty::ScheduleInboxURL => self.scheduling_href("inbox"),
            PrincipalProperty::ScheduleOutboxURL => self.scheduling_href("outbox"),
        }))
    }

    async fn resources(&self) -> trc::Result<Arc<GroupwareResources>> {
        self.request
            .groupware_resources(self.account_id, self.collection.into())
            .await
    }

    async fn home_set(&self, resource_name: DavResourceName) -> crate::Result<DavValue> {
        Ok(self
            .request
            .home_set(self.account, resource_name)
            .await
            .caused_by(trc::location!())?
            .into())
    }

    fn calendar_user_addresses(&self) -> CalendarUserAddresses {
        let (preferred, aliases) = self
            .addresses
            .split_first()
            .map_or((self.account.name(), [].as_slice()), |(first, aliases)| {
                (first.as_str(), aliases)
            });
        let mut others = Vec::with_capacity(aliases.len() + 1);
        others.extend(aliases.iter().map(|alias| Href(format!("mailto:{alias}"))));
        others.push(self.account.principal_href());

        CalendarUserAddresses {
            preferred: Href(format!("mailto:{preferred}")),
            others: List(others),
        }
    }

    fn scheduling_href(&self, folder: &str) -> DavValue {
        let Href(mut href) = self.account.href(DavResourceName::Scheduling);
        href.push_str(folder);
        href.push('/');
        vec![Href(href)].into()
    }
}

trait PrincipalProps {
    fn principal_props(&self, include: Option<&[DavProperty]>) -> Vec<DavProperty>;
}

impl PrincipalProps for Collection {
    fn principal_props(&self, include: Option<&[DavProperty]>) -> Vec<DavProperty> {
        if *self == Collection::Principal {
            vec![
                DavProperty::WebDav(WebDavProperty::DisplayName),
                DavProperty::WebDav(WebDavProperty::ResourceType),
                DavProperty::WebDav(WebDavProperty::SupportedReportSet),
                DavProperty::WebDav(WebDavProperty::CurrentUserPrincipal),
                DavProperty::WebDav(WebDavProperty::PrincipalCollectionSet),
                DavProperty::Principal(PrincipalProperty::AlternateURISet),
                DavProperty::Principal(PrincipalProperty::PrincipalURL),
                DavProperty::Principal(PrincipalProperty::GroupMemberSet),
                DavProperty::Principal(PrincipalProperty::GroupMembership),
            ]
        } else {
            let mut props = vec![
                DavProperty::WebDav(WebDavProperty::DisplayName),
                DavProperty::WebDav(WebDavProperty::ResourceType),
                DavProperty::WebDav(WebDavProperty::SupportedReportSet),
            ];

            if let Some(include) = include {
                for prop in include {
                    if !prop.is_all_prop() && !props.contains(prop) {
                        props.push(prop.clone());
                    }
                }
            } else {
                props.extend([
                    DavProperty::WebDav(WebDavProperty::CurrentUserPrincipal),
                    DavProperty::WebDav(WebDavProperty::SyncToken),
                    DavProperty::WebDav(WebDavProperty::Owner),
                    DavProperty::WebDav(WebDavProperty::PrincipalCollectionSet),
                    DavProperty::WebDav(WebDavProperty::QuotaAvailableBytes),
                    DavProperty::WebDav(WebDavProperty::QuotaUsedBytes),
                ]);
            }

            props
        }
    }
}
