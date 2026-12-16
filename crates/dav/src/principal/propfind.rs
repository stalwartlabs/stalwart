/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::CurrentUserPrincipal;
use crate::{
    DavResourceName,
    common::{
        propfind::{PropFindRequestHandler, SyncTokenUrn},
        quoted_etag,
    },
};
use common::{
    Server,
    auth::{AccessToken, AccountCache},
};
use dav_proto::{
    Return,
    schema::{
        Namespace,
        property::{
            DavProperty, DavValue, PrincipalProperty, Privilege, ReportSet, ResourceType,
            WebDavProperty,
        },
        request::{DavPropertyValue, PropFind},
        response::{EmailAddress, Href, MultiStatus, PropStat, Response},
    },
};
use groupware::RFC_3986;
use groupware::cache::GroupwareCache;
use hyper::StatusCode;
use registry::schema::enums::ResourceKind;
use std::borrow::Cow;
use trc::AddContext;
use types::collection::Collection;

pub(crate) trait PrincipalPropFind: Sync + Send {
    fn prepare_principal_propfind_response(
        &self,
        access_token: &AccessToken,
        collection: Collection,
        documents: impl Iterator<Item = u32> + Sync + Send,
        request: &PropFind,
        ret: Return,
        response: &mut MultiStatus,
    ) -> impl Future<Output = crate::Result<()>> + Send;

    fn expand_principal(
        &self,
        access_token: &AccessToken,
        account_id: u32,
        propfind: &PropFind,
    ) -> impl Future<Output = crate::Result<Option<Response>>> + Send;

    fn owner_href(
        &self,
        account_info: &AccountCache,
        account_id: u32,
    ) -> impl Future<Output = trc::Result<Href>> + Send;
}

impl PrincipalPropFind for Server {
    async fn prepare_principal_propfind_response(
        &self,
        access_token: &AccessToken,
        collection: Collection,
        account_ids: impl Iterator<Item = u32> + Sync + Send,
        request: &PropFind,
        ret: Return,
        response: &mut MultiStatus,
    ) -> crate::Result<()> {
        let access_account_info = self
            .account(access_token.account_id())
            .await
            .caused_by(trc::location!())?;
        let properties = match request {
            PropFind::PropName => {
                let props = all_props(collection, None);
                for property in &props {
                    response.set_namespace(property.namespace());
                }
                for account_id in account_ids {
                    response.add_response(Response::new_propstat(
                        self.owner_href(&access_account_info, account_id)
                            .await
                            .caused_by(trc::location!())?,
                        vec![PropStat::new_list(
                            props.iter().cloned().map(DavPropertyValue::empty).collect(),
                        )],
                    ));
                }
                return Ok(());
            }
            PropFind::AllProp(items) => Cow::Owned(all_props(collection, items.as_slice().into())),
            PropFind::Prop(items) => Cow::Borrowed(items),
        };
        for property in properties.as_slice() {
            response.set_namespace(property.namespace());
        }
        let is_principal = match collection {
            Collection::AddressBook | Collection::ContactCard => {
                response.set_namespace(Namespace::CardDav);
                false
            }
            Collection::Calendar
            | Collection::CalendarEvent
            | Collection::CalendarEventNotification => {
                response.set_namespace(Namespace::CalDav);
                false
            }
            Collection::Principal => true,
            _ => false,
        };
        let base_path = DavResourceName::from(collection).base_path();
        let needs_quota = properties.iter().any(|property| {
            matches!(
                property,
                DavProperty::WebDav(
                    WebDavProperty::QuotaAvailableBytes | WebDavProperty::QuotaUsedBytes
                )
            )
        });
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
            let mut fields = Vec::with_capacity(properties.len());
            let mut fields_not_found = Vec::new();

            let Some(account) = self
                .try_account(account_id)
                .await
                .caused_by(trc::location!())?
            else {
                continue;
            };
            if !account.is_same_tenant(access_token)
                && !access_token.is_member(account_id)
                && !access_token.may_query_any_account()
            {
                continue;
            }

            // Fetch quota
            let quota = if needs_quota {
                self.dav_quota(account_id)
                    .await
                    .caused_by(trc::location!())?
            } else {
                Default::default()
            };

            addresses.clear();
            if needs_addresses {
                self.push_email_addresses(&account.addresses, &mut addresses)
                    .await
                    .caused_by(trc::location!())?;
            }

            for property in properties.as_slice() {
                match property {
                    DavProperty::WebDav(dav_property) => match dav_property {
                        WebDavProperty::DisplayName => {
                            fields.push(DavPropertyValue::new(
                                property.clone(),
                                account.description().unwrap_or(account.name()).to_string(),
                            ));
                        }
                        WebDavProperty::ResourceType => {
                            let resource_type = if !is_principal {
                                vec![ResourceType::Collection]
                            } else {
                                vec![ResourceType::Principal, ResourceType::Collection]
                            };

                            fields.push(DavPropertyValue::new(property.clone(), resource_type));
                        }
                        WebDavProperty::SupportedReportSet => {
                            let reports = match collection {
                                Collection::Principal => ReportSet::principal(),
                                Collection::Calendar | Collection::CalendarEvent => {
                                    ReportSet::calendar()
                                }
                                Collection::AddressBook | Collection::ContactCard => {
                                    ReportSet::addressbook()
                                }
                                _ => ReportSet::file(),
                            };

                            fields.push(DavPropertyValue::new(property.clone(), reports));
                        }
                        WebDavProperty::CurrentUserPrincipal => {
                            fields.push(DavPropertyValue::new(
                                property.clone(),
                                vec![access_account_info.current_user_principal()],
                            ));
                        }
                        WebDavProperty::QuotaAvailableBytes if !is_principal => {
                            if let Some(available) = quota.available {
                                fields.push(DavPropertyValue::new(property.clone(), available));
                            } else {
                                fields_not_found.push(DavPropertyValue::empty(property.clone()));
                            }
                        }
                        WebDavProperty::QuotaUsedBytes if !is_principal => {
                            fields.push(DavPropertyValue::new(property.clone(), quota.used));
                        }
                        WebDavProperty::SyncToken if !is_principal => {
                            let sync_token = self
                                .fetch_groupware_resources(
                                    access_token.account_id(),
                                    account_id,
                                    collection.into(),
                                )
                                .await
                                .caused_by(trc::location!())?
                                .sync_token();

                            fields.push(DavPropertyValue::new(property.clone(), sync_token));
                        }
                        WebDavProperty::GetCTag if !is_principal => {
                            let ctag = self
                                .fetch_groupware_resources(
                                    access_token.account_id(),
                                    account_id,
                                    collection.into(),
                                )
                                .await
                                .caused_by(trc::location!())?
                                .highest_change_id;

                            fields.push(DavPropertyValue::new(
                                property.clone(),
                                DavValue::String(quoted_etag(ctag)),
                            ));
                        }
                        WebDavProperty::Owner => {
                            fields.push(DavPropertyValue::new(
                                property.clone(),
                                vec![Href(format!(
                                    "{}/{}/",
                                    DavResourceName::Principal.base_path(),
                                    percent_encoding::utf8_percent_encode(account.name(), RFC_3986),
                                ))],
                            ));
                        }
                        WebDavProperty::Group if !is_principal => {
                            fields.push(DavPropertyValue::empty(property.clone()));
                        }
                        WebDavProperty::CurrentUserPrivilegeSet if !is_principal => {
                            fields.push(DavPropertyValue::new(
                                property.clone(),
                                if access_token.is_member(account_id) {
                                    Privilege::all(matches!(
                                        collection,
                                        Collection::Calendar | Collection::CalendarEvent
                                    ))
                                } else {
                                    vec![Privilege::Read]
                                },
                            ));
                        }
                        WebDavProperty::PrincipalCollectionSet => {
                            fields.push(DavPropertyValue::new(
                                property.clone(),
                                vec![Href(
                                    DavResourceName::Principal.collection_path().to_string(),
                                )],
                            ));
                        }
                        _ => {
                            fields_not_found.push(DavPropertyValue::empty(property.clone()));
                        }
                    },
                    DavProperty::Principal(principal_property) => match principal_property {
                        PrincipalProperty::AlternateURISet
                        | PrincipalProperty::GroupMemberSet
                        | PrincipalProperty::GroupMembership => {
                            fields.push(DavPropertyValue::empty(property.clone()));
                        }
                        PrincipalProperty::PrincipalURL => {
                            fields.push(DavPropertyValue::new(
                                property.clone(),
                                vec![Href(format!(
                                    "{}/{}/",
                                    DavResourceName::Principal.base_path(),
                                    percent_encoding::utf8_percent_encode(account.name(), RFC_3986),
                                ))],
                            ));
                        }
                        PrincipalProperty::CalendarHomeSet => {
                            let hrefs = build_home_set(
                                self,
                                access_token,
                                account.name(),
                                account_id,
                                true,
                            )
                            .await
                            .caused_by(trc::location!())?;

                            fields.push(DavPropertyValue::new(property.clone(), hrefs));
                        }
                        PrincipalProperty::AddressbookHomeSet => {
                            let hrefs = build_home_set(
                                self,
                                access_token,
                                account.name(),
                                account_id,
                                false,
                            )
                            .await
                            .caused_by(trc::location!())?;

                            fields.push(DavPropertyValue::new(property.clone(), hrefs));
                        }

                        PrincipalProperty::PrincipalAddress => {
                            fields_not_found.push(DavPropertyValue::empty(property.clone()));
                        }
                        PrincipalProperty::CalendarUserAddressSet => {
                            let mut hrefs = Vec::with_capacity(addresses.len().max(1) + 1);
                            if addresses.is_empty() {
                                hrefs.push(Href(format!("mailto:{}", account.name())));
                            }
                            hrefs.extend(
                                addresses
                                    .iter()
                                    .map(|address| Href(format!("mailto:{address}"))),
                            );
                            hrefs.push(Href(format!(
                                "{}/{}/",
                                DavResourceName::Principal.base_path(),
                                percent_encoding::utf8_percent_encode(account.name(), RFC_3986),
                            )));
                            fields.push(DavPropertyValue::new(property.clone(), hrefs));
                        }
                        PrincipalProperty::EmailAddressSet => {
                            fields.push(DavPropertyValue::new(
                                property.clone(),
                                addresses
                                    .iter()
                                    .cloned()
                                    .map(EmailAddress)
                                    .collect::<Vec<_>>(),
                            ));
                        }
                        PrincipalProperty::CalendarUserType => {
                            fields.push(DavPropertyValue::new(
                                property.clone(),
                                DavValue::String(
                                    match account.resource_kind() {
                                        Some(ResourceKind::Room) => "ROOM",
                                        Some(ResourceKind::Equipment) => "RESOURCE",
                                        None if account.is_user_account() => "INDIVIDUAL",
                                        None => "GROUP",
                                    }
                                    .to_string(),
                                ),
                            ));
                        }
                        PrincipalProperty::ScheduleInboxURL => {
                            fields.push(DavPropertyValue::new(
                                property.clone(),
                                vec![Href(format!(
                                    "{}/{}/inbox/",
                                    DavResourceName::Scheduling.base_path(),
                                    percent_encoding::utf8_percent_encode(account.name(), RFC_3986),
                                ))],
                            ));
                        }
                        PrincipalProperty::ScheduleOutboxURL => {
                            fields.push(DavPropertyValue::new(
                                property.clone(),
                                vec![Href(format!(
                                    "{}/{}/outbox/",
                                    DavResourceName::Scheduling.base_path(),
                                    percent_encoding::utf8_percent_encode(account.name(), RFC_3986),
                                ))],
                            ));
                        }
                    },
                    _ => {
                        fields_not_found.push(DavPropertyValue::empty(property.clone()));
                    }
                }
            }

            let mut prop_stats = Vec::with_capacity(2);

            if !fields_not_found.is_empty() && ret != Return::Minimal {
                prop_stats
                    .push(PropStat::new_list(fields_not_found).with_status(StatusCode::NOT_FOUND));
            }

            if !fields.is_empty() || prop_stats.is_empty() {
                prop_stats.push(PropStat::new_list(fields));
            }

            response.add_response(Response::new_propstat(
                Href(format!(
                    "{}/{}/",
                    base_path,
                    percent_encoding::utf8_percent_encode(account.name(), RFC_3986),
                )),
                prop_stats,
            ));
        }

        Ok(())
    }

    async fn expand_principal(
        &self,
        access_token: &AccessToken,
        account_id: u32,
        propfind: &PropFind,
    ) -> crate::Result<Option<Response>> {
        let mut status = MultiStatus::new(vec![]);
        self.prepare_principal_propfind_response(
            access_token,
            Collection::Principal,
            [account_id].into_iter(),
            propfind,
            Return::Default,
            &mut status,
        )
        .await?;

        Ok(status.response.0.into_iter().next())
    }

    async fn owner_href(&self, account_info: &AccountCache, account_id: u32) -> trc::Result<Href> {
        if account_info.account_id() == account_id {
            Ok(account_info.current_user_principal())
        } else if let Some(account_info) = self
            .try_account(account_id)
            .await
            .caused_by(trc::location!())?
        {
            Ok(Href(format!(
                "{}/{}/",
                DavResourceName::Principal.base_path(),
                percent_encoding::utf8_percent_encode(account_info.name(), RFC_3986),
            )))
        } else {
            Ok(Href(format!(
                "{}/_{account_id}/",
                DavResourceName::Principal.base_path(),
            )))
        }
    }
}

pub(crate) async fn build_home_set(
    server: &Server,
    access_token: &AccessToken,
    name: &str,
    account_id: u32,
    is_calendar: bool,
) -> trc::Result<Vec<Href>> {
    let (collection, resource_name) = if is_calendar {
        (Collection::Calendar, DavResourceName::Cal)
    } else {
        (Collection::AddressBook, DavResourceName::Card)
    };

    let mut hrefs = Vec::new();
    hrefs.push(Href(format!(
        "{}/{}/",
        resource_name.base_path(),
        percent_encoding::utf8_percent_encode(name, RFC_3986),
    )));

    if !server.core.groupware.assisted_discovery && account_id == access_token.account_id() {
        for account_id in access_token.all_ids_by_collection(collection) {
            if account_id != access_token.account_id() {
                let other = server
                    .account(account_id)
                    .await
                    .caused_by(trc::location!())?;

                hrefs.push(Href(format!(
                    "{}/{}/",
                    resource_name.base_path(),
                    percent_encoding::utf8_percent_encode(other.name(), RFC_3986),
                )));
            }
        }
    }

    Ok(hrefs)
}

fn all_props(collection: Collection, all_props: Option<&[DavProperty]>) -> Vec<DavProperty> {
    if collection == Collection::Principal {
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

        if let Some(include) = all_props {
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
            ]);
        }

        props
    }
}
