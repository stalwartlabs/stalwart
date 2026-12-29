/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{
    DavError,
    common::{DavCollection, DavQuery, uri::UriResource},
    principal::AccountHrefs,
    request::DavRequest,
};
use dav_proto::{
    Depth,
    schema::{
        property::{DavProperty, PrincipalProperty, ResourceType, WebDavProperty},
        request::{DavPropertyValue, PropFind},
        response::{BaseCondition, MultiStatus, PropStat, Response},
    },
};
use groupware::DavResourceName;
use http_proto::HttpResponse;
use hyper::StatusCode;
use registry::schema::{enums::Permission, prelude::ObjectType};
use std::borrow::Cow;
use store::{registry::RegistryQuery, roaring::RoaringBitmap};
use trc::AddContext;
use types::collection::Collection;

impl DavRequest<'_> {
    pub(crate) async fn handle_propfind_request(
        &self,
        request: PropFind,
    ) -> crate::Result<HttpResponse> {
        let resource = self.validate_uri(self.headers.uri).await?;

        let return_children = match self.headers.depth {
            Depth::One | Depth::None => true,
            Depth::Zero => false,
            Depth::Infinity => match resource.collection {
                Collection::Principal => true,
                Collection::Calendar | Collection::AddressBook
                    if resource.account_id.is_some() && resource.resource.is_some() =>
                {
                    true
                }
                Collection::CalendarEventNotification if resource.account_id.is_some() => true,
                _ => {
                    return Err(DavError::forbidden(BaseCondition::PropFindFiniteDepth));
                }
            },
        };

        if let Some(account_id) = resource.account_id {
            match resource.collection {
                Collection::FileNode
                | Collection::Calendar
                | Collection::AddressBook
                | Collection::CalendarEventNotification => {
                    self.enforce_propfind_permission(resource.collection)?;

                    self.handle_dav_query(DavQuery::propfind(
                        UriResource::new_owned(resource.collection, account_id, resource.resource),
                        request,
                        self.headers,
                    ))
                    .await
                }
                Collection::Principal => {
                    if !self.access_token.is_member(account_id)
                        && !self.access_token.may_query_any_account()
                        && self
                            .server
                            .try_account(account_id)
                            .await
                            .caused_by(trc::location!())?
                            .is_none_or(|account| !account.is_same_tenant(self.access_token))
                    {
                        return Err(DavError::Code(StatusCode::NOT_FOUND));
                    }

                    let mut response = MultiStatus::default();

                    if resource.resource.is_some() {
                        response.add_response(Response::new_status(
                            self.headers.uri,
                            StatusCode::NOT_FOUND,
                        ));
                    } else if self.access_token.has_account_access(account_id)
                        || (self.server.core.groupware.allow_directory_query
                            && self
                                .access_token
                                .has_permission(Permission::DavPrincipalList))
                        || self
                            .access_token
                            .has_permission(Permission::SysAccountQuery)
                    {
                        self.prepare_principal_propfind_response(
                            Collection::Principal,
                            [account_id].into_iter(),
                            &request,
                            self.headers.ret,
                            &mut response,
                        )
                        .await?;
                    } else {
                        response.add_response(Response::new_status(
                            self.headers.uri,
                            StatusCode::FORBIDDEN,
                        ));
                    }

                    Ok(HttpResponse::new(StatusCode::MULTI_STATUS)
                        .with_xml_body(response.into_xml()))
                }
                _ => Err(DavError::Code(StatusCode::METHOD_NOT_ALLOWED)),
            }
        } else {
            let mut response = MultiStatus::default();

            if !self.headers.depth_no_root {
                self.add_base_collection_response(&request, resource.collection, &mut response)
                    .await?;
            }

            if return_children {
                let ids = if !matches!(resource.collection, Collection::Principal) {
                    self.enforce_propfind_permission(resource.collection)?;
                    RoaringBitmap::from_iter(
                        self.access_token.all_ids_by_collection(resource.collection),
                    )
                } else if (self.server.core.groupware.allow_directory_query
                    && self
                        .access_token
                        .has_permission(Permission::DavPrincipalList))
                    || self
                        .access_token
                        .has_permission(Permission::SysAccountQuery)
                {
                    let query = RegistryQuery::new(ObjectType::Account);
                    // SPDX-SnippetBegin
                    // SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
                    // SPDX-License-Identifier: LicenseRef-SEL
                    #[cfg(feature = "enterprise")]
                    let query = query.with_tenant(self.access_token.tenant_id());
                    // SPDX-SnippetEnd
                    self.server
                        .registry()
                        .query::<RoaringBitmap>(query)
                        .await
                        .caused_by(trc::location!())?
                } else {
                    RoaringBitmap::from_iter(self.access_token.all_ids())
                };

                self.prepare_principal_propfind_response(
                    resource.collection,
                    ids.into_iter(),
                    &request,
                    self.headers.ret,
                    &mut response,
                )
                .await?;
            }

            Ok(HttpResponse::new(StatusCode::MULTI_STATUS).with_xml_body(response.into_xml()))
        }
    }

    async fn add_base_collection_response(
        &self,
        request: &PropFind,
        collection: Collection,
        response: &mut MultiStatus,
    ) -> trc::Result<()> {
        let properties = match request {
            PropFind::PropName => {
                response.add_response(Response::new_propstat(
                    DavResourceName::from(collection).collection_path(),
                    vec![PropStat::new_list(vec![
                        DavPropertyValue::empty(DavProperty::WebDav(WebDavProperty::ResourceType)),
                        DavPropertyValue::empty(DavProperty::WebDav(
                            WebDavProperty::CurrentUserPrincipal,
                        )),
                        DavPropertyValue::empty(DavProperty::WebDav(
                            WebDavProperty::SupportedReportSet,
                        )),
                    ])],
                ));
                return Ok(());
            }
            PropFind::AllProp(include) => {
                let mut props = Vec::with_capacity(include.len() + 2);
                props.extend([
                    DavProperty::WebDav(WebDavProperty::ResourceType),
                    DavProperty::WebDav(WebDavProperty::SupportedReportSet),
                ]);
                for prop in include {
                    if !props.contains(prop) {
                        props.push(prop.clone());
                    }
                }
                Cow::Owned(props)
            }
            PropFind::Prop(items) => Cow::Borrowed(items.as_slice()),
        };

        let mut fields = Vec::with_capacity(properties.len());
        let mut fields_not_found = Vec::new();
        let account_info = self
            .server
            .account(self.access_token.account_id())
            .await
            .caused_by(trc::location!())?;

        for prop in properties.iter() {
            response.set_namespace(prop.namespace());
            match prop {
                DavProperty::WebDav(WebDavProperty::ResourceType) => {
                    fields.push(DavPropertyValue::new(
                        prop.clone(),
                        vec![ResourceType::Collection],
                    ));
                }
                DavProperty::WebDav(WebDavProperty::CurrentUserPrincipal) => {
                    fields.push(DavPropertyValue::new(
                        prop.clone(),
                        vec![account_info.principal_href()],
                    ));
                }
                DavProperty::Principal(PrincipalProperty::CalendarHomeSet) => {
                    let hrefs = self
                        .home_set(&account_info, DavResourceName::Cal)
                        .await
                        .caused_by(trc::location!())?;

                    fields.push(DavPropertyValue::new(prop.clone(), hrefs));
                }
                DavProperty::Principal(PrincipalProperty::AddressbookHomeSet) => {
                    let hrefs = self
                        .home_set(&account_info, DavResourceName::Card)
                        .await
                        .caused_by(trc::location!())?;

                    fields.push(DavPropertyValue::new(prop.clone(), hrefs));
                }
                DavProperty::WebDav(WebDavProperty::SupportedReportSet) => {
                    fields.push(DavPropertyValue::new(prop.clone(), collection.report_set()));
                    response.set_namespace(collection.namespace());
                }
                _ => {
                    fields_not_found.push(DavPropertyValue::empty(prop.clone()));
                }
            }
        }

        let mut prop_stat = Vec::with_capacity(2);

        if !fields.is_empty() {
            prop_stat.push(PropStat::new_list(fields));
        }

        if !fields_not_found.is_empty() {
            prop_stat.push(PropStat::new_list(fields_not_found).with_status(StatusCode::NOT_FOUND));
        }

        response.add_response(Response::new_propstat(
            DavResourceName::from(collection).collection_path(),
            prop_stat,
        ));

        Ok(())
    }
}
