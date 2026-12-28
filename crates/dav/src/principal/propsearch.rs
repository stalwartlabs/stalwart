/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::request::DavRequest;
use dav_proto::{
    Return,
    schema::{
        property::{DavProperty, PrincipalProperty, WebDavProperty},
        request::{FilterTest, PrincipalPropertySearch, PropFind},
        response::MultiStatus,
    },
};
use groupware::strip_mailto_scheme;
use http_proto::HttpResponse;
use hyper::StatusCode;
use registry::schema::prelude::{AccountType, ObjectType, Permission, Property, ResourceKind};
use store::{registry::RegistryQuery, roaring::RoaringBitmap};
use trc::AddContext;
use types::collection::Collection;

impl DavRequest<'_> {
    pub(crate) async fn handle_principal_property_search(
        &self,
        mut request: PrincipalPropertySearch,
    ) -> crate::Result<HttpResponse> {
        let mut matches: Option<RoaringBitmap> = None;
        'outer: for search in &request.property_search {
            for property in &search.properties {
                if request.test == FilterTest::AllOf
                    && matches.as_ref().is_some_and(RoaringBitmap::is_empty)
                {
                    break 'outer;
                }
                let ids = self
                    .principal_property_matches(property, &search.match_)
                    .await?;
                matches = Some(match (matches, request.test) {
                    (None, _) => ids,
                    (Some(current), FilterTest::AllOf) => current & ids,
                    (Some(current), FilterTest::AnyOf) => current | ids,
                });
            }
        }

        let mut response = MultiStatus::default();
        if let Some(mut ids) = matches {
            if !self.server.core.groupware.allow_directory_query
                && !self
                    .access_token
                    .has_permission(Permission::SysAccountQuery)
            {
                ids &= RoaringBitmap::from_iter(self.access_token.all_ids());
            }

            if !ids.is_empty() {
                if request.properties.is_empty() {
                    request
                        .properties
                        .push(DavProperty::WebDav(WebDavProperty::DisplayName));
                }
                let request = PropFind::Prop(request.properties);
                self.prepare_principal_propfind_response(
                    Collection::Principal,
                    ids.into_iter(),
                    &request,
                    Return::Default,
                    &mut response,
                )
                .await?;
            }
        }

        Ok(HttpResponse::new(StatusCode::MULTI_STATUS).with_xml_body(response.into_xml()))
    }

    #[cfg_attr(not(feature = "enterprise"), allow(unused_variables))]
    pub(crate) async fn principal_property_matches(
        &self,
        property: &DavProperty,
        text: &str,
    ) -> crate::Result<RoaringBitmap> {
        let text = match property {
            DavProperty::WebDav(WebDavProperty::DisplayName) => text.trim(),
            DavProperty::Principal(PrincipalProperty::CalendarUserAddressSet) => {
                let address = strip_mailto_scheme(text.trim());
                if address.contains('@') {
                    let mut matches = RoaringBitmap::new();
                    if let Some(account_id) = self
                        .server
                        .account_id_from_email(address, false)
                        .await
                        .caused_by(trc::location!())?
                    {
                        // SPDX-SnippetBegin
                        // SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
                        // SPDX-License-Identifier: LicenseRef-SEL
                        #[cfg(feature = "enterprise")]
                        let is_allowed = self.access_token.tenant_id().is_none()
                            || self
                                .server
                                .account(account_id)
                                .await
                                .caused_by(trc::location!())?
                                .id_tenant
                                == self.access_token.tenant_id();
                        // SPDX-SnippetEnd
                        #[cfg(not(feature = "enterprise"))]
                        let is_allowed = true;
                        if is_allowed {
                            matches.insert(account_id);
                        }
                    }
                    return Ok(matches);
                }
                address
            }
            DavProperty::Principal(PrincipalProperty::CalendarUserType) => {
                let Some((property, value)) = hashify::map_ignore_case!(
                    text.trim().as_bytes(),
                    (Property, u16),
                    b"INDIVIDUAL" => (Property::Type, AccountType::User as u16),
                    b"GROUP" => (Property::Type, AccountType::Group as u16),
                    b"ROOM" => (Property::Kind, ResourceKind::Room as u16),
                    b"RESOURCE" => (Property::Kind, ResourceKind::Equipment as u16),
                ) else {
                    return Ok(RoaringBitmap::new());
                };
                let query = RegistryQuery::new(ObjectType::Account);
                // SPDX-SnippetBegin
                // SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
                // SPDX-License-Identifier: LicenseRef-SEL
                #[cfg(feature = "enterprise")]
                let query = query.with_tenant(self.access_token.tenant_id());
                // SPDX-SnippetEnd
                return self
                    .server
                    .registry()
                    .query::<RoaringBitmap>(query.equal(*property, *value))
                    .await
                    .caused_by(trc::location!())
                    .map_err(Into::into);
            }
            _ => return Ok(RoaringBitmap::new()),
        };

        if text.is_empty() {
            return Ok(RoaringBitmap::new());
        }

        let query = RegistryQuery::new(ObjectType::Account);
        // SPDX-SnippetBegin
        // SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
        // SPDX-License-Identifier: LicenseRef-SEL
        #[cfg(feature = "enterprise")]
        let query = query.with_tenant(self.access_token.tenant_id());
        // SPDX-SnippetEnd
        self.server
            .registry()
            .query::<RoaringBitmap>(query.text(Property::Text, text))
            .await
            .caused_by(trc::location!())
            .map_err(Into::into)
    }
}
