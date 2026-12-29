/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{
    DavError,
    common::{DavQuery, DavQueryResource, QueryOptions, uri::UriResource},
    request::DavRequest,
};
use dav_proto::schema::{
    property::{DavProperty, WebDavProperty},
    request::{PrincipalMatch, PropFind},
    response::MultiStatus,
};
use http_proto::HttpResponse;
use hyper::StatusCode;
use store::roaring::RoaringBitmap;
use types::collection::Collection;

impl DavRequest<'_> {
    pub(crate) async fn handle_principal_match(
        &self,
        mut request: PrincipalMatch,
    ) -> crate::Result<HttpResponse> {
        let resource = self.validate_uri(self.headers.uri).await?;

        match resource.collection {
            Collection::AddressBook | Collection::Calendar | Collection::FileNode => {
                if request.properties.is_empty() {
                    request
                        .properties
                        .push(DavProperty::WebDav(WebDavProperty::Owner));
                }
                if let Some(account_id) = resource.account_id {
                    self.enforce_propfind_permission(resource.collection)?;
                    return self
                        .handle_dav_query(DavQuery {
                            resource: DavQueryResource::Uri(UriResource {
                                collection: resource.collection,
                                account_id,
                                resource: resource.resource,
                            }),
                            options: QueryOptions {
                                uri: self.headers.uri,
                                depth: usize::MAX,
                                vcard_version: None,
                                ..QueryOptions::new(
                                    PropFind::Prop(request.properties),
                                    self.headers,
                                )
                            },
                        })
                        .await;
                }
            }
            Collection::Principal => {}
            _ => return Err(DavError::Code(StatusCode::METHOD_NOT_ALLOWED)),
        }

        let mut response = MultiStatus::default();
        if request.properties.is_empty() {
            request
                .properties
                .push(DavProperty::WebDav(WebDavProperty::DisplayName));
        }
        let request = PropFind::Prop(request.properties);
        self.prepare_principal_propfind_response(
            resource.collection,
            RoaringBitmap::from_iter(self.access_token.all_ids()).into_iter(),
            &request,
            self.headers.ret,
            &mut response,
        )
        .await?;
        Ok(HttpResponse::new(StatusCode::MULTI_STATUS).with_xml_body(response.into_xml()))
    }
}
