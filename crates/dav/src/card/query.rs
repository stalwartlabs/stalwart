/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::filter::CardFilterPlan;
use crate::{
    DavError,
    common::{
        DavQuery,
        search::{QueryScope, TextIndex},
    },
    request::DavRequest,
};
use calcard::vcard::{ArchivedVCard, VCardProperty, VCardVersion};
use common::DavResourcePath;
use dav_proto::schema::{
    property::CardDavPropertyName, request::AddressbookQuery, response::MultiStatus,
};
use http_proto::HttpResponse;
use hyper::StatusCode;
use std::fmt::Write;
use store::write::SearchIndex;
use types::{acl::Acl, collection::SyncCollection};
use utils::map::bitmap::Bitmap;

impl DavRequest<'_> {
    pub(crate) async fn handle_card_query_request(
        &self,
        request: AddressbookQuery,
    ) -> crate::Result<HttpResponse> {
        let resource_ = self.request_uri().await?;
        let account_id = resource_.account_id;
        let resources = self
            .groupware_resources(account_id, SyncCollection::AddressBook)
            .await?;
        let Some(resource) = resources.by_path(
            resource_
                .resource
                .ok_or(DavError::Code(StatusCode::METHOD_NOT_ALLOWED))?,
        ) else {
            return Ok(HttpResponse::new(StatusCode::MULTI_STATUS)
                .with_xml_body(MultiStatus::not_found(self.headers.uri).into_xml()));
        };

        let is_owner = self.access_token.is_member(account_id);
        let read_items = Bitmap::from_iter([Acl::ReadItems]);
        let is_visible = |item: &DavResourcePath<'_>| {
            is_owner
                || resources.is_shared_item(&item.resource, self.access_token, &read_items, false)
        };
        let scope = if resource.is_container() {
            QueryScope::new(
                resources
                    .children(resource.document_id())
                    .filter(is_visible),
            )
        } else {
            QueryScope::new(std::iter::once(resource).filter(is_visible))
        };

        let candidates = request
            .filter
            .candidates(&scope, TextIndex::new(self.server, SearchIndex::Contacts));
        let items = scope
            .resolve(
                self.server,
                SearchIndex::Contacts,
                account_id,
                candidates,
                &resources,
            )
            .await;

        self.handle_dav_query(DavQuery::addressbook_query(request, items, self.headers))
            .await
    }
}

pub(crate) trait PartialVCard {
    fn write_partial(&self, props: &[CardDavPropertyName], version: VCardVersion, out: &mut String);
}

impl PartialVCard for ArchivedVCard {
    fn write_partial(
        &self,
        props: &[CardDavPropertyName],
        version: VCardVersion,
        out: &mut String,
    ) {
        if !props.is_empty() {
            let _ = write!(out, "BEGIN:VCARD\r\n");

            for entry in self.entries.iter() {
                for item in props {
                    if entry.name == item.name
                        && item.group.as_deref().is_none_or(|group| {
                            entry
                                .group
                                .as_ref()
                                .is_some_and(|entry_group| entry_group.eq_ignore_ascii_case(group))
                        })
                    {
                        if item.name != VCardProperty::Version {
                            let _ = entry.write_with_value(out, !item.no_value, version);
                        } else {
                            let _ = write!(out, "VERSION:{version}\r\n");
                        }
                        break;
                    }
                }
            }
            let _ = write!(out, "END:VCARD\r\n");
        } else {
            let _ = self.write_to(out, version);
        }
    }
}
