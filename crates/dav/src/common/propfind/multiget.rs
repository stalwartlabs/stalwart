/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::{PropFindItem, QueryCollections, data::PropFindData};
use crate::{DavError, common::uri::canonical_dav_uri, request::DavRequest};
use dav_proto::schema::{
    request::Hrefs,
    response::{MultiStatus, Response},
};
use groupware::calendar::privacy::{CachedEventPrivacy, EventPrivacy};
use hyper::StatusCode;
use std::borrow::Cow;
use store::{
    ahash::{AHashMap, AHashSet},
    roaring::RoaringBitmap,
};
use trc::AddContext;

impl DavRequest<'_> {
    pub(super) async fn select_multiget(
        &self,
        collections: QueryCollections,
        hrefs: &Hrefs,
        data: &mut PropFindData,
        response: &mut MultiStatus,
    ) -> crate::Result<Vec<PropFindItem>> {
        let mut items = Vec::with_capacity(hrefs.len());
        let mut shared_containers: AHashMap<u32, RoaringBitmap> = AHashMap::new();
        let mut seen_hrefs = AHashSet::with_capacity(hrefs.len());
        let mut seen_items = AHashSet::with_capacity(hrefs.len());

        for href in hrefs.iter() {
            if !seen_hrefs.insert(href) {
                continue;
            }
            let uri = canonical_dav_uri(href).unwrap_or(Cow::Borrowed(href));
            let uri = match self
                .validate_uri(&uri)
                .await
                .and_then(|uri| uri.into_owned_uri())
            {
                Ok(uri) => uri,
                Err(DavError::Code(code)) => {
                    response.add_response(Response::new_status(href, code));
                    continue;
                }
                Err(err) => return Err(err),
            };

            let account_id = uri.account_id;
            let is_member = self.access_token.is_member(account_id);
            let resources = data
                .resources(self, account_id, collections.sync, 0)
                .await
                .caused_by(trc::location!())?;
            let Some(resource) = uri
                .resource
                .and_then(|path| resources.by_path(path))
                .filter(|resource| {
                    is_member
                        || resource
                            .resource
                            .event_privacy()
                            .is_none_or(|privacy| privacy != EventPrivacy::Secret)
                })
            else {
                response.add_response(Response::new_status(href, StatusCode::NOT_FOUND));
                continue;
            };

            let refusal = if resource.is_container() {
                Some("Multiget not allowed for collections")
            } else if !is_member
                && !resource.parent_id().is_some_and(|parent_id| {
                    shared_containers
                        .entry(account_id)
                        .or_insert_with(|| self.shared_containers(&resources, collections))
                        .contains(parent_id)
                })
            {
                Some("Not enough permissions to access this shared resource")
            } else {
                None
            };
            if let Some(refusal) = refusal {
                response.add_response(
                    Response::new_status(href, StatusCode::FORBIDDEN)
                        .with_response_description(refusal),
                );
            } else if seen_items.insert((account_id, resource.parent_id(), resource.document_id()))
            {
                items.push(PropFindItem::new(
                    resources.format_resource(resource),
                    account_id,
                    resource,
                ));
            }
        }

        Ok(items)
    }
}
