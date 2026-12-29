/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::{
    DavCollection,
    dead::{DeadPatch, DeadTarget, DeadWrite, DisplayName},
};
use crate::{PropStatBuilder, request::DavRequest};
use common::Server;
use dav_proto::{
    Return,
    schema::{
        property::DavProperty,
        request::{DavPropertyValue, PropertyUpdate, PropertyUpdateOp},
        response::{Href, MultiStatus, Response},
    },
};
use http_proto::HttpResponse;
use hyper::StatusCode;
use store::write::BatchBuilder;
use trc::AddContext;
use types::collection::Collection;

pub(crate) trait ClearProperty {
    fn clear_property(&mut self, personal_id: u32, property: &DavProperty) -> bool;
}

pub(crate) struct PropertyPatch {
    pub account_id: u32,
    pub document_id: u32,
    pub batch: BatchBuilder,
    ops: Vec<PropertyUpdateOp>,
    dead: DeadPatch,
    items: PropStatBuilder,
}

impl PropertyPatch {
    pub fn new(
        account_id: u32,
        document_id: u32,
        mut request: PropertyUpdate,
        display_name: DisplayName,
    ) -> Self {
        PropertyPatch {
            account_id,
            document_id,
            batch: BatchBuilder::new(),
            dead: DeadPatch::take(&mut request.ops, display_name),
            ops: request.ops,
            items: PropStatBuilder::default(),
        }
    }

    pub fn has_live_changes(&self) -> bool {
        !self.ops.is_empty()
    }

    pub fn has_errors(&self) -> bool {
        self.items.has_errors()
    }

    pub fn apply_live<T: ClearProperty>(
        &mut self,
        object: &mut T,
        personal_id: u32,
        mut set_property: impl FnMut(&mut T, DavPropertyValue, &mut PropStatBuilder),
    ) {
        for op in std::mem::take(&mut self.ops) {
            match op {
                PropertyUpdateOp::Set(value) => set_property(object, value, &mut self.items),
                PropertyUpdateOp::Remove(property) => {
                    if object.clear_property(personal_id, &property) {
                        self.items.insert_ok(property);
                    } else {
                        self.items.insert_error_with_description(
                            property,
                            StatusCode::CONFLICT,
                            "Property cannot be deleted",
                        );
                    }
                }
            }
        }
    }

    pub async fn apply_dead(
        &mut self,
        server: &Server,
        target: DeadTarget,
    ) -> trc::Result<Option<DeadWrite>> {
        let mut dead_write = std::mem::take(&mut self.dead)
            .apply(server, target, &mut self.items)
            .await
            .caused_by(trc::location!())?;
        if !self.items.has_errors()
            && let Some(write) = dead_write
                .as_mut()
                .and_then(|dead_write| dead_write.write.take())
        {
            write
                .build(self.document_id.into(), &mut self.batch)
                .caused_by(trc::location!())?;
        }
        Ok(dead_write)
    }
}

impl DavRequest<'_> {
    pub(crate) async fn commit_property_patch(
        &self,
        patch: PropertyPatch,
        collection: Collection,
        href: impl Into<Href>,
        etag: String,
    ) -> crate::Result<HttpResponse> {
        let PropertyPatch {
            batch, mut items, ..
        } = patch;
        let is_success = !items.has_errors();
        if !is_success {
            items.fail_dependencies();
        } else if !batch.is_empty() {
            self.server
                .commit_batch(batch)
                .await
                .caused_by(trc::location!())?;
        }

        if self.headers.ret != Return::Minimal || !is_success {
            let namespaces = items.namespaces();
            Ok(HttpResponse::new(StatusCode::MULTI_STATUS)
                .with_xml_body(
                    MultiStatus::new([Response::new_propstat(href, items.build())])
                        .with_namespace(collection.namespace())
                        .with_namespaces(namespaces)
                        .into_xml(),
                )
                .with_etag(etag))
        } else {
            Ok(HttpResponse::new(StatusCode::NO_CONTENT).with_etag(etag))
        }
    }
}
