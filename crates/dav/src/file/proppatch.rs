/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{
    DavError, DavMethod, PropStatBuilder,
    common::{
        ExtractETag,
        dead::{DeadTarget, DisplayName},
        precondition::ResourceState,
        propfind::requested_href,
        proppatch::{ClearProperty, PropertyPatch},
    },
    file::{DavFileResource, FileETag, FileItemId},
    request::DavRequest,
};
use dav_proto::schema::{
    property::{DavProperty, DavValue, ResourceType, WebDavProperty},
    request::{DavPropertyValue, PropertyUpdate, PropertyUpdateOp},
    response::BaseCondition,
};
use groupware::file::{FileNode, storage::ModifiedTime};
use http_proto::HttpResponse;
use hyper::StatusCode;
use trc::AddContext;
use types::{
    acl::Acl,
    collection::{Collection, SyncCollection},
};

impl DavRequest<'_> {
    pub(crate) async fn handle_file_proppatch_request(
        &self,
        request: PropertyUpdate,
    ) -> crate::Result<HttpResponse> {
        let resource_ = self.request_uri().await?;
        let uri = self.headers.raw_uri;
        let account_id = resource_.account_id;
        let files = self
            .groupware_resources(account_id, SyncCollection::FileNode)
            .await?;
        let path = resource_
            .resource
            .ok_or(DavError::Code(StatusCode::NOT_FOUND))?;
        if !self.access_token.is_member(account_id) {
            files.hide_undiscoverable_for(
                self.access_token,
                path,
                StatusCode::NOT_FOUND,
                StatusCode::NOT_FOUND,
            )?;
        }
        let resource = files.map_resource::<FileItemId>(&resource_)?;
        let document_id = resource.resource.document_id;
        let href = requested_href(uri, resource.resource.is_container);

        if !request.has_changes() {
            return if self.access_token.is_member(account_id)
                || files
                    .file_acl(self.access_token, document_id)
                    .contains(Acl::Modify)
            {
                Ok(HttpResponse::new(StatusCode::NO_CONTENT))
            } else {
                Err(DavError::Code(StatusCode::FORBIDDEN))
            };
        }

        let node_ = FileNode::read(self.server, account_id, document_id)
            .await
            .caused_by(trc::location!())?
            .ok_or(DavError::Code(StatusCode::NOT_FOUND))?;
        let node = node_
            .to_unarchived::<FileNode>()
            .caused_by(trc::location!())?;
        let current_etag = node.inner.file_etag();

        if !self.access_token.is_member(account_id) {
            let acl = files.file_acl(self.access_token, document_id);
            let (mut content, mut properties) = (false, false);
            for property in request.ops.iter().map(PropertyUpdateOp::property) {
                if matches!(
                    property,
                    DavProperty::WebDav(WebDavProperty::GetContentType)
                ) {
                    content = true;
                } else {
                    properties = true;
                }
            }
            if (content && !acl.contains(Acl::ModifyItems))
                || (properties && !acl.contains(Acl::Modify))
            {
                return Err(DavError::Code(StatusCode::FORBIDDEN));
            }
        }

        self.validate_headers(
            DavMethod::PROPPATCH,
            &mut [
                ResourceState::existing(account_id, resource.collection, document_id, path)
                    .with_etag(&current_etag),
            ],
        )
        .await?;

        let mut patch = PropertyPatch::new(account_id, document_id, request, DisplayName::Stored);
        let has_live_changes = patch.has_live_changes();
        let mut new_node = node.deserialize::<FileNode>().caused_by(trc::location!())?;
        patch.apply_live(&mut new_node, account_id, |node, value, items| {
            self.apply_file_properties(node, [value], items)
        });

        let dead_write = patch
            .apply_dead(
                self.server,
                DeadTarget::item(
                    account_id,
                    Collection::FileNode,
                    document_id,
                    node.inner.metadata_kinds(),
                ),
            )
            .await?;
        if !patch.has_errors() {
            if has_live_changes {
                if let Some(dead_write) = &dead_write {
                    new_node.set_presence(dead_write.file_presence);
                }
                new_node
                    .update(
                        self.changed_by(account_id).await?,
                        node,
                        account_id,
                        document_id,
                        ModifiedTime::Keep,
                        &mut patch.batch,
                    )
                    .caused_by(trc::location!())?;
            } else if let Some(dead_write) = &dead_write
                && !patch.batch.is_empty()
            {
                new_node.stamp_metadata(dead_write.file_presence);
                new_node
                    .write_stamped_metadata(&node, account_id, document_id, &mut patch.batch)
                    .caused_by(trc::location!())?;
            }
        }
        let etag = patch.batch.etag().unwrap_or(current_etag);
        self.commit_property_patch(patch, Collection::FileNode, href, etag)
            .await
    }

    pub(crate) fn apply_file_properties(
        &self,
        file: &mut FileNode,
        properties: impl IntoIterator<Item = DavPropertyValue>,
        items: &mut PropStatBuilder,
    ) {
        for property in properties {
            match (&property.property, property.value) {
                (DavProperty::WebDav(WebDavProperty::CreationDate), DavValue::Timestamp(dt)) => {
                    file.created = dt;
                    items.insert_ok(property.property);
                }
                (DavProperty::WebDav(WebDavProperty::GetContentType), DavValue::String(name))
                    if file.file().is_some() =>
                {
                    if name.len() <= self.server.core.groupware.live_property_size {
                        if let Some(file) = file.file_mut() {
                            file.media_type = Some(name);
                        }
                        items.insert_ok(property.property);
                    } else {
                        items.insert_error_with_description(
                            property.property,
                            StatusCode::INSUFFICIENT_STORAGE,
                            "Property value is too long",
                        );
                    }
                }
                (
                    DavProperty::WebDav(WebDavProperty::ResourceType),
                    DavValue::ResourceTypes(types),
                ) if file.is_directory() => {
                    if types.0.len() != 1 || types.0.first() != Some(&ResourceType::Collection) {
                        items.insert_precondition_failed(
                            property.property,
                            StatusCode::FORBIDDEN,
                            BaseCondition::ValidResourceType,
                        );
                    } else {
                        items.insert_ok(property.property);
                    }
                }
                (_, DavValue::Null) => {
                    items.insert_ok(property.property);
                }
                _ => {
                    items.insert_error_with_description(
                        property.property,
                        StatusCode::CONFLICT,
                        "Property cannot be modified",
                    );
                }
            }
        }
    }
}

impl ClearProperty for FileNode {
    fn clear_property(&mut self, _: u32, property: &DavProperty) -> bool {
        match self.file_mut() {
            Some(file)
                if matches!(
                    property,
                    DavProperty::WebDav(WebDavProperty::GetContentType)
                ) =>
            {
                file.media_type = None;
                true
            }
            _ => false,
        }
    }
}
