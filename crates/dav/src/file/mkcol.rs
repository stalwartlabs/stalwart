/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{
    DavError, DavMethod, PropStatBuilder,
    common::{
        ExtractETag,
        dead::{DeadPatch, DeadTarget, DisplayName},
        precondition::ResourceState,
    },
    file::{DavFileResource, FileResourcePath},
    request::DavRequest,
};
use dav_proto::{
    Return,
    schema::{Namespace, request::MkCol, response::MkColResponse},
};
use groupware::file::{FileNode, storage::ServerTimes};
use http_proto::HttpResponse;
use hyper::StatusCode;
use registry::schema::enums::StorageQuota;
use store::write::BatchBuilder;
use trc::AddContext;
use types::{
    acl::Acl,
    collection::{Collection, SyncCollection},
    metadata::MetadataKinds,
};

impl DavRequest<'_> {
    pub(crate) async fn handle_file_mkcol_request(
        &self,
        request: Option<MkCol>,
    ) -> crate::Result<HttpResponse> {
        let resource_ = self.request_uri().await?;
        let account_id = resource_.account_id;
        let resources = self
            .groupware_resources(account_id, SyncCollection::FileNode)
            .await?;
        let path = resource_
            .resource
            .ok_or(DavError::Code(StatusCode::METHOD_NOT_ALLOWED))?;
        if !self.access_token.is_member(account_id) {
            resources.hide_undiscoverable_for(
                self.access_token,
                path,
                StatusCode::FORBIDDEN,
                StatusCode::CONFLICT,
            )?;
        }
        if let Some(existing) = resources.by_path(path) {
            return Err(DavError::Code(if existing.is_symlink() {
                StatusCode::CONFLICT
            } else {
                StatusCode::METHOD_NOT_ALLOWED
            }));
        }
        let parent = resources.map_directory_parent(path)?;

        let parent_id = resources.stored_parent_id(
            self.access_token,
            self.access_token.is_member(account_id),
            parent.map(|parent| parent.document_id()),
            Acl::AddItems,
        )?;
        let name = self.new_file_name(path)?;

        self.server.assert_object_quota(
            &*self.server.account(account_id).await?,
            StorageQuota::MaxFolders,
            1,
            || resources.resources.count(true),
        )?;

        self.validate_headers(
            DavMethod::MKCOL,
            &mut [ResourceState::missing(
                account_id,
                resource_.collection,
                path,
            )],
        )
        .await?;

        let mut node = FileNode {
            parent_id,
            name,
            ..Default::default()
        };
        node.stamp_insert(ServerTimes::ALL);

        let mut batch = BatchBuilder::new();
        let document_id = batch.reserve_document_id(account_id, Collection::FileNode);
        let mut return_prop_stat = None;
        let mut dead_write = None;
        if let Some(mut mkcol) = request {
            let mut prop_stat = PropStatBuilder::default();
            let dead = DeadPatch::take_values(&mut mkcol.props, DisplayName::Stored);
            self.apply_file_properties(&mut node, mkcol.props, &mut prop_stat);
            dead_write = dead
                .apply(
                    self.server,
                    DeadTarget::item(
                        account_id,
                        Collection::FileNode,
                        document_id,
                        MetadataKinds::NONE,
                    ),
                    &mut prop_stat,
                )
                .await
                .caused_by(trc::location!())?;
            if prop_stat.has_errors() {
                prop_stat.fail_dependencies();
                let namespaces = prop_stat.namespaces();
                return Ok(HttpResponse::new(StatusCode::FORBIDDEN).with_xml_body(
                    MkColResponse::new(prop_stat.build())
                        .with_namespace(Namespace::Dav)
                        .with_namespaces(namespaces)
                        .to_xml(),
                ));
            }
            if self.headers.ret != Return::Minimal {
                return_prop_stat = Some(prop_stat);
            }
        }

        if let Some(dead_write) = &dead_write {
            node.set_presence(dead_write.file_presence);
        }
        if let Some(write) = dead_write.and_then(|dead_write| dead_write.write) {
            write
                .build(document_id.into(), &mut batch)
                .caused_by(trc::location!())?;
        }
        node.insert_stamped(
            self.changed_by(account_id).await?,
            account_id,
            document_id,
            None,
            &mut batch,
        )
        .caused_by(trc::location!())?;
        let etag = self
            .server
            .commit_batch(batch)
            .await
            .caused_by(trc::location!())?
            .etag();

        if let Some(prop_stat) = return_prop_stat {
            let namespaces = prop_stat.namespaces();
            Ok(HttpResponse::new(StatusCode::CREATED)
                .with_xml_body(
                    MkColResponse::new(prop_stat.build())
                        .with_namespace(Namespace::Dav)
                        .with_namespaces(namespaces)
                        .to_xml(),
                )
                .with_etag_opt(etag))
        } else {
            Ok(HttpResponse::new(StatusCode::CREATED).with_etag_opt(etag))
        }
    }
}
