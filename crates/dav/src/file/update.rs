/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{
    DavError, DavMethod,
    common::{
        ExtractETag,
        precondition::ResourceState,
        representation::{PutCondition, Representation},
    },
    file::{DavFileResource, FileETag, FileResourcePath},
    request::DavRequest,
};
use common::{
    DavResourcePath, GroupwareResources, auth::AccountCache, storage::dav::FILE_DEFAULT_MEDIA_TYPE,
};
use groupware::file::{
    FileNode, FileNodeContent, FileProperties,
    storage::{ModifiedTime, ServerTimes},
};
use http_proto::HttpResponse;
use hyper::StatusCode;
use registry::schema::enums::{Permission, StorageQuota};
use store::write::BatchBuilder;
use trc::AddContext;
use types::{
    acl::Acl,
    blob_hash::BlobHash,
    collection::{Collection, SyncCollection},
};

impl DavRequest<'_> {
    pub(crate) async fn handle_file_update_request(
        &self,
        bytes: &[u8],
    ) -> crate::Result<HttpResponse> {
        let resource = self.request_uri().await?;
        let account_id = resource.account_id;
        let resources = self
            .groupware_resources(account_id, SyncCollection::FileNode)
            .await?;
        let resource_name = resource
            .resource
            .ok_or(DavError::Code(StatusCode::CONFLICT))?;

        if bytes.len() > self.server.core.groupware.max_file_size {
            return Err(DavError::Code(StatusCode::PAYLOAD_TOO_LARGE));
        }

        if !self.access_token.is_member(account_id) {
            resources.hide_undiscoverable_for(
                self.access_token,
                resource_name.as_ref(),
                StatusCode::FORBIDDEN,
                StatusCode::CONFLICT,
            )?;
        }

        match resources.by_path(resource_name.as_ref()) {
            Some(existing) => {
                self.replace_file(account_id, &resources, existing, resource_name, bytes)
                    .await
            }
            None => {
                self.create_file(account_id, &resources, resource_name, bytes)
                    .await
            }
        }
    }

    async fn replace_file(
        &self,
        account_id: u32,
        resources: &GroupwareResources,
        existing: DavResourcePath<'_>,
        path: &str,
        bytes: &[u8],
    ) -> crate::Result<HttpResponse> {
        if existing.is_symlink() {
            return Err(DavError::Code(StatusCode::CONFLICT));
        }
        let document_id = existing.document_id();
        let node_ = FileNode::read(self.server, account_id, document_id)
            .await
            .caused_by(trc::location!())?
            .ok_or(DavError::Code(StatusCode::NOT_FOUND))?;
        let node = node_
            .to_unarchived::<FileNode>()
            .caused_by(trc::location!())?;

        if !self.access_token.is_member(account_id)
            && !resources
                .file_acl(self.access_token, document_id)
                .contains(Acl::ModifyItems)
        {
            return Err(DavError::Code(StatusCode::FORBIDDEN));
        }

        let condition = self
            .validate_replacement(
                ResourceState::existing(account_id, Collection::FileNode, document_id, path)
                    .with_etag(node.inner.file_etag()),
                Permission::DavFileGet,
                || {
                    self.access_token.is_member(account_id)
                        || resources
                            .file_acl(self.access_token, document_id)
                            .contains(Acl::Read)
                },
            )
            .await?;
        if condition == PutCondition::ReturnStored {
            let missing = DavError::Code(StatusCode::PRECONDITION_FAILED);
            let Some(file) = node.inner.file() else {
                return Err(missing);
            };
            let contents = self
                .file_contents(file, 0..usize::MAX)
                .await?
                .ok_or(missing)?;
            return Ok(node
                .inner
                .conflicting_representation(node.inner.file_etag())
                .with_binary_body(contents));
        }

        let Some(file) = node.inner.file() else {
            return Err(DavError::Code(StatusCode::METHOD_NOT_ALLOWED));
        };
        let blob_hash = BlobHash::generate(bytes);
        if blob_hash.as_slice() == file.blob_hash.0.as_slice() {
            return Ok(HttpResponse::new(StatusCode::NO_CONTENT));
        }

        let account = self.server.account(account_id).await?;
        let growth = (bytes.len() as u64).saturating_sub(u64::from(file.size.to_native()));
        let (uploaded, mut batch) = self
            .store_upload(account_id, &account, blob_hash, bytes, growth)
            .await?;
        let mut new_node = node.deserialize::<FileNode>().caused_by(trc::location!())?;
        new_node.content = FileNodeContent::File(FileProperties {
            executable: file.executable,
            ..uploaded
        });
        let etag = new_node
            .update(
                self.changed_by(account_id).await?,
                node,
                account_id,
                document_id,
                ModifiedTime::Now,
                &mut batch,
            )
            .caused_by(trc::location!())?
            .etag();
        self.server
            .commit_batch(batch)
            .await
            .caused_by(trc::location!())?;

        Ok(HttpResponse::new(StatusCode::NO_CONTENT).with_etag_opt(etag))
    }

    async fn create_file(
        &self,
        account_id: u32,
        resources: &GroupwareResources,
        path: &str,
        bytes: &[u8],
    ) -> crate::Result<HttpResponse> {
        let parent = resources.map_directory_parent(path)?;
        let name = self.new_file_name(path)?;
        let parent_id = resources.stored_parent_id(
            self.access_token,
            self.access_token.is_member(account_id),
            parent.map(|parent| parent.document_id()),
            Acl::AddItems,
        )?;

        self.validate_headers(
            DavMethod::PUT,
            &mut [ResourceState::missing(
                account_id,
                Collection::FileNode,
                path,
            )],
        )
        .await?;

        let account = self.server.account(account_id).await?;
        self.server
            .assert_object_quota(&account, StorageQuota::MaxFiles, 1, || {
                resources.resources.count(false)
            })?;
        let (uploaded, mut batch) = self
            .store_upload(
                account_id,
                &account,
                BlobHash::generate(bytes),
                bytes,
                bytes.len() as u64,
            )
            .await?;
        let document_id = batch.reserve_document_id(account_id, Collection::FileNode);
        FileNode {
            parent_id,
            name,
            content: FileNodeContent::File(uploaded),
            ..Default::default()
        }
        .insert(
            self.changed_by(account_id).await?,
            account_id,
            document_id,
            ServerTimes::ALL,
            &mut batch,
        )
        .caused_by(trc::location!())?;
        let etag = self
            .server
            .commit_batch(batch)
            .await
            .caused_by(trc::location!())?
            .etag();

        Ok(HttpResponse::new(StatusCode::CREATED).with_etag_opt(etag))
    }

    #[cfg_attr(not(feature = "enterprise"), allow(unused_variables))]
    async fn store_upload(
        &self,
        account_id: u32,
        account: &AccountCache,
        blob_hash: BlobHash,
        bytes: &[u8],
        growth: u64,
    ) -> trc::Result<(FileProperties, BatchBuilder)> {
        // SPDX-SnippetBegin
        // SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
        // SPDX-License-Identifier: LicenseRef-SEL
        #[cfg(feature = "enterprise")]
        if growth > 0 {
            self.server
                .has_available_tenant_quota(account, growth)
                .await?;
        }
        // SPDX-SnippetEnd

        let (blob_hash, blob_hold) = self
            .server
            .hold_blob(
                account_id,
                blob_hash,
                bytes,
                60,
                &self.server.core.blob.file,
            )
            .await
            .caused_by(trc::location!())?;
        let mut batch = BatchBuilder::new();
        batch.with_account_id(account_id);
        self.server.limit_disk_quota(&mut batch, account);
        blob_hold.release(&mut batch);

        Ok((
            FileProperties {
                blob_hash,
                size: bytes.len() as u32,
                media_type: self
                    .headers
                    .content_type
                    .filter(|media_type| {
                        !media_type.is_empty() && *media_type != FILE_DEFAULT_MEDIA_TYPE
                    })
                    .map(str::to_string),
                executable: false,
            },
            batch,
        ))
    }
}
