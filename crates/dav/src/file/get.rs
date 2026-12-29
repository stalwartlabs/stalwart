/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{
    DavError, DavMethod,
    common::{precondition::ResourceState, representation::Representation},
    file::{DavFileResource, FileETag},
    request::DavRequest,
};
use common::storage::{blob::FetchedBlob, dav::FILE_DEFAULT_MEDIA_TYPE};
use dav_proto::schema::property::Rfc1123DateTime;
use groupware::file::{ArchivedFileNode, ArchivedFileProperties, FileNode};
use http_proto::HttpResponse;
use hyper::StatusCode;
use std::ops::Range;
use store::write::now;
use trc::AddContext;
use types::{acl::Acl, blob_hash::BlobHash, collection::SyncCollection};

impl DavRequest<'_> {
    pub(crate) async fn handle_file_get_request(
        &self,
        is_head: bool,
    ) -> crate::Result<HttpResponse> {
        let resource_ = self.request_uri().await?;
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
        let resource = files.map_resource(&resource_)?;

        let node_ = FileNode::read(self.server, account_id, resource.resource)
            .await
            .caused_by(trc::location!())?
            .ok_or(DavError::Code(StatusCode::NOT_FOUND))?;
        let node = node_.unarchive::<FileNode>().caused_by(trc::location!())?;

        if !self.access_token.is_member(account_id)
            && !files
                .file_acl(self.access_token, resource.resource)
                .contains(Acl::Read)
        {
            return Err(DavError::Code(StatusCode::FORBIDDEN));
        }

        let file = node
            .file()
            .ok_or(DavError::Code(StatusCode::METHOD_NOT_ALLOWED))?;
        let size = u32::from(file.size) as usize;

        let etag = node.file_etag();
        self.validate_headers(
            DavMethod::GET,
            &mut [ResourceState::existing(
                account_id,
                resource.collection,
                resource.resource,
                path,
            )
            .with_etag(&etag)],
        )
        .await?;

        let byte_range = if !is_head && size > 0 {
            self.headers
                .range
                .filter(|_| {
                    let modified = i64::from(node.modified);
                    let last_modified = ((modified as u64) < now())
                        .then(|| Rfc1123DateTime::new(modified).to_string());
                    self.headers.eval_if_range(&etag, last_modified.as_deref())
                })
                .map(|range| range.resolve(size as u64))
        } else {
            None
        };
        let byte_range = match byte_range {
            Some(Some(range)) => Some(range.start as usize..range.end as usize),
            Some(None) => {
                return Ok(HttpResponse::new(StatusCode::RANGE_NOT_SATISFIABLE)
                    .with_accept_ranges()
                    .with_etag(etag)
                    .with_content_range(format!("bytes */{size}")));
            }
            None => None,
        };

        let response = node
            .representation(StatusCode::OK, etag)
            .with_accept_ranges();

        if is_head {
            return Ok(response.with_content_length(size));
        }

        let contents = self
            .file_contents(file, byte_range.clone().unwrap_or(0..usize::MAX))
            .await?
            .ok_or(DavError::Code(StatusCode::NOT_FOUND))?;

        Ok(match byte_range {
            Some(byte_range) if !contents.is_empty() => response
                .with_status_code(StatusCode::PARTIAL_CONTENT)
                .with_content_range(format!(
                    "bytes {}-{}/{}",
                    byte_range.start,
                    byte_range.start + contents.len() - 1,
                    size
                )),
            Some(_) => return Err(DavError::Code(StatusCode::NOT_FOUND)),
            None => response,
        }
        .with_binary_body(contents))
    }

    pub(super) async fn file_contents(
        &self,
        file: &ArchivedFileProperties,
        range: Range<usize>,
    ) -> trc::Result<Option<FetchedBlob>> {
        self.server
            .fetch_blob(
                &BlobHash::from(&file.blob_hash),
                range,
                Some(u64::from(file.size.to_native())),
            )
            .await
            .caused_by(trc::location!())
    }
}

impl Representation for ArchivedFileNode {
    fn representation(&self, status: StatusCode, etag: String) -> HttpResponse {
        HttpResponse::new(status)
            .with_content_type(
                self.file()
                    .and_then(|file| file.media_type.as_deref())
                    .unwrap_or(FILE_DEFAULT_MEDIA_TYPE),
            )
            .with_etag(etag)
            .with_last_modified(Rfc1123DateTime::new(i64::from(self.modified)).to_string())
            .with_sandbox_policy()
    }
}
