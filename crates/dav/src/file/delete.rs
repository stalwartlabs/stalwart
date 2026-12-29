/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{
    DavError, DavMethod,
    common::precondition::{ResourceState, RootedLocks},
    file::{DavFileResource, FileResourcePath},
    request::DavRequest,
};
use http_proto::HttpResponse;
use hyper::StatusCode;
use store::write::BatchBuilder;
use trc::AddContext;
use types::collection::SyncCollection;

impl<'r> DavRequest<'r> {
    pub(crate) async fn handle_file_delete_request(
        &self,
        rooted_locks: &mut RootedLocks<'r>,
    ) -> crate::Result<HttpResponse> {
        let resource = self.request_uri().await?;
        let account_id = resource.account_id;
        let delete_path = resource
            .resource
            .filter(|r| !r.is_empty())
            .ok_or(DavError::Code(StatusCode::FORBIDDEN))?;
        let resources = self
            .groupware_resources(account_id, SyncCollection::FileNode)
            .await?;

        let mut tree = self.file_tree(account_id, &resources).await?;
        resources.hide_undiscoverable(
            &tree,
            delete_path,
            StatusCode::NOT_FOUND,
            StatusCode::NOT_FOUND,
        )?;

        let node = resources
            .by_path(delete_path)
            .filter(|node| !node.is_symlink())
            .ok_or(DavError::Code(StatusCode::NOT_FOUND))?;
        let groups = tree.plan_destroy_at(node.document_id())?;

        *rooted_locks = self
            .validate_removal(
                DavMethod::DELETE,
                &mut [ResourceState::located(
                    account_id,
                    resource.collection,
                    Some(node),
                    delete_path,
                )],
            )
            .await?;

        let mut batch = BatchBuilder::new();
        tree.execute_destroys(groups, &mut batch)
            .await?
            .assert_in_place()?;
        tree.log_relisted(&mut batch);
        if !batch.is_empty() {
            self.server
                .commit_batch(batch)
                .await
                .caused_by(trc::location!())?;
        }

        Ok(HttpResponse::new(StatusCode::NO_CONTENT))
    }
}
