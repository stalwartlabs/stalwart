/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use common::{GroupwareResources, Server, auth::AccessToken};
use dav_proto::schema::response::{MultiStatus, Response};
use groupware::cache::GroupwareCache;
use http_proto::HttpResponse;
use hyper::StatusCode;
use store::write::BatchBuilder;
use types::collection::SyncCollection;

pub(crate) struct MovedSource<'x> {
    pub server: &'x Server,
    pub access_token: &'x AccessToken,
    pub account_id: u32,
    pub collection: SyncCollection,
    pub copy_commits: usize,
}

impl MovedSource<'_> {
    pub async fn commit<F>(
        self,
        batch: BatchBuilder,
        remaining: F,
    ) -> crate::Result<Option<HttpResponse>>
    where
        F: FnOnce(&GroupwareResources) -> Vec<String>,
    {
        match self.server.commit_batch(batch).await {
            Ok(_) => Ok(None),
            Err(err) if err.stored_commits() > self.copy_commits => {
                Box::pin(self.report(err, remaining)).await
            }
            Err(err) => Err(err.caused_by(trc::location!()).into()),
        }
    }

    async fn report<F>(self, err: trc::Error, remaining: F) -> crate::Result<Option<HttpResponse>>
    where
        F: FnOnce(&GroupwareResources) -> Vec<String>,
    {
        let resources = match self
            .server
            .fetch_current_groupware_resources(
                self.access_token.account_id(),
                self.account_id,
                self.collection,
            )
            .await
        {
            Ok(resources) => resources,
            Err(read_err) => {
                trc::error!(read_err.caused_by(trc::location!()));
                return Err(err.caused_by(trc::location!()).into());
            }
        };
        let status = if err.is_assertion_failure() {
            StatusCode::SERVICE_UNAVAILABLE
        } else {
            StatusCode::INTERNAL_SERVER_ERROR
        };
        trc::error!(err.caused_by(trc::location!()));

        let hrefs = remaining(&resources);
        if hrefs.is_empty() {
            return Ok(None);
        }
        let response = MultiStatus::new(
            hrefs
                .into_iter()
                .map(|href| Response::new_status(href, status)),
        );
        Ok(Some(
            HttpResponse::new(StatusCode::MULTI_STATUS).with_xml_body(response.into_xml()),
        ))
    }
}
