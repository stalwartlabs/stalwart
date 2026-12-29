/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::DavRequest;
use crate::{DavError, DavMethod, DavResourceName, common::uri::UriResource};
use http_proto::HttpResponse;
use std::{ops::RangeInclusive, time::Duration};
use store::rand::{self, RngExt};
use types::collection::{Collection, SyncCollection};

const MAX_CONFLICT_RETRIES: u32 = 3;
const CONFLICT_RETRY_BACKOFF_MS: RangeInclusive<u64> = 1..=15;

impl DavRequest<'_> {
    pub(super) async fn dispatch_with_retries(
        &self,
        resource: DavResourceName,
        method: DavMethod,
        body: &[u8],
    ) -> crate::Result<HttpResponse> {
        let mut retries = 0;
        loop {
            match self.dispatch(resource, method, body).await {
                Err(DavError::Internal(err))
                    if err.is_assertion_failure()
                        && method.is_write()
                        && !method.is_half_done(&err)
                        && retries < MAX_CONFLICT_RETRIES =>
                {
                    retries += 1;
                    let collection = SyncCollection::from(Collection::from(resource));
                    for uri in [Some(self.headers.uri), self.headers.destination]
                        .into_iter()
                        .flatten()
                    {
                        if let Ok(UriResource {
                            account_id: Some(account_id),
                            ..
                        }) = self.validate_uri(uri).await
                        {
                            self.server.inner.mark_cache_stale(account_id, collection);
                        }
                    }
                    let backoff = rand::rng().random_range(CONFLICT_RETRY_BACKOFF_MS);
                    tokio::time::sleep(Duration::from_millis(backoff)).await;
                }
                result => return result,
            }
        }
    }
}
