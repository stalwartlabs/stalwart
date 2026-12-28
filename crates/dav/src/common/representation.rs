/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{DavError, DavMethod, common::precondition::ResourceState, request::DavRequest};
use dav_proto::Return;
use http_proto::HttpResponse;
use hyper::StatusCode;
use registry::schema::enums::Permission;

pub(crate) trait Representation {
    fn representation(&self, status: StatusCode, etag: String) -> HttpResponse;

    fn conflicting_representation(&self, etag: String) -> HttpResponse {
        self.representation(StatusCode::PRECONDITION_FAILED, etag)
            .with_header("Preference-Applied", "return=representation")
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PutCondition {
    Met,
    ReturnStored,
}

impl DavRequest<'_> {
    pub(crate) async fn validate_replacement(
        &self,
        stored: ResourceState<'_>,
        get_permission: Permission,
        may_read: impl FnOnce() -> bool,
    ) -> crate::Result<PutCondition> {
        match self.validate_headers(DavMethod::PUT, &mut [stored]).await {
            Ok(()) => Ok(PutCondition::Met),
            Err(DavError::Code(StatusCode::PRECONDITION_FAILED))
                if self.headers.ret == Return::Representation
                    && self.access_token.has_permission(get_permission)
                    && may_read() =>
            {
                Ok(PutCondition::ReturnStored)
            }
            Err(err) => Err(err),
        }
    }
}
