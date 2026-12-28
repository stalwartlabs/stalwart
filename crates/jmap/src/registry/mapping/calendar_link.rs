/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::registry::{
    mapping::ObjectResponse,
    prepare::{PrepareContext, PrepareResult},
};
use common::auth::{
    AccessToken,
    oauth::scope::{OAuthScopes, data_type_scopes},
};
use jmap_proto::error::set::SetError;
use registry::{
    jmap::JmapValue,
    schema::{enums::Permission, prelude::Property, structs::CalendarLink},
};
use scheduling::{publish::replace_secret, registry::SiteCache};
use std::mem;
use types::{id::Id, type_state::DataType};

pub(crate) trait CalendarScope {
    fn assert_calendars(&self) -> trc::Result<()>;
}

pub(crate) trait CalendarLinkUrl {
    fn prepare_url(
        &mut self,
        cx: &mut PrepareContext<'_>,
    ) -> impl Future<Output = PrepareResult> + Send;
}

impl CalendarScope for AccessToken {
    fn assert_calendars(&self) -> trc::Result<()> {
        if self.allows_oauth_scopes(data_type_scopes(DataType::Calendar) | OAuthScopes::FULL) {
            Ok(())
        } else {
            Err(trc::JmapEvent::Forbidden
                .into_err()
                .details("You are not authorized to perform this action"))
        }
    }
}

impl CalendarLinkUrl for CalendarLink {
    async fn prepare_url(&mut self, cx: &mut PrepareContext<'_>) -> PrepareResult {
        let mut regenerate = false;
        for (property, value) in mem::take(&mut cx.unpatched) {
            match (property, value) {
                (Property::Regenerate, JmapValue::Bool(value)) => regenerate = value,
                (_, JmapValue::Null) => {}
                (property, _) => {
                    return Err(SetError::invalid_properties()
                        .with_property(property)
                        .into());
                }
            }
        }

        let mut response = ObjectResponse::default();
        let id = match cx.target.id() {
            Some(_) if !regenerate => return Ok(response),
            Some(id) => {
                if !cx
                    .access_token
                    .has_permission(Permission::CalendarLinkPublish)
                {
                    return Err(SetError::forbidden().into());
                }
                replace_secret(self);
                response
                    .object
                    .insert(Property::Secret, JmapValue::Str(self.secret.clone().into()));
                id
            }
            None => {
                let id = Id::from(cx.server.registry().assign_id());
                response.id = Some(id);
                id
            }
        };
        let url = Box::pin(SiteCache::default().link_url(cx.server, id, self)).await?;
        response
            .object
            .insert(Property::Url, JmapValue::Str(url.into()));
        Ok(response)
    }
}
