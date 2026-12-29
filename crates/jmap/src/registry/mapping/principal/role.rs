/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::registry::{
    error::IntoSetError,
    mapping::ObjectResponse,
    prepare::{PrepareContext, PrepareObject, PrepareResult},
};
use common::auth::{Permissions, PermissionsGroup, permissions::BuildPermissions};
use jmap_proto::error::set::{SetError, SetErrorType};
use registry::schema::{prelude::Property, structs::Role};

impl PrepareObject for Role {
    async fn prepare(&mut self, old: Option<&Self>, cx: &mut PrepareContext<'_>) -> PrepareResult {
        if old.is_some_and(|old| {
            old.enabled_permissions == self.enabled_permissions
                && old.disabled_permissions == self.disabled_permissions
                && old.role_ids == self.role_ids
        }) {
            return Ok(ObjectResponse::default());
        }
        let permissions = match cx
            .server
            .add_role_permissions(
                PermissionsGroup {
                    enabled: Permissions::from_permission(self.enabled_permissions.as_slice()),
                    disabled: Permissions::from_permission(self.disabled_permissions.as_slice()),
                    merge: false,
                },
                self.role_ids.iter().map(|id| id.document_id()),
            )
            .await
        {
            Ok(permissions) => permissions,
            Err(err) if err.matches(trc::EventType::Auth(trc::AuthEvent::Error)) => {
                return Err(SetError::new(SetErrorType::InvalidForeignKey)
                    .with_property(Property::RoleIds)
                    .into());
            }
            Err(err) => return Err(err.caused_by(trc::location!()).into()),
        };
        cx.access_token
            .can_grant_permissions(permissions.finalize())
            .map_err(IntoSetError::into_set_error)?;
        Ok(ObjectResponse::default())
    }
}
