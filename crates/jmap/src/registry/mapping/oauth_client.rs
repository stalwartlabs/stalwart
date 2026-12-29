/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::registry::{
    mapping::ObjectResponse,
    prepare::{PrepareContext, PrepareObject, PrepareResult},
};
use common::auth::{AccessToken, oauth::registration::validate_oauth_client};
use directory::core::secret::{hash_secret, is_password_hash};
use jmap_proto::error::set::SetError;
use registry::schema::{enums::Permission, prelude::Property, structs::OAuthClient};
use std::mem;
use trc::AddContext;

pub trait SuperuserAccess {
    fn is_superuser(&self) -> bool;
}

impl SuperuserAccess for AccessToken {
    fn is_superuser(&self) -> bool {
        // SPDX-SnippetBegin
        // SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
        // SPDX-License-Identifier: LicenseRef-SEL
        #[cfg(feature = "enterprise")]
        if self.tenant_id().is_some() {
            return false;
        }
        // SPDX-SnippetEnd
        self.has_permission(Permission::Impersonate)
    }
}

impl PrepareObject for OAuthClient {
    async fn prepare(&mut self, _old: Option<&Self>, cx: &mut PrepareContext<'_>) -> PrepareResult {
        let is_superuser = cx.access_token.is_superuser();
        validate_oauth_client(self, is_superuser).map_err(|(property, err)| {
            SetError::invalid_property(property, err.error_description.unwrap_or(err.error))
        })?;
        let server = cx.server;
        if !is_superuser
            && server
                .inner
                .data
                .applications
                .is_application_client_id(&self.client_id)
        {
            return Err(SetError::invalid_property(
                Property::ClientId,
                "Only a superuser can register the client id of a web application.",
            )
            .into());
        }

        if let Some(secret) = self.secret.as_mut()
            && !secret.is_empty()
            && !(matches!(secret.as_bytes().first(), Some(&b'$' | &b'{'))
                && is_password_hash(secret))
        {
            *secret = hash_secret(
                &server.inner.data.password_verifier,
                server.core.network.security.password_hash_algorithm,
                mem::take(secret).into_bytes(),
            )
            .await
            .caused_by(trc::location!())?;
        }
        Ok(ObjectResponse::default())
    }
}
