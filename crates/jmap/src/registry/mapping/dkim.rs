/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::registry::{
    mapping::ObjectResponse,
    prepare::{PrepareContext, PrepareObject, PrepareResult},
};
use common::config::smtp::auth::DkimSigners;
use jmap_proto::error::set::SetError;
use registry::schema::structs::DkimSignature;

impl PrepareObject for DkimSignature {
    async fn prepare(&mut self, old: Option<&Self>, _cx: &mut PrepareContext<'_>) -> PrepareResult {
        if old.is_none_or(|old| old.private_key() != self.private_key())
            && let Err(err) = DkimSigners::default()
                .insert("example.com".to_string(), self.clone())
                .await
        {
            return Err(SetError::invalid_properties()
                .with_description(format!("Failed to validate DKIM signature: {err}"))
                .into());
        }
        Ok(ObjectResponse::default())
    }
}
