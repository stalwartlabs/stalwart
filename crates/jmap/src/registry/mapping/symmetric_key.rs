/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::registry::{
    mapping::ObjectResponse,
    prepare::{PrepareContext, PrepareObject, PrepareResult},
};
use jmap_proto::error::set::SetError;
use registry::schema::{prelude::Property, structs::SymmetricKey};
use store::write::blob_codec::BlobKey;

impl PrepareObject for SymmetricKey {
    async fn prepare(&mut self, old: Option<&Self>, _cx: &mut PrepareContext<'_>) -> PrepareResult {
        if let Some(old) = old {
            self.fingerprint.clone_from(&old.fingerprint);
            return Ok(ObjectResponse::default());
        }

        let secret = self.key.secret().await.map_err(|err| {
            SetError::invalid_property(
                Property::Key,
                format!("Failed to obtain symmetric key secret: {err}"),
            )
        })?;
        self.fingerprint = BlobKey::from_base64(0, self.cipher, &secret)
            .map_err(|err| SetError::invalid_property(Property::Key, err.message()))?
            .fingerprint();
        Ok(ObjectResponse::default())
    }
}
