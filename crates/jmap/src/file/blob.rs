/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::{
    node::ResolvedBlob,
    writer::{NodeFailure, NodeWriter},
};
use crate::blob::{
    download::{BlobAccess, BlobDownload},
    embedded::EmbeddedBlobs,
};
use jmap_proto::{error::set::SetError, object::file_node::FileNodeProperty};
use trc::AddContext;
use types::{
    blob::{BlobClass, BlobId},
    blob_hash::BlobHash,
};

const BLOB_HOLD_SECS: u64 = 60;

impl NodeWriter<'_> {
    pub async fn resolve_blob(&mut self, blob_id: &BlobId) -> Result<ResolvedBlob, NodeFailure> {
        let BlobAccess::Allowed { size: known_size } = self
            .server
            .has_access_blob(blob_id, self.access_token)
            .await?
        else {
            return Err(SetError::missing_blob(blob_id.clone().into()).into());
        };

        let not_found = || SetError::missing_blob(blob_id.clone().into());
        if matches!(blob_id.class, BlobClass::Embedded { .. }) {
            let bytes = self
                .server
                .embedded_blob(blob_id)
                .await
                .caused_by(trc::location!())?
                .ok_or_else(not_found)?;
            let size = self.accept_file_size(bytes.len() as u64)?;
            self.hold_content(blob_id.hash.clone(), size, &bytes).await
        } else if let Some(section) = &blob_id.section {
            let bytes = self
                .server
                .fetch_blob_section(&blob_id.hash, section, known_size)
                .await
                .caused_by(trc::location!())?
                .ok_or_else(not_found)?;
            let size = self.accept_file_size(bytes.len() as u64)?;
            self.hold_content(BlobHash::generate(&bytes), size, &bytes)
                .await
        } else {
            let size = match known_size {
                Some(size) => size,
                None => self
                    .server
                    .fetch_blob(&blob_id.hash, 0..usize::MAX, None)
                    .await
                    .caused_by(trc::location!())?
                    .ok_or_else(not_found)?
                    .len() as u64,
            };
            Ok(ResolvedBlob {
                size: self.accept_file_size(size)?,
                hash: blob_id.hash.clone(),
            })
        }
    }

    async fn hold_content(
        &mut self,
        hash: BlobHash,
        size: u32,
        bytes: &[u8],
    ) -> Result<ResolvedBlob, NodeFailure> {
        let (hash, hold) = self
            .server
            .hold_blob(
                self.account_id,
                hash,
                bytes,
                BLOB_HOLD_SECS,
                &self.server.core.blob.file,
            )
            .await
            .caused_by(trc::location!())?;
        hold.commit(&mut self.batch);
        Ok(ResolvedBlob { hash, size })
    }

    fn accept_file_size(&self, size: u64) -> Result<u32, SetError<FileNodeProperty>> {
        let max_size = u32::try_from(self.server.core.groupware.max_file_size).unwrap_or(u32::MAX);
        u32::try_from(size)
            .ok()
            .filter(|&size| size <= max_size)
            .ok_or_else(|| {
                SetError::too_large().with_description(format!(
                    "File size {size} exceeds the maximum allowed size of {max_size} bytes."
                ))
            })
    }
}
