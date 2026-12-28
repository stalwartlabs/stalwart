/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::KeySerializer;
use crate::{
    Subspace, U32_LEN, U64_LEN,
    write::{BlobLink, BlobOp, ValueClass},
};
use types::blob_hash::BLOB_HASH_LEN;

impl BlobOp {
    pub(super) fn write_key(
        &self,
        serializer: &mut KeySerializer<&mut Vec<u8>>,
        account_id: u32,
        collection: u8,
        document_id: u32,
    ) {
        match self {
            BlobOp::Commit { hash } => serializer.write::<&[u8]>(hash.as_ref()),
            BlobOp::Link { hash, to } => match to {
                BlobLink::Id { id } => serializer.write::<&[u8]>(hash.as_ref()).write(*id),
                BlobLink::Document => serializer
                    .write::<&[u8]>(hash.as_ref())
                    .write(account_id)
                    .write(collection)
                    .write(document_id),
                BlobLink::Temporary { until } => serializer
                    .write::<&[u8]>(hash.as_ref())
                    .write(account_id)
                    .write(*until),
            },
        };
    }

    pub(super) fn key_len(&self) -> usize {
        match self {
            BlobOp::Commit { .. } => BLOB_HASH_LEN,
            BlobOp::Link { to, .. } => {
                BLOB_HASH_LEN
                    + match to {
                        BlobLink::Id { .. } => U64_LEN,
                        BlobLink::Document => (U32_LEN * 2) + 1,
                        BlobLink::Temporary { .. } => U32_LEN + U64_LEN,
                    }
            }
        }
    }

    pub(super) fn subspace(&self) -> Subspace {
        match self {
            BlobOp::Commit { .. } | BlobOp::Link { .. } => Subspace::BlobLink,
        }
    }
}

impl From<BlobOp> for ValueClass {
    fn from(value: BlobOp) -> Self {
        ValueClass::Blob(value)
    }
}
