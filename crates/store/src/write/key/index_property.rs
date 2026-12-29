/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::KeySerializer;
use crate::{IndexKeyPrefix, U32_LEN, U64_LEN, write::IndexPropertyClass};
use utils::hash128::Hash128;

impl IndexPropertyClass {
    pub const KIND_INTEGER: u8 = 0x00;
    pub const KIND_HASH: u8 = 0x01;

    pub(super) fn write_key(
        &self,
        serializer: &mut KeySerializer<&mut Vec<u8>>,
        account_id: u32,
        collection: u8,
        document_id: u32,
    ) {
        match self {
            IndexPropertyClass::Integer { property, value } => serializer
                .write(account_id)
                .write(collection)
                .write(*property)
                .write(IndexPropertyClass::KIND_INTEGER)
                .write(*value)
                .write(document_id),
            IndexPropertyClass::Hash { property, hash } => serializer
                .write(account_id)
                .write(collection)
                .write(*property)
                .write(IndexPropertyClass::KIND_HASH)
                .write(*hash)
                .write(!document_id),
        };
    }

    pub fn key_len(&self) -> usize {
        IndexKeyPrefix::len()
            + 1
            + match self {
                IndexPropertyClass::Hash { .. } => Hash128::LEN,
                IndexPropertyClass::Integer { .. } => U64_LEN,
            }
            + U32_LEN
    }
}
