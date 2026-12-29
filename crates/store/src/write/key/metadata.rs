/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::KeySerializer;
#[cfg(feature = "exchange")]
use crate::write::metadata::ExchangeClass;
use crate::{U32_LEN, write::metadata::MetadataClass};
use types::collection::Collection;

const METADATA_COLLECTION: u8 = Collection::Metadata as u8;

impl MetadataClass {
    pub(super) fn write_key(
        &self,
        serializer: &mut KeySerializer<&mut Vec<u8>>,
        account_id: u32,
        collection: u8,
        document_id: u32,
    ) {
        serializer.write(account_id).write(METADATA_COLLECTION);
        match self {
            MetadataClass::Shared => serializer
                .write(MetadataClass::SHARED)
                .write(collection)
                .write(document_id),
            MetadataClass::Private { viewer } => serializer
                .write(MetadataClass::PRIVATE)
                .write(*viewer)
                .write(collection)
                .write(document_id),
            MetadataClass::Viewer { viewer } => serializer
                .write(MetadataClass::VIEWER)
                .write(collection)
                .write(*viewer),
            MetadataClass::Owner { owner } => serializer
                .write(MetadataClass::OWNER)
                .write(*owner)
                .write(collection),
            #[cfg(feature = "exchange")]
            MetadataClass::Exchange(class) => {
                serializer
                    .write(MetadataClass::EXCHANGE)
                    .write(class.code());
                class.write_key(serializer, collection, document_id);
                serializer
            }
        };
    }

    pub(super) fn key_len(&self) -> usize {
        match self {
            MetadataClass::Private { .. } => (U32_LEN * 3) + 3,
            MetadataClass::Shared | MetadataClass::Viewer { .. } | MetadataClass::Owner { .. } => {
                (U32_LEN * 2) + 3
            }
            #[cfg(feature = "exchange")]
            MetadataClass::Exchange(class) => U32_LEN + 3 + class.key_len(),
        }
    }
}

#[cfg(feature = "exchange")]
impl ExchangeClass {
    fn write_key(
        &self,
        serializer: &mut KeySerializer<&mut Vec<u8>>,
        collection: u8,
        document_id: u32,
    ) {
        match self {
            ExchangeClass::Object | ExchangeClass::Alias => {
                serializer.write(collection).write(document_id)
            }
            ExchangeClass::Account
            | ExchangeClass::NamedProperties
            | ExchangeClass::Categories
            | ExchangeClass::TaskList
            | ExchangeClass::Rules => serializer,
            ExchangeClass::Device { slot } | ExchangeClass::DeviceShared { slot } => {
                serializer.write(*slot)
            }
            ExchangeClass::DeviceFolder { slot, folder } => {
                serializer.write(*slot).write(folder.kind).write(folder.id)
            }
            ExchangeClass::Fai { folder, id } | ExchangeClass::FaiTombstone { folder, id } => {
                serializer.write(folder.kind).write(folder.id).write(*id)
            }
            ExchangeClass::Folder { id } | ExchangeClass::FolderTombstone { id } => {
                serializer.write(*id)
            }
            ExchangeClass::OfflineAddressBook { tenant } => serializer.write(*tenant),
            ExchangeClass::SpecialFolder { code } => serializer.write(*code),
            ExchangeClass::DeviceSharedFolder {
                slot,
                account,
                folder,
            } => serializer
                .write(*slot)
                .write(*account)
                .write(folder.kind)
                .write(folder.id),
        };
    }
}
