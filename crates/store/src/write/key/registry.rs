/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::{CounterKind, KeySerializer};
use crate::{
    Subspace, U16_LEN, U64_LEN, ValueKey,
    write::{AnyKey, RegistryClass, ValueClass},
};
use registry::schema::prelude::ObjectType;

// SPDX-SnippetBegin
// SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
// SPDX-License-Identifier: LicenseRef-SEL
#[cfg(feature = "enterprise")]
const REG_ARCHIVED_ITEM: u16 = ObjectType::ArchivedItem as u16;
// SPDX-SnippetEnd

const REG_SPAM_SAMPLE: u16 = ObjectType::SpamTrainingSample as u16;
const REG_ACCOUNT: u16 = ObjectType::Account as u16;
const REG_DOMAIN: u16 = ObjectType::Domain as u16;

// SPDX-SnippetBegin
// SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
// SPDX-License-Identifier: LicenseRef-SEL
#[cfg(feature = "enterprise")]
const REG_TENANT: u16 = ObjectType::Tenant as u16;
// SPDX-SnippetEnd

const REG_ROLE: u16 = ObjectType::Role as u16;
const REG_OAUTH_CLIENT: u16 = ObjectType::OAuthClient as u16;
const REG_OAUTH_GRANT: u16 = ObjectType::OAuthGrant as u16;
const REG_MAILING_LIST: u16 = ObjectType::MailingList as u16;
const REG_MASKED_EMAIL: u16 = ObjectType::MaskedEmail as u16;
const REG_PUBLIC_KEY: u16 = ObjectType::PublicKey as u16;
const REG_CALENDAR_SETTINGS: u16 = ObjectType::CalendarSettings as u16;
const REPORT_EXTERNAL_ARF: u16 = ObjectType::ArfExternalReport as u16;
const REPORT_EXTERNAL_DMARC: u16 = ObjectType::DmarcExternalReport as u16;
const REPORT_EXTERNAL_TLS: u16 = ObjectType::TlsExternalReport as u16;
const REPORT_INTERNAL_DMARC: u16 = ObjectType::DmarcInternalReport as u16;
const REPORT_INTERNAL_TLS: u16 = ObjectType::TlsInternalReport as u16;

impl RegistryClass {
    pub const REFERENCE_MARKER: u16 = u16::MAX - 1;

    pub(super) fn write_key(&self, serializer: &mut KeySerializer<&mut Vec<u8>>) {
        match self {
            RegistryClass::Item { object_id, item_id } => {
                serializer.write(*object_id).write(*item_id)
            }
            RegistryClass::IndexId { object_id, item_id } => {
                serializer.write(u16::MAX).write(*object_id).write(*item_id)
            }
            RegistryClass::Index {
                index_id,
                object_id,
                item_id,
                key,
            } => serializer
                .write(*object_id)
                .write(*index_id)
                .write(key.as_slice())
                .write(*item_id),
            RegistryClass::Reference {
                to_object_id,
                to_item_id,
                from_object_id,
                from_item_id,
            } => serializer
                .write(RegistryClass::REFERENCE_MARKER)
                .write(*to_object_id)
                .write(*to_item_id)
                .write(*from_object_id)
                .write(*from_item_id),
            RegistryClass::PrimaryKey {
                object_id,
                index_id,
                key,
            } => serializer
                .write((*object_id).unwrap_or(u16::MAX))
                .write(*index_id)
                .write(key.as_slice()),
            RegistryClass::IdCounter { object_id } => serializer
                .write(CounterKind::RegistryId.byte())
                .write(*object_id),
        };
    }

    pub(super) fn key_len(&self) -> usize {
        match self {
            RegistryClass::Item { .. } => U16_LEN + U64_LEN,
            RegistryClass::Reference { .. } => U16_LEN + ((U16_LEN + U64_LEN) * 2),
            RegistryClass::Index { key, .. } => (U16_LEN * 2) + U64_LEN + key.len(),
            RegistryClass::PrimaryKey { key, .. } => (U16_LEN * 2) + key.len(),
            RegistryClass::IndexId { .. } => (U16_LEN * 2) + U64_LEN,
            RegistryClass::IdCounter { .. } => U16_LEN + 1,
        }
    }

    pub(super) fn subspace(&self) -> Subspace {
        match self {
            RegistryClass::Item { object_id, .. } => match *object_id {
                REG_ACCOUNT
                | REG_DOMAIN
                | REG_ROLE
                | REG_OAUTH_CLIENT
                | REG_MAILING_LIST
                | REG_PUBLIC_KEY
                | REG_OAUTH_GRANT
                | REG_MASKED_EMAIL
                | REG_CALENDAR_SETTINGS => Subspace::Directory,
                // SPDX-SnippetBegin
                // SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
                // SPDX-License-Identifier: LicenseRef-SEL
                #[cfg(feature = "enterprise")]
                REG_TENANT => Subspace::Directory,
                #[cfg(feature = "enterprise")]
                REG_ARCHIVED_ITEM => Subspace::DeletedItems,
                // SPDX-SnippetEnd
                REG_SPAM_SAMPLE => Subspace::SpamSamples,
                REPORT_EXTERNAL_ARF | REPORT_EXTERNAL_DMARC | REPORT_EXTERNAL_TLS => {
                    Subspace::ReportIn
                }
                REPORT_INTERNAL_DMARC | REPORT_INTERNAL_TLS => Subspace::ReportOut,
                _ => Subspace::Registry,
            },
            RegistryClass::IndexId { .. } | RegistryClass::Index { .. } => Subspace::RegistryIndex,
            RegistryClass::Reference { .. } | RegistryClass::PrimaryKey { .. } => {
                Subspace::RegistryPrimaryKey
            }
            RegistryClass::IdCounter { .. } => Subspace::Counter,
        }
    }

    pub fn prefix(object_id: u16, index_id: u16) -> Vec<u8> {
        KeySerializer::new(U16_LEN * 2)
            .write(object_id)
            .write(index_id)
            .finalize()
    }

    pub fn item_range(object_id: u16) -> (AnyKey<Vec<u8>>, AnyKey<Vec<u8>>) {
        let subspace = ValueClass::Registry(RegistryClass::Item {
            object_id,
            item_id: 0,
        })
        .subspace(0);

        (
            AnyKey {
                subspace,
                key: KeySerializer::new(U16_LEN).write(object_id).finalize(),
            },
            AnyKey {
                subspace,
                key: KeySerializer::new(U16_LEN + U64_LEN)
                    .write(object_id)
                    .write(u64::MAX)
                    .finalize(),
            },
        )
    }

    pub fn index_range(
        object_id: u16,
        from: (u16, &[u8], Option<u64>),
        to: (u16, &[u8], Option<u64>),
    ) -> (AnyKey<Vec<u8>>, AnyKey<Vec<u8>>) {
        (
            AnyKey {
                subspace: Subspace::RegistryIndex,
                key: Self::bound(object_id, from),
            },
            AnyKey {
                subspace: Subspace::RegistryIndex,
                key: Self::bound(object_id, to),
            },
        )
    }

    pub fn pk_range(
        object_id: u16,
        from: (u16, &[u8], Option<u64>),
        to: (u16, &[u8], Option<u64>),
    ) -> (AnyKey<Vec<u8>>, AnyKey<Vec<u8>>) {
        (
            AnyKey {
                subspace: Subspace::RegistryPrimaryKey,
                key: Self::bound(object_id, from),
            },
            AnyKey {
                subspace: Subspace::RegistryPrimaryKey,
                key: Self::bound(object_id, to),
            },
        )
    }

    fn bound(object_id: u16, (index_id, value, item_id): (u16, &[u8], Option<u64>)) -> Vec<u8> {
        let mut serializer = KeySerializer::new((U16_LEN * 2) + value.len() + U64_LEN);
        serializer.write(object_id).write(index_id).write(value);
        if let Some(item_id) = item_id {
            serializer.write(item_id);
        }
        serializer.finalize()
    }
}

impl From<RegistryClass> for ValueKey<ValueClass> {
    fn from(value: RegistryClass) -> Self {
        ValueKey {
            account_id: 0,
            collection: 0,
            document_id: 0,
            class: ValueClass::Registry(value),
        }
    }
}

impl From<RegistryClass> for ValueClass {
    fn from(value: RegistryClass) -> Self {
        ValueClass::Registry(value)
    }
}
