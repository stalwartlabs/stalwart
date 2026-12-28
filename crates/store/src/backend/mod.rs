/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

#[cfg(feature = "azure")]
pub mod azure;
#[cfg(all(stalwart_tests, any(feature = "rocks", feature = "sqlite")))]
#[rustfmt::skip]
#[path = "../../../../../stalwart-tests/unit/store/src/backend/block_hook.rs"]
pub mod block_hook;
pub mod elastic;
pub mod ephemeral;
#[cfg(feature = "foundationdb")]
pub mod foundationdb;
pub mod fs;
pub mod http;
#[cfg(feature = "keep")]
pub mod keep;
#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../../stalwart-tests/unit/store/src/backend/iterate_tests.rs"]
mod iterate_tests;
pub mod local;
pub mod meili;
pub mod memory;
#[cfg(feature = "mysql")]
pub mod mysql;
#[cfg(feature = "postgres")]
pub mod postgres;
#[cfg(feature = "redis")]
pub mod redis;
#[cfg(feature = "rocks")]
pub mod rocksdb;
#[cfg(feature = "s3")]
pub mod s3;
#[cfg(any(feature = "postgres", feature = "mysql", feature = "sqlite"))]
pub(crate) mod sql;
#[cfg(all(stalwart_tests, any(feature = "postgres", feature = "mysql")))]
#[rustfmt::skip]
#[path = "../../../../../stalwart-tests/unit/store/src/backend/sql_fault.rs"]
pub mod sql_fault;
#[cfg(feature = "sqlite")]
pub mod sqlite;
#[cfg(any(feature = "rocks", feature = "sqlite"))]
pub(crate) mod worker;

// SPDX-SnippetBegin
// SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
// SPDX-License-Identifier: LicenseRef-SEL
#[cfg(feature = "enterprise")]
pub mod composite;
// SPDX-SnippetEnd

pub const MAX_TOKEN_LENGTH: usize = (u8::MAX >> 1) as usize;
pub const MAX_TOKEN_MASK: usize = MAX_TOKEN_LENGTH - 1;

fn deserialize_i64_le(key: &[u8], bytes: &[u8]) -> trc::Result<i64> {
    Ok(i64::from_le_bytes(bytes[..].try_into().map_err(|_| {
        trc::Error::corrupted_key(key, bytes.into(), trc::location!())
    })?))
}
