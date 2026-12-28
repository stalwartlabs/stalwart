/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

macro_rules! dispatch {
    ($target:expr, $store:ident => $call:expr) => {
        $crate::dispatch::macros::dispatch!(
            $target,
            $store => $call,
            None => Err(::trc::StoreEvent::NotConfigured.into())
        )
    };
    ($target:expr, $store:ident => $call:expr, None => $none:expr) => {
        match $target {
            #[cfg(feature = "sqlite")]
            $crate::Store::SQLite($store) => $call,
            #[cfg(feature = "foundationdb")]
            $crate::Store::FoundationDb($store) => $call,
            #[cfg(feature = "postgres")]
            $crate::Store::PostgreSQL($store) => $call,
            #[cfg(feature = "mysql")]
            $crate::Store::MySQL($store) => $call,
            #[cfg(feature = "rocks")]
            $crate::Store::RocksDb($store) => $call,
            $crate::Store::Ephemeral($store) => $call,
            // SPDX-SnippetBegin
            // SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
            // SPDX-License-Identifier: LicenseRef-SEL
            #[cfg(all(feature = "enterprise", any(feature = "postgres", feature = "mysql")))]
            $crate::Store::SQLReadReplica($store) => $call,
            // SPDX-SnippetEnd
            $crate::Store::None => $none,
        }
    };
}

pub(crate) use dispatch;
