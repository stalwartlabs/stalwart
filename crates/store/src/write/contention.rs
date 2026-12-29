/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

const UNAVAILABLE_RETRY_AFTER: u64 = 1;
const EXHAUSTED_RETRY_AFTER: u64 = 5;

pub fn unavailable_retry_after(err: &trc::Error) -> Option<u64> {
    if !matches!(
        err.event_type(),
        trc::EventType::Store(trc::StoreEvent::FoundationdbError)
    ) {
        return None;
    }

    match err.value_as_uint(trc::Key::Code)? {
        1007 | 1009 | 1020 | 1021 | 1037 | 1038 | 1039 | 1042 | 1051 | 1078 | 1213 | 1223
        | 1235 | 1242 => Some(if err.value(trc::Key::Attempt).is_some() {
            EXHAUSTED_RETRY_AFTER
        } else {
            UNAVAILABLE_RETRY_AFTER
        }),
        _ => None,
    }
}

pub fn is_commit_contention(err: &trc::Error) -> bool {
    matches!(
        err.event_type(),
        trc::EventType::Store(
            trc::StoreEvent::FoundationdbError
                | trc::StoreEvent::RocksdbError
                | trc::StoreEvent::PostgresqlError
                | trc::StoreEvent::MysqlError
        )
    ) && err.value(trc::Key::Attempt).is_some()
}

#[cfg(all(
    test,
    stalwart_tests,
    any(
        feature = "rocks",
        feature = "postgres",
        feature = "mysql",
        feature = "foundationdb"
    )
))]
#[rustfmt::skip]
#[path = "../../../../../stalwart-tests/unit/store/src/write/contention/tests.rs"]
mod tests;
