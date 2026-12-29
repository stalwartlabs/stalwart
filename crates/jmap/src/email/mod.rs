/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../../stalwart-tests/unit/jmap/src/email/contention.rs"]
mod contention;
pub mod copy;
pub mod get;
pub mod import;
mod ingest;
pub mod parse;
mod patch;
mod placement;
pub mod query;
pub mod set;
pub mod snippet;
