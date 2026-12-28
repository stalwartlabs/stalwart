/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

mod attempt;
mod creates;
mod failure;
mod patch;
mod reject;

pub use attempt::{CommitOutcome, SetAttempt};
pub use creates::{PendingCreate, PendingCreates};
pub use failure::{PartialFailure, RecordOutcome, SetFailure};
pub use patch::{PatchObject, PatchTarget};
pub use reject::RejectUncommitted;

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../../../stalwart-tests/unit/jmap/src/api/set/tests.rs"]
mod tests;
