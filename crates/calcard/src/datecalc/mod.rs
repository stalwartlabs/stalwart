/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

pub mod error;
pub mod recurrence;
pub mod rrule;
mod weekdate;

pub(crate) use recurrence::MAX_UNPRODUCTIVE_WORK;
pub use rrule::RRule;
