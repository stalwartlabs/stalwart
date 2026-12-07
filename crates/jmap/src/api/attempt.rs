/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SetAttempt {
    Single,
    First,
    Retry,
}

impl SetAttempt {
    pub fn reads_current(self) -> bool {
        self == SetAttempt::Retry
    }

    pub fn propagates(self, err: &trc::Error, atomic: bool) -> bool {
        atomic && self == SetAttempt::First && err.is_assertion_failure()
    }
}
