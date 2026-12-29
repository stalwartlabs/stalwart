/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use store::write::AssignedIds;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SetAttempt {
    Single,
    First,
    Retry,
}

#[derive(Debug)]
pub enum CommitOutcome {
    Written(AssignedIds),
    Conflict,
}

impl SetAttempt {
    pub async fn run<R, T, F>(
        needs_retry: bool,
        request: R,
        apply: impl Fn(R, SetAttempt) -> F,
    ) -> trc::Result<T>
    where
        R: Clone,
        F: Future<Output = trc::Result<T>>,
    {
        if !needs_retry {
            return apply(request, SetAttempt::Single).await;
        }

        let retry = request.clone();
        match apply(request, SetAttempt::First).await {
            Err(err) if err.is_assertion_failure() && !err.is_partial_write() => {
                apply(retry, SetAttempt::Retry).await
            }
            result => result,
        }
    }

    pub fn reads_current(self) -> bool {
        self == SetAttempt::Retry
    }

    pub fn outcome(
        self,
        result: trc::Result<AssignedIds>,
        atomic: bool,
    ) -> trc::Result<CommitOutcome> {
        match result {
            Err(err) if atomic && self == SetAttempt::First => Err(err),
            result => CommitOutcome::new(result),
        }
    }
}

impl CommitOutcome {
    pub fn new(result: trc::Result<AssignedIds>) -> trc::Result<Self> {
        match result {
            Ok(assigned_ids) => Ok(CommitOutcome::Written(assigned_ids)),
            Err(err) if err.is_assertion_failure() && !err.is_partial_write() => {
                Ok(CommitOutcome::Conflict)
            }
            Err(err) => Err(err),
        }
    }
}
