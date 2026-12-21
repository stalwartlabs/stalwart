/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

const COPY_FACTOR: usize = 8;

#[derive(Debug, Default)]
pub(crate) struct CopyBudget {
    left: usize,
    has_refused: bool,
}

impl CopyBudget {
    pub(crate) fn new(input_size: usize, min: usize) -> Self {
        Self::with_size(input_size.saturating_mul(COPY_FACTOR).max(min))
    }

    pub(crate) fn with_size(bytes: usize) -> Self {
        Self {
            left: bytes,
            has_refused: false,
        }
    }

    pub(crate) fn unlimited() -> Self {
        Self::with_size(usize::MAX)
    }

    pub(crate) fn allows(&mut self, bytes: usize) -> bool {
        let is_allowed = bytes <= self.left;
        self.has_refused |= !is_allowed;
        is_allowed
    }

    pub(crate) fn take(&mut self, bytes: usize) -> bool {
        let has_budget = self.allows(bytes);
        if has_budget {
            self.left -= bytes;
        }
        has_budget
    }

    pub(crate) fn take_or_charge(&mut self, bytes: usize, refused: usize) -> bool {
        let has_budget = self.take(bytes);
        if !has_budget {
            self.left = self.left.saturating_sub(refused);
        }
        has_budget
    }

    pub(crate) fn has_refused(&self) -> bool {
        self.has_refused
    }
}
