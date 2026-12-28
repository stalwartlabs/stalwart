/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{Shape, Subspace};

#[cfg(any(feature = "postgres", feature = "mysql"))]
pub(crate) mod chunk;
#[cfg(any(feature = "postgres", feature = "mysql"))]
pub(crate) mod iterate;
#[cfg(any(feature = "postgres", feature = "mysql"))]
pub(crate) mod point_scan;
#[cfg(any(feature = "postgres", feature = "mysql"))]
pub(crate) mod pool;
#[cfg(any(feature = "postgres", feature = "mysql"))]
pub(crate) mod range_scan;
#[cfg(any(feature = "postgres", feature = "mysql"))]
pub(crate) mod search;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ValueColumn {
    Skip,
    Bytes,
    Counter,
}

impl ValueColumn {
    #[inline]
    pub(crate) fn new(values: bool, subspace: Subspace) -> Self {
        match (values, subspace.shape()) {
            (false, _) => ValueColumn::Skip,
            (true, Shape::Counter) => ValueColumn::Counter,
            (true, _) => ValueColumn::Bytes,
        }
    }

    #[inline]
    pub(crate) fn is_selected(self) -> bool {
        self != ValueColumn::Skip
    }
}
