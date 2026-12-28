/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::common::timezone::Tz;
use ahash::AHashMap;
use std::{borrow::Borrow, hash::Hash, str::FromStr};

pub struct TzResolver<T> {
    tzs: AHashMap<T, Tz>,
    default: Tz,
}

impl<T> TzResolver<T>
where
    T: Borrow<str> + Hash + Eq,
{
    pub fn resolve(&self, tz_name: &str) -> Option<Tz> {
        self.tzs
            .get(tz_name)
            .copied()
            .or_else(|| Tz::from_str(tz_name).ok())
    }

    pub fn resolve_or_default(&self, tz_name: Option<&str>) -> Tz {
        tz_name
            .and_then(|tz_name| self.resolve(tz_name))
            .unwrap_or(self.default)
    }

    pub fn with_default(mut self, default: impl Into<Tz>) -> Self {
        self.default = default.into();
        self
    }
}

impl<T> FromIterator<(T, Tz)> for TzResolver<T>
where
    T: Hash + Eq,
{
    fn from_iter<I: IntoIterator<Item = (T, Tz)>>(iter: I) -> Self {
        TzResolver {
            tzs: iter.into_iter().collect(),
            default: Tz::Floating,
        }
    }
}
