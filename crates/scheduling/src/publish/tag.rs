/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use groupware::calendar::publish::PublishedPeriod;
use registry::schema::enums::CalendarLinkDetail;
use std::fmt::{self, Display};
use store::xxhash_rust::xxh3::Xxh3;

const FEED_VERSION: u8 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FeedTag {
    pub(super) change_id: u64,
    pub(super) view: u64,
    pub(super) content: u64,
}

pub(super) struct FeedView {
    pub detail: CalendarLinkDetail,
    pub period: PublishedPeriod,
    pub busy_title: &'static str,
    pub owner_name: String,
}

impl FeedView {
    pub fn hash(&self) -> u64 {
        let detail = match self.detail {
            CalendarLinkDetail::Busy => 0,
            CalendarLinkDetail::Full => 1,
        };
        let mut hasher = Xxh3::new();
        hasher.update(&[FEED_VERSION, detail, u8::from(self.period.cutoff.is_some())]);
        hasher.update(&self.period.cutoff.unwrap_or_default().to_le_bytes());
        hasher.update(&(self.period.max_instances as u64).to_le_bytes());
        hasher.update(self.busy_title.as_bytes());
        hasher.update(&[0]);
        hasher.update(self.owner_name.as_bytes());
        hasher.digest()
    }
}

impl FeedTag {
    pub(super) fn find(tags: &str, view: u64) -> Option<Self> {
        tags.split(',')
            .filter_map(FeedTag::parse)
            .find(|tag| tag.view == view)
    }

    fn parse(tag: &str) -> Option<Self> {
        let tag = tag.trim();
        let mut parts = tag
            .strip_prefix("W/")
            .unwrap_or(tag)
            .strip_prefix('"')?
            .strip_suffix('"')?
            .split('-')
            .map(|part| u64::from_str_radix(part, 16).ok());
        let tag = FeedTag {
            change_id: parts.next()??,
            view: parts.next()??,
            content: parts.next()??,
        };
        parts.next().is_none().then_some(tag)
    }
}

impl Display for FeedTag {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "W/\"{:x}-{:x}-{:x}\"",
            self.change_id, self.view, self.content
        )
    }
}

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../../stalwart-tests/unit/scheduling/src/publish/tag/tests.rs"]
mod tests;
