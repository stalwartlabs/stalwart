/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::{component::PublishedSource, zones::ZoneRange};
use crate::calendar::{EVENT_DRAFT, EVENT_SECRET, expand::SECONDS_PER_DAY};
use calcard::{
    common::timezone::Tz,
    icalendar::{ArchivedICalendar, ArchivedICalendarRecurrenceRule, ArchivedICalendarValue},
};
use common::GroupwareResources;
use store::{roaring::RoaringBitmap, xxhash_rust::xxh3::Xxh3};

const LONG_EVENT: i64 = SECONDS_PER_DAY;
const YEAR: i64 = 366 * SECONDS_PER_DAY;
const MIN_ZONE_START: i64 = -2_208_988_800;
const MIN_ZONE_YEARS: i64 = 2;
const MAX_ZONE_YEARS: i64 = 10;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PublishedPeriod {
    pub cutoff: Option<i64>,
    pub max_instances: usize,
}

pub struct PublishedEvents {
    period: PublishedPeriod,
    ids: Vec<u32>,
    done: usize,
    maybe_ended: RoaringBitmap,
    start: i64,
    end: i64,
    hash: u64,
}

impl PublishedEvents {
    pub fn select(
        resources: &GroupwareResources,
        calendar_id: u32,
        period: PublishedPeriod,
    ) -> Self {
        let mut events = PublishedEvents {
            period,
            ids: Vec::new(),
            done: 0,
            maybe_ended: RoaringBitmap::new(),
            start: i64::MAX,
            end: i64::MIN,
            hash: 0,
        };
        let mut hasher = Xxh3::new();
        for event in resources.children(calendar_id) {
            let Some(((start, end), flags)) = event
                .resource
                .event_time_range()
                .zip(event.resource.event_flags())
            else {
                continue;
            };
            if flags & (EVENT_DRAFT | EVENT_SECRET) != 0 {
                continue;
            }
            if period.cutoff.is_some_and(|cutoff| end < cutoff) {
                if end - start <= LONG_EVENT {
                    continue;
                }
                events.maybe_ended.insert(event.document_id());
            }
            events.ids.push(event.document_id());
            let version = u64::from(event.document_id()) << 32 | u64::from(event.resource.etag());
            hasher.update(&version.to_le_bytes());
            events.start = events.start.min(start);
            events.end = events.end.max(end);
        }
        events.ids.sort_unstable();
        events.hash = hasher.digest();
        events
    }

    pub fn content_hash(&self) -> u64 {
        self.hash
    }

    pub fn next_ids(&self, limit: usize) -> Vec<u32> {
        let ids = self.remaining_ids();
        ids.get(..limit).unwrap_or(ids).to_vec()
    }

    pub fn skip_through(&mut self, document_id: u32) {
        self.done += self
            .remaining_ids()
            .partition_point(|id| *id <= document_id);
    }

    fn remaining_ids(&self) -> &[u32] {
        self.ids.get(self.done..).unwrap_or_default()
    }

    pub fn includes(&self, document_id: u32, event: &ArchivedICalendar) -> bool {
        !self.maybe_ended.contains(document_id)
            || event
                .publishable_events()
                .flat_map(|component| component.entries.iter())
                .flat_map(|entry| entry.values.iter())
                .any(|value| match value {
                    ArchivedICalendarValue::RecurrenceRule(rule) => self.period.may_continue(rule),
                    _ => false,
                })
    }

    pub(super) fn history_start(&self) -> i64 {
        self.period.cutoff.unwrap_or(i64::MIN)
    }

    pub(super) fn zone_range(&self, now: i64) -> ZoneRange {
        ZoneRange {
            from: self
                .start
                .min(now)
                .saturating_sub(SECONDS_PER_DAY)
                .max(MIN_ZONE_START),
            to: self
                .end
                .clamp(now + MIN_ZONE_YEARS * YEAR, now + MAX_ZONE_YEARS * YEAR),
        }
    }
}

impl PublishedPeriod {
    fn may_continue(&self, rule: &ArchivedICalendarRecurrenceRule) -> bool {
        match (rule.until.as_ref(), rule.count.as_ref()) {
            (Some(until), _) => until.to_date_time_with_tz(Tz::UTC).is_none_or(|until| {
                self.cutoff.is_none_or(|cutoff| {
                    until.timestamp().saturating_add(SECONDS_PER_DAY) >= cutoff
                })
            }),
            (None, Some(count)) => count.to_native() as usize >= self.max_instances,
            (None, None) => true,
        }
    }
}
