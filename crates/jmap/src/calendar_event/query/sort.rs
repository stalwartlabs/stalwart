/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::EventQuery;
use crate::api::items::{MatchedItems, RankItems};
use calcard::common::timezone::Tz;
use common::GroupwareResourceRef;
use groupware::calendar::{EVENT_FLOATING_START, expand::LocalTimeResolver};
use jmap_proto::{method::query::Comparator, object::calendar_event::CalendarEventComparator};
use store::{roaring::RoaringBitmap, search::QueryResults};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EventSortKey {
    Id,
    Start,
    Uid,
    Created,
    Updated,
}

#[derive(Debug)]
pub(super) struct EventSort {
    keys: Vec<(EventSortKey, bool)>,
}

impl EventSort {
    pub(super) fn parse(
        comparators: Vec<Comparator<CalendarEventComparator>>,
    ) -> trc::Result<Self> {
        let mut keys = comparators
            .into_iter()
            .map(|comparator| {
                let key = match comparator.property {
                    CalendarEventComparator::Id => EventSortKey::Id,
                    CalendarEventComparator::Start => EventSortKey::Start,
                    CalendarEventComparator::Uid => EventSortKey::Uid,
                    CalendarEventComparator::Created => EventSortKey::Created,
                    CalendarEventComparator::Updated => EventSortKey::Updated,
                    CalendarEventComparator::_T(other) => {
                        return Err(trc::JmapEvent::UnsupportedSort.into_err().details(other));
                    }
                };
                Ok((key, comparator.is_ascending))
            })
            .collect::<trc::Result<Vec<_>>>()?;
        if let Some(position) = keys.iter().position(|(key, _)| *key == EventSortKey::Id) {
            keys.truncate(position + 1);
            if position > 0 && keys.last().is_some_and(|(_, is_ascending)| *is_ascending) {
                keys.pop();
            }
        }
        Ok(EventSort { keys })
    }

    pub(super) fn apply(self, query: &EventQuery<'_>, results: RoaringBitmap) -> Vec<u32> {
        if results.len() < 2 {
            return results.into_iter().collect();
        }
        match self.keys.as_slice() {
            [] | [(EventSortKey::Id, true)] => results.into_iter().collect(),
            [(EventSortKey::Id, false)] => results.into_iter().rev().collect(),
            keys => {
                let floating_tz = (!query.default_tz.is_utc()).then_some(query.default_tz);
                let items = query.cache.matched_items(&results);
                let comparators = keys
                    .iter()
                    .map(|(key, is_ascending)| match key {
                        EventSortKey::Id => {
                            items.rank_by(|item| Some(item.document_id()), *is_ascending)
                        }
                        EventSortKey::Start => {
                            items.rank_by(|item| item.event_start(floating_tz), *is_ascending)
                        }
                        EventSortKey::Uid => items.rank_by(|item| item.uid(), *is_ascending),
                        EventSortKey::Created => {
                            items.rank_by(|item| item.created_at(), *is_ascending)
                        }
                        EventSortKey::Updated => {
                            items.rank_by(|item| item.modified_at(), *is_ascending)
                        }
                    })
                    .collect();
                QueryResults::new(results, comparators).into_sorted()
            }
        }
    }
}

trait EventStart {
    fn event_start(&self, floating_tz: Option<Tz>) -> Option<i64>;
}

impl EventStart for GroupwareResourceRef<'_> {
    fn event_start(&self, floating_tz: Option<Tz>) -> Option<i64> {
        let (start, _) = self.event_time_range()?;
        Some(
            match floating_tz.filter(|_| {
                self.event_flags()
                    .is_some_and(|flags| flags & EVENT_FLOATING_START != 0)
            }) {
                Some(tz) => tz.resolve_local(start).unwrap_or(start),
                None => start,
            },
        )
    }
}
