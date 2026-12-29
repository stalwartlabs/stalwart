/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::CalendarEvent;
use crate::{
    common::{
        DateTimeResult,
        timezone::{NominalDuration, Tz, ZonedDateTime},
    },
    icalendar::{ICalendarComponentType, ICalendarRecurrenceRule},
};
use ahash::{AHashMap, AHashSet};
use jiff::{SignedDuration, civil};
use std::{collections::hash_map::Entry, hash::Hash};

#[derive(Debug, Clone, Copy)]
pub(super) enum DefaultDuration {
    Exact(SignedDuration),
    Nominal(NominalDuration),
}

impl DefaultDuration {
    pub(super) fn between(start: ZonedDateTime, end: ZonedDateTime, has_time: bool) -> Self {
        if has_time {
            Self::Exact(SignedDuration::from_secs(
                end.timestamp() - start.timestamp(),
            ))
        } else {
            Self::Nominal(NominalDuration::new(end.days_since(start), 0))
        }
    }

    pub(super) fn shift(from: ZonedDateTime, to: ZonedDateTime) -> Self {
        if from.timezone() == to.timezone() {
            Self::Nominal(NominalDuration::between(from, to))
        } else {
            Self::Exact(to.signed_duration_since(from))
        }
    }

    pub(super) fn after(&self, start: ZonedDateTime) -> Option<ZonedDateTime> {
        match self {
            Self::Exact(duration) => start.checked_add(*duration),
            Self::Nominal(duration) => start.checked_add_nominal(*duration),
        }
    }
}

pub(super) struct CalendarEventBuilder<'x> {
    pub(super) event: Option<CalendarEvent>,
    pub(super) component_type: &'x ICalendarComponentType,
    pub(super) start_tz: Tz,
    pub(super) default_duration: DefaultDuration,
    pub(super) inherits_start: bool,
    pub(super) instance_end: InstanceEnd,
    pub(super) dt_start_zoned: ZonedDateTime,
    pub(super) is_date: bool,
    pub(super) rrule: Option<&'x ICalendarRecurrenceRule>,
    pub(super) uid: Option<&'x str>,
    pub(super) sequence: i64,
    pub(super) rdates: Vec<RecurrenceInstance>,
    pub(super) rdate_starts: AHashSet<ZonedDateTime>,
    pub(super) exdates: Vec<(Option<Tz>, DateTimeResult)>,
    pub(super) rid: Option<ZonedDateTime>,
    pub(super) rid_this_and_future: bool,
}

#[derive(Debug, Clone, Copy)]
pub(super) struct RecurrenceInstance {
    pub(super) event: CalendarEvent,
    pub(super) length: InstanceLength,
}

#[derive(Debug, Clone, Copy)]
pub(super) struct InstanceLength {
    pub(super) duration: DefaultDuration,
    pub(super) is_date: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum InstanceEnd {
    Inherited,
    Relative,
    Fixed,
}

impl InstanceEnd {
    pub(super) fn of(tz_id: Option<&str>, end: &DateTimeResult) -> Self {
        if tz_id.is_some() || end.tz().is_some() {
            InstanceEnd::Fixed
        } else {
            InstanceEnd::Relative
        }
    }
}

impl CalendarEventBuilder<'_> {
    pub(super) fn length(&self) -> InstanceLength {
        InstanceLength {
            duration: self.default_duration,
            is_date: self.is_date,
        }
    }

    pub(super) fn anchor(&self, recurrence_id: ZonedDateTime) -> Option<ZonedDateTime> {
        if recurrence_id.timezone().is_floating() {
            self.start_tz.from_local(recurrence_id.naive_local())
        } else {
            Some(recurrence_id.with_timezone(self.start_tz))
        }
    }

    pub(super) fn replacing(
        &self,
        start: ZonedDateTime,
        replaced: InstanceLength,
    ) -> Option<(CalendarEvent, DefaultDuration)> {
        let event = self.event?;
        if !self.inherits_start || self.is_date != replaced.is_date {
            return Some((event, self.default_duration));
        }
        let (end, duration) = match self.instance_end {
            InstanceEnd::Fixed => (
                event.end,
                DefaultDuration::Exact(event.end.signed_duration_since(start)),
            ),
            InstanceEnd::Relative => (
                self.default_duration.after(start).unwrap_or(event.end),
                self.default_duration,
            ),
            InstanceEnd::Inherited => (
                replaced.duration.after(start).unwrap_or(event.end),
                replaced.duration,
            ),
        };
        Some((
            CalendarEvent {
                start,
                end,
                ..event
            },
            duration,
        ))
    }
}

type OverriddenInstance<'x> = (u32, CalendarEventBuilder<'x>);

type OverrideKey<'x, T> = (Option<&'x str>, &'x ICalendarComponentType, T);

#[derive(Default)]
pub(super) struct OverriddenInstances<'x> {
    zoned: AHashMap<OverrideKey<'x, ZonedDateTime>, OverriddenInstance<'x>>,
    floating: AHashMap<OverrideKey<'x, civil::DateTime>, OverriddenInstance<'x>>,
}

impl<'x> OverriddenInstances<'x> {
    pub(super) fn insert(&mut self, comp_id: u32, instance: CalendarEventBuilder<'x>) {
        match instance.rid {
            Some(rid) if rid.timezone().is_floating() => {
                Self::insert_latest(
                    &mut self.floating,
                    (instance.uid, instance.component_type, rid.naive_local()),
                    (comp_id, instance),
                );
            }
            Some(rid) => {
                Self::insert_latest(
                    &mut self.zoned,
                    (instance.uid, instance.component_type, rid),
                    (comp_id, instance),
                );
            }
            None => {}
        }
    }

    fn insert_latest<K: Eq + Hash>(
        instances: &mut AHashMap<K, OverriddenInstance<'x>>,
        key: K,
        instance: OverriddenInstance<'x>,
    ) {
        match instances.entry(key) {
            Entry::Occupied(current) if current.get().1.sequence > instance.1.sequence => {}
            Entry::Occupied(mut current) => {
                current.insert(instance);
            }
            Entry::Vacant(slot) => {
                slot.insert(instance);
            }
        }
    }

    pub(super) fn take(
        &mut self,
        series: &CalendarEventBuilder<'x>,
        start: &ZonedDateTime,
    ) -> Option<OverriddenInstance<'x>> {
        (!self.zoned.is_empty())
            .then(|| {
                self.zoned
                    .remove(&(series.uid, series.component_type, *start))
            })
            .flatten()
            .or_else(|| {
                (!self.floating.is_empty())
                    .then(|| {
                        self.floating.remove(&(
                            series.uid,
                            series.component_type,
                            start.naive_local(),
                        ))
                    })
                    .flatten()
            })
    }

    pub(super) fn into_events<'y>(
        self,
        recurrences: &'y [(u32, CalendarEventBuilder<'x>)],
    ) -> impl Iterator<Item = CalendarEvent> + use<'x, 'y> {
        let series = if self.zoned.is_empty() && self.floating.is_empty() {
            AHashMap::new()
        } else {
            recurrences
                .iter()
                .rev()
                .map(|(_, series)| ((series.uid, series.component_type), series))
                .collect::<AHashMap<_, _>>()
        };
        self.zoned
            .into_values()
            .chain(self.floating.into_values())
            .filter_map(move |(_, instance)| {
                series
                    .get(&(instance.uid, instance.component_type))
                    .and_then(|series| {
                        instance.replacing(series.anchor(instance.rid?)?, series.length())
                    })
                    .map(|(replacement, _)| replacement)
                    .or(instance.event)
            })
    }
}
