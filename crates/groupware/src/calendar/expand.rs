/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::{AlarmDelta, ArchivedCalendarEventData, alarm::CalendarView};
use crate::calendar::CalendarEventData;
use ahash::AHashSet;
use calcard::{
    common::{
        DateTimeResult,
        timezone::{Tz, ZonedDateTime},
    },
    icalendar::{
        ArchivedICalendarComponent, ArchivedICalendarParameterName, ICalendarComponent,
        ICalendarParameterName, ICalendarProperty, ICalendarValue,
    },
};
use jiff::{SignedDuration, Timestamp, civil::DateTime};
use std::{cell::LazyCell, str::FromStr};
use store::write::bitpack::BitpackIterator;
use types::{OverlapCondition, OverlapRule, TimeRange};
use utils::codec::leb128::Leb128;

const RECURRENCE_KEY_EPOCH: i64 = -2208988800;
const RECURRENCE_KEY_GRANULARITY: i64 = 60;
pub const SECONDS_PER_DAY: i64 = 86_400;
const NAIVE_EPOCH: DateTime = DateTime::constant(1970, 1, 1, 0, 0, 0, 0);
pub const MAX_UTC_OFFSET: i64 = SECONDS_PER_DAY;
const EXPANSION_SKIP_MARGIN: i64 = 2 * MAX_UTC_OFFSET;

pub trait NaiveTimestamp: Sized {
    fn naive_timestamp(&self) -> i64;

    fn from_naive_timestamp(timestamp: i64) -> Option<Self>;
}

impl NaiveTimestamp for DateTime {
    fn naive_timestamp(&self) -> i64 {
        self.duration_since(NAIVE_EPOCH).as_secs()
    }

    fn from_naive_timestamp(timestamp: i64) -> Option<Self> {
        NAIVE_EPOCH
            .checked_add(SignedDuration::from_secs(timestamp))
            .ok()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct RecurrenceKey(u32);

impl RecurrenceKey {
    pub fn from_recurrence_id(recurrence_id_naive: i64) -> Option<Self> {
        u32::try_from(
            recurrence_id_naive
                .checked_sub(RECURRENCE_KEY_EPOCH)?
                .div_euclid(RECURRENCE_KEY_GRANULARITY),
        )
        .ok()?
        .checked_add(1)
        .map(RecurrenceKey)
    }

    pub fn to_naive_timestamp(self) -> i64 {
        RECURRENCE_KEY_EPOCH + (self.0 as i64 - 1) * RECURRENCE_KEY_GRANULARITY
    }

    pub fn from_prefix(prefix: u32) -> Option<Self> {
        (prefix != 0).then_some(RecurrenceKey(prefix))
    }

    pub fn prefix(self) -> u32 {
        self.0
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecurrenceId {
    pub utc: i64,
    pub naive: i64,
}

impl RecurrenceId {
    fn from_utc(utc: i64, tz: Tz) -> Option<Self> {
        Some(RecurrenceId {
            utc,
            naive: tz
                .from_timestamp(Timestamp::from_second(utc).ok()?)
                .naive_timestamp(),
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecurrenceZone {
    Series(Tz),
    Named(Tz),
    Component(Tz),
}

impl RecurrenceZone {
    pub fn tz(self) -> Tz {
        match self {
            RecurrenceZone::Series(tz)
            | RecurrenceZone::Named(tz)
            | RecurrenceZone::Component(tz) => tz,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SeriesRecurrence {
    pub id: RecurrenceId,
    pub zone: RecurrenceZone,
    pub is_this_and_future: bool,
}

pub struct RecurrenceEntry<'x> {
    tz_id: Option<&'x str>,
    date_time: DateTimeResult,
    is_this_and_future: bool,
}

impl RecurrenceEntry<'_> {
    fn named_tz(&self) -> Option<Tz> {
        self.tz_id.and_then(|tz_id| Tz::from_str(tz_id).ok())
    }

    fn resolve(&self, tz: Tz) -> Option<RecurrenceId> {
        let date_time = self.date_time.to_date_time_with_tz(tz)?.with_timezone(tz);
        Some(RecurrenceId {
            utc: date_time.timestamp(),
            naive: date_time.naive_timestamp(),
        })
    }
}

pub trait ComponentRecurrenceId {
    fn recurrence_entry(&self) -> Option<RecurrenceEntry<'_>>;

    fn recurrence_id(&self, fallback_tz: Tz) -> Option<RecurrenceId> {
        let entry = self.recurrence_entry()?;
        entry.resolve(entry.named_tz().unwrap_or(fallback_tz))
    }

    fn series_recurrence(
        &self,
        component_tz: Tz,
        series_tz: impl FnOnce() -> Option<Tz>,
    ) -> Option<SeriesRecurrence> {
        let entry = self.recurrence_entry()?;
        let named_tz = entry.named_tz();
        let tz = named_tz.unwrap_or(component_tz);
        let id = entry.resolve(tz)?;
        let (id, zone) = match named_tz.or(entry.date_time.tz()).and_then(|_| series_tz()) {
            Some(series_tz) => (
                if series_tz == tz {
                    id
                } else {
                    RecurrenceId::from_utc(id.utc, series_tz)?
                },
                RecurrenceZone::Series(series_tz),
            ),
            None => (
                id,
                named_tz.map_or(RecurrenceZone::Component(tz), RecurrenceZone::Named),
            ),
        };
        Some(SeriesRecurrence {
            id,
            zone,
            is_this_and_future: entry.is_this_and_future,
        })
    }
}

impl ComponentRecurrenceId for ArchivedICalendarComponent {
    fn recurrence_entry(&self) -> Option<RecurrenceEntry<'_>> {
        let entry = self.property(&ICalendarProperty::RecurrenceId)?;
        Some(RecurrenceEntry {
            tz_id: entry.tz_id(),
            date_time: entry
                .values
                .first()?
                .as_partial_date_time()?
                .to_date_time()?,
            is_this_and_future: entry
                .params
                .iter()
                .any(|param| param.name == ArchivedICalendarParameterName::Range),
        })
    }
}

impl ComponentRecurrenceId for ICalendarComponent {
    fn recurrence_entry(&self) -> Option<RecurrenceEntry<'_>> {
        let entry = self.property(&ICalendarProperty::RecurrenceId)?;
        Some(RecurrenceEntry {
            tz_id: entry.tz_id(),
            date_time: entry
                .values
                .first()?
                .as_partial_date_time()?
                .to_date_time()?,
            is_this_and_future: entry
                .params
                .iter()
                .any(|param| param.name == ICalendarParameterName::Range),
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct RecurrenceShift {
    tz: Tz,
    nominal: i64,
    exact: i64,
}

impl RecurrenceShift {
    pub(crate) fn new(
        tz: Tz,
        start_naive: i64,
        recurrence_id: RecurrenceId,
        recurrence_tz: Tz,
    ) -> Option<Self> {
        let recurrence_naive = if recurrence_tz == tz {
            recurrence_id.naive
        } else {
            RecurrenceId::from_utc(recurrence_id.utc, tz)?.naive
        };
        Some(RecurrenceShift {
            tz,
            nominal: start_naive - recurrence_naive,
            exact: resolve_local(tz, start_naive)? - recurrence_id.utc,
        })
    }

    pub(crate) fn recurrence_id(
        &self,
        tz: Tz,
        flags: RangeFlags,
        start_naive: i64,
        recurrence_tz: Tz,
    ) -> Option<RecurrenceId> {
        if tz == self.tz {
            let naive = start_naive - self.nominal;
            let utc = resolve_local(tz, naive)?;
            if recurrence_tz == tz {
                Some(RecurrenceId { utc, naive })
            } else {
                RecurrenceId::from_utc(utc, recurrence_tz)
            }
        } else {
            RecurrenceId::from_utc(
                flags.resolve_start(tz, start_naive)?.timestamp() - self.exact,
                recurrence_tz,
            )
        }
    }
}

#[derive(Debug, Default)]
struct ThisAndFutureShifts(Vec<(u32, RecurrenceShift)>);

impl ThisAndFutureShifts {
    fn recurrence_id(
        &mut self,
        comp_id: u32,
        flags: RangeFlags,
        own_recurrence_id: Option<RecurrenceId>,
        component_tz: Tz,
        start_naive: i64,
        recurrence_tz: Tz,
    ) -> Option<RecurrenceId> {
        match own_recurrence_id {
            Some(own_recurrence_id) => {
                self.0.extend(
                    RecurrenceShift::new(
                        component_tz,
                        start_naive,
                        own_recurrence_id,
                        recurrence_tz,
                    )
                    .map(|shift| (comp_id, shift)),
                );
                None
            }
            None => self
                .0
                .iter()
                .find(|(id, _)| *id == comp_id)
                .and_then(|(_, shift)| {
                    shift.recurrence_id(component_tz, flags, start_naive, recurrence_tz)
                }),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CalendarEventExpansion {
    pub comp_id: u32,
    pub own_recurrence_id: Option<RecurrenceId>,
    pub series_recurrence_id: Option<RecurrenceId>,
    pub start: i64,
    pub end: i64,
    pub start_naive: i64,
    pub end_naive: i64,
    pub start_tz: Tz,
    pub end_tz: Tz,
    pub flags: RangeFlags,
}

impl CalendarEventExpansion {
    pub fn alarm_time(&self, delta: &AlarmDelta, default_tz: Tz) -> Option<i64> {
        delta.to_timestamp(
            &self.flags.resolve_start(self.start_tz, self.start_naive)?,
            &self.flags.resolve_end(self.end_tz, self.end_naive)?,
            default_tz,
        )
    }

    pub fn recurrence_id(&self) -> RecurrenceId {
        self.own_recurrence_id
            .or(self.series_recurrence_id)
            .unwrap_or(RecurrenceId {
                utc: self.start,
                naive: self.start_naive,
            })
    }

    pub fn recurrence_key(&self) -> Option<RecurrenceKey> {
        RecurrenceKey::from_recurrence_id(self.recurrence_id().naive)
    }
}

impl ArchivedCalendarEventData {
    pub fn component_tz(&self, comp_id: u32) -> Option<Tz> {
        self.time_ranges
            .iter()
            .find(|range| range.id.to_native() as u32 == comp_id)
            .and_then(|range| Tz::from_id(range.start_tz.to_native()))
    }

    pub fn series_tz(&self) -> Option<Tz> {
        self.event.series_tz()
    }

    pub fn expand(
        &self,
        default_tz: Tz,
        limit: TimeRange,
        rule: OverlapRule,
    ) -> Option<Vec<CalendarEventExpansion>> {
        self.expand_instances(default_tz, limit, rule)
    }
}

#[derive(Clone, Copy)]
struct TimeRangeView<'x> {
    id: u16,
    start_tz: u16,
    end_tz: u16,
    duration: i32,
    flags: u8,
    instances: &'x [u8],
}

trait ExpansionSource {
    type Component: ComponentRecurrenceId;

    fn base_offset(&self) -> i64;

    fn time_ranges(&self) -> impl Iterator<Item = TimeRangeView<'_>> + Clone;

    fn component(&self, comp_id: u32) -> Option<&Self::Component>;

    fn calendar_tz(&self) -> Option<Tz>;

    fn expand_instances(
        &self,
        default_tz: Tz,
        limit: TimeRange,
        rule: OverlapRule,
    ) -> Option<Vec<CalendarEventExpansion>> {
        let time_ranges = self.time_ranges();
        let mut expansion = Vec::with_capacity(time_ranges.size_hint().0);
        let base_offset = self.base_offset();
        let series_tz = LazyCell::new(|| self.calendar_tz());
        let mut shifts = ThisAndFutureShifts::default();

        'outer: for (range_index, range) in time_ranges.clone().enumerate() {
            let instances = range.instances;
            let (offset_or_count, bytes_read) = u32::from_leb128(instances)?;

            let comp_id = range.id as u32;
            let component = self.component(comp_id)?;
            let duration = range.duration as i64;
            let flags = RangeFlags::from_bits(range.flags);
            let condition = flags.condition();
            let component_tz = Tz::from_id(range.start_tz)?;
            let recurrence = component.series_recurrence(component_tz, || *series_tz);
            let mut own_recurrence_id = recurrence.map(|recurrence| recurrence.id).filter(|_| {
                time_ranges
                    .clone()
                    .take(range_index)
                    .all(|prior| prior.id != range.id)
            });
            let this_and_future_tz = recurrence
                .filter(|recurrence| recurrence.is_this_and_future)
                .map(|recurrence| recurrence.zone.tz());
            let mut start_tz = component_tz;
            let mut end_tz = Tz::from_id(range.end_tz)?;

            if start_tz.is_floating() && !default_tz.is_floating() {
                start_tz = default_tz;
            }
            if end_tz.is_floating() && !default_tz.is_floating() {
                end_tz = default_tz;
            }

            if instances.len() > bytes_read {
                let skip_before = (limit.start <= limit.end
                    && (rule == OverlapRule::Jmap || condition != OverlapCondition::TodoCreated))
                    .then(|| limit.start.saturating_sub(EXPANSION_SKIP_MARGIN));
                let unpacker =
                    BitpackIterator::from_bytes_and_offset(instances, bytes_read, offset_or_count);
                for start_offset in unpacker {
                    let own_recurrence_id = own_recurrence_id.take();
                    let start_date_naive = base_offset.saturating_add(start_offset as i64);
                    let end_date_naive = start_date_naive.saturating_add(duration);
                    let series_recurrence_id = this_and_future_tz.and_then(|recurrence_tz| {
                        shifts.recurrence_id(
                            comp_id,
                            flags,
                            own_recurrence_id,
                            component_tz,
                            start_date_naive,
                            recurrence_tz,
                        )
                    });
                    if skip_before
                        .is_some_and(|before| start_date_naive < before && end_date_naive < before)
                    {
                        continue;
                    }
                    let (Some(start), Some(end)) = (
                        flags.resolve_start(start_tz, start_date_naive),
                        flags.resolve_end(end_tz, end_date_naive),
                    ) else {
                        continue;
                    };
                    let (start, end) = (start.timestamp(), end.timestamp());

                    if limit.matches(rule, condition, start, end) {
                        expansion.push(CalendarEventExpansion {
                            comp_id,
                            own_recurrence_id,
                            series_recurrence_id,
                            start,
                            end,
                            start_naive: start_date_naive,
                            end_naive: end_date_naive,
                            start_tz,
                            end_tz,
                            flags,
                        });
                    } else if start > limit.end {
                        continue 'outer;
                    }
                }
            } else {
                let start_date_naive = base_offset.saturating_add(offset_or_count as i64);
                let end_date_naive = start_date_naive.saturating_add(duration);
                let series_recurrence_id = this_and_future_tz.and_then(|recurrence_tz| {
                    shifts.recurrence_id(
                        comp_id,
                        flags,
                        own_recurrence_id,
                        component_tz,
                        start_date_naive,
                        recurrence_tz,
                    )
                });
                if let (Some(start), Some(end)) = (
                    flags.resolve_start(start_tz, start_date_naive),
                    flags.resolve_end(end_tz, end_date_naive),
                ) && limit.matches(rule, condition, start.timestamp(), end.timestamp())
                {
                    expansion.push(CalendarEventExpansion {
                        comp_id,
                        own_recurrence_id,
                        series_recurrence_id,
                        start: start.timestamp(),
                        end: end.timestamp(),
                        start_naive: start_date_naive,
                        end_naive: end_date_naive,
                        start_tz,
                        end_tz,
                        flags,
                    });
                }
            }
        }

        Some(expansion)
    }
}

impl ExpansionSource for ArchivedCalendarEventData {
    type Component = ArchivedICalendarComponent;

    fn calendar_tz(&self) -> Option<Tz> {
        self.series_tz()
    }

    fn base_offset(&self) -> i64 {
        self.base_offset.to_native()
    }

    fn time_ranges(&self) -> impl Iterator<Item = TimeRangeView<'_>> + Clone {
        self.time_ranges.iter().map(|range| TimeRangeView {
            id: range.id.to_native(),
            start_tz: range.start_tz.to_native(),
            end_tz: range.end_tz.to_native(),
            duration: range.duration.to_native(),
            flags: range.flags,
            instances: range.instances.as_ref(),
        })
    }

    fn component(&self, comp_id: u32) -> Option<&Self::Component> {
        self.event.components.get(comp_id as usize)
    }
}

impl ExpansionSource for CalendarEventData {
    type Component = ICalendarComponent;

    fn calendar_tz(&self) -> Option<Tz> {
        self.series_tz()
    }

    fn base_offset(&self) -> i64 {
        self.base_offset
    }

    fn time_ranges(&self) -> impl Iterator<Item = TimeRangeView<'_>> + Clone {
        self.time_ranges.iter().map(|range| TimeRangeView {
            id: range.id,
            start_tz: range.start_tz,
            end_tz: range.end_tz,
            duration: range.duration,
            flags: range.flags,
            instances: range.instances.as_ref(),
        })
    }

    fn component(&self, comp_id: u32) -> Option<&Self::Component> {
        self.event.components.get(comp_id as usize)
    }
}

impl CalendarEventData {
    pub fn expand(
        &self,
        default_tz: Tz,
        limit: TimeRange,
        rule: OverlapRule,
    ) -> Option<Vec<CalendarEventExpansion>> {
        self.expand_instances(default_tz, limit, rule)
    }

    pub fn component_tz(&self, comp_id: u32) -> Option<Tz> {
        self.time_ranges
            .iter()
            .find(|range| range.id as u32 == comp_id)
            .and_then(|range| Tz::from_id(range.start_tz))
    }

    pub fn series_tz(&self) -> Option<Tz> {
        self.event.series_tz()
    }

    pub fn expand_from_ids(
        &self,
        keys: &mut AHashSet<RecurrenceKey>,
        default_tz: Tz,
    ) -> Option<Vec<CalendarEventExpansion>> {
        let mut expansion = Vec::with_capacity(keys.len());
        let base_offset = self.base_offset;
        let series_tz = LazyCell::new(|| self.series_tz());
        let mut shifts = ThisAndFutureShifts::default();

        for (range_index, range) in self.time_ranges.iter().enumerate() {
            let instances = range.instances.as_ref();
            let (offset_or_count, bytes_read) = u32::from_leb128(instances)?;
            let comp_id = range.id as u32;
            let component = self.event.components.get(comp_id as usize)?;
            let duration = range.duration as i64;
            let flags = RangeFlags::from_bits(range.flags);
            let component_tz = Tz::from_id(range.start_tz)?;
            let recurrence = component.series_recurrence(component_tz, || *series_tz);
            let mut own_recurrence_id = recurrence.map(|recurrence| recurrence.id).filter(|_| {
                self.time_ranges
                    .iter()
                    .take(range_index)
                    .all(|prior| prior.id != range.id)
            });
            let this_and_future_tz = recurrence
                .filter(|recurrence| recurrence.is_this_and_future)
                .map(|recurrence| recurrence.zone.tz());
            let mut start_tz = component_tz;
            let mut end_tz = Tz::from_id(range.end_tz)?;

            if start_tz.is_floating() && !default_tz.is_floating() {
                start_tz = default_tz;
            }
            if end_tz.is_floating() && !default_tz.is_floating() {
                end_tz = default_tz;
            }

            let mut push_instance = |own_recurrence_id: Option<RecurrenceId>, start_offset: u32| {
                let start_date_naive = base_offset.saturating_add(start_offset as i64);
                let series_recurrence_id = this_and_future_tz.and_then(|recurrence_tz| {
                    shifts.recurrence_id(
                        comp_id,
                        flags,
                        own_recurrence_id,
                        component_tz,
                        start_date_naive,
                        recurrence_tz,
                    )
                });
                let recurrence_id_naive = own_recurrence_id
                    .or(series_recurrence_id)
                    .map_or(start_date_naive, |recurrence_id| recurrence_id.naive);
                if RecurrenceKey::from_recurrence_id(recurrence_id_naive)
                    .is_none_or(|key| !keys.contains(&key))
                {
                    return;
                }

                let end_date_naive = start_date_naive.saturating_add(duration);
                if let (Some(start), Some(end)) = (
                    flags.resolve_start(start_tz, start_date_naive),
                    flags.resolve_end(end_tz, end_date_naive),
                ) {
                    expansion.push(CalendarEventExpansion {
                        comp_id,
                        own_recurrence_id,
                        series_recurrence_id,
                        start: start.timestamp(),
                        end: end.timestamp(),
                        start_naive: start_date_naive,
                        end_naive: end_date_naive,
                        start_tz,
                        end_tz,
                        flags,
                    });
                }
            };

            if instances.len() > bytes_read {
                let unpacker =
                    BitpackIterator::from_bytes_and_offset(instances, bytes_read, offset_or_count);
                for start_offset in unpacker {
                    push_instance(own_recurrence_id.take(), start_offset);
                }
            } else {
                push_instance(own_recurrence_id, offset_or_count);
            }
        }

        keys.retain(|key| {
            !expansion
                .iter()
                .any(|expansion| expansion.recurrence_key() == Some(*key))
        });

        Some(expansion)
    }

    pub fn expand_base(&self, default_tz: Tz) -> Option<CalendarEventExpansion> {
        let (comp_id, component) = self
            .event
            .components
            .iter()
            .enumerate()
            .filter(|(_, component)| component.component_type.is_scheduling_object())
            .min_by_key(|(_, component)| component.is_recurrence_override())?;
        let comp_id = comp_id as u32;
        let dtstart = component.property(&ICalendarProperty::Dtstart)?;
        let start = dtstart.values.first()?.as_partial_date_time()?;
        let start_date_time = start.to_date_time()?;
        let start_date_naive = start_date_time.date_time.naive_timestamp();
        let effective_tz = |tz: Tz| {
            if tz.is_floating() && !default_tz.is_floating() {
                default_tz
            } else {
                tz
            }
        };
        let (component_tz, end_zoned) = match self
            .time_ranges
            .iter()
            .find(|range| range.id as u32 == comp_id)
        {
            Some(range) => (
                Tz::from_id(range.start_tz)?,
                RangeFlags::from_bits(range.flags).resolve_end(
                    effective_tz(Tz::from_id(range.end_tz)?),
                    start_date_naive.saturating_add(range.duration as i64),
                )?,
            ),
            None => {
                let resolver = self.event.build_tz_resolver();
                let start_tz = start_date_time
                    .tz()
                    .unwrap_or_else(|| resolver.resolve_or_default(dtstart.tz_id()));
                let dtend = component.property(&ICalendarProperty::Dtend);
                let end = dtend
                    .and_then(|entry| entry.values.first())
                    .and_then(ICalendarValue::as_partial_date_time)
                    .and_then(|value| value.to_date_time());
                let end_tz = end
                    .as_ref()
                    .and_then(|end| end.tz())
                    .or_else(|| {
                        dtend
                            .and_then(|entry| entry.tz_id())
                            .map(|tz_id| resolver.resolve_or_default(Some(tz_id)))
                    })
                    .unwrap_or(start_tz);
                let end = match (
                    end,
                    component
                        .property(&ICalendarProperty::Duration)
                        .and_then(|entry| entry.values.first()),
                ) {
                    (Some(end), _) => effective_tz(end_tz).from_local(end.date_time)?,
                    (None, Some(ICalendarValue::Duration(duration))) => effective_tz(start_tz)
                        .from_local(start_date_time.date_time)?
                        .checked_add_nominal(duration.to_nominal()?)?,
                    (None, _) if !start.has_time() => resolve_local_zoned(
                        effective_tz(end_tz),
                        start_date_naive + SECONDS_PER_DAY,
                    )?,
                    (None, _) => resolve_local_zoned(effective_tz(end_tz), start_date_naive)?,
                };
                (start_tz, end)
            }
        };
        let start_zoned = resolve_local_zoned(effective_tz(component_tz), start_date_naive)?;

        Some(CalendarEventExpansion {
            comp_id,
            own_recurrence_id: component.recurrence_id(component_tz),
            series_recurrence_id: None,
            start: start_zoned.timestamp(),
            end: end_zoned.timestamp(),
            start_naive: start_date_naive,
            end_naive: end_zoned.naive_timestamp(),
            start_tz: start_zoned.timezone(),
            end_tz: end_zoned.timezone(),
            flags: RangeFlags::of(&start_zoned, &end_zoned),
        })
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct RangeFlags(u8);

impl RangeFlags {
    const LATER_START: u8 = 1;
    const LATER_END: u8 = 1 << 1;
    const CONDITION_SHIFT: u8 = 2;
    const CONDITION_MASK: u8 = 0b111 << Self::CONDITION_SHIFT;

    pub fn of(start: &ZonedDateTime, end: &ZonedDateTime) -> Self {
        let mut flags = RangeFlags::default();
        if Self::is_later(start) {
            flags.0 |= Self::LATER_START;
        }
        if Self::is_later(end) {
            flags.0 |= Self::LATER_END;
        }
        flags
    }

    pub fn with_condition(self, condition: OverlapCondition) -> Self {
        RangeFlags(
            (self.0 & !Self::CONDITION_MASK)
                | (((condition as u8) << Self::CONDITION_SHIFT) & Self::CONDITION_MASK),
        )
    }

    pub fn condition(self) -> OverlapCondition {
        OverlapCondition::ALL
            .get(usize::from(
                (self.0 & Self::CONDITION_MASK) >> Self::CONDITION_SHIFT,
            ))
            .copied()
            .unwrap_or_default()
    }

    pub fn from_bits(bits: u8) -> Self {
        RangeFlags(bits)
    }

    pub fn bits(self) -> u8 {
        self.0
    }

    pub fn resolve_start(self, tz: Tz, naive_secs: i64) -> Option<ZonedDateTime> {
        self.resolve(Self::LATER_START, tz, naive_secs)
    }

    pub fn resolve_end(self, tz: Tz, naive_secs: i64) -> Option<ZonedDateTime> {
        self.resolve(Self::LATER_END, tz, naive_secs)
    }

    fn resolve(self, flag: u8, tz: Tz, naive_secs: i64) -> Option<ZonedDateTime> {
        let local = DateTime::from_naive_timestamp(naive_secs)?;
        if self.0 & flag != 0 {
            tz.from_local_later(local)
        } else {
            tz.from_local(local)
        }
    }

    fn is_later(date_time: &ZonedDateTime) -> bool {
        date_time
            .timezone()
            .from_local(date_time.naive_local())
            .is_some_and(|earlier| earlier.timestamp() < date_time.timestamp())
    }
}

pub fn resolve_local(tz: Tz, naive_secs: i64) -> Option<i64> {
    resolve_local_zoned(tz, naive_secs).map(|dt| dt.timestamp())
}

pub fn resolve_local_zoned(tz: Tz, naive_secs: i64) -> Option<ZonedDateTime> {
    tz.from_local(DateTime::from_naive_timestamp(naive_secs)?)
}

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../../stalwart-tests/unit/groupware/src/calendar/expand/tests.rs"]
mod tests;
