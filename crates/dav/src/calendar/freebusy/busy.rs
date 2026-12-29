/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::SelectedEvent;
use crate::calendar::query::CalendarQueryHandler;
use calcard::{
    common::{PartialDateTime, timezone::Tz},
    icalendar::{
        ArchivedICalendarComponent, ArchivedICalendarComponentType, ArchivedICalendarEntry,
        ArchivedICalendarParameterValue, ArchivedICalendarProperty, ArchivedICalendarStatus,
        ArchivedICalendarValue, ICalendarEntry, ICalendarFreeBusyType, ICalendarParameter,
        ICalendarPeriod, ICalendarProperty, ICalendarTransparency,
    },
};
use groupware::calendar::{
    ArchivedCalendarEventContent,
    availability::{ComponentBusy, PrincipalRole},
    identity::CalendarAddresses,
    privacy::EventPrivacy,
};
use std::str::FromStr;
use store::{ahash::AHashMap, write::serialize::rkyv_deserialize};
use types::{OverlapCondition, TimeRange};

pub(super) struct BusyIntervals {
    range: TimeRange,
    max_instances: usize,
    total_instances: usize,
    by_type: AHashMap<ICalendarFreeBusyType, Vec<(i64, i64)>>,
}

pub(crate) trait FreeBusyPeriods {
    fn periods_in_range(
        &self,
        range: &TimeRange,
        tz: Tz,
    ) -> impl Iterator<Item = (&ArchivedICalendarValue, (i64, i64))>;
}

impl BusyIntervals {
    pub fn new(range: TimeRange, max_instances: usize) -> Self {
        BusyIntervals {
            range,
            max_instances,
            total_instances: 0,
            by_type: AHashMap::with_capacity(4),
        }
    }

    pub fn is_exceeded(&self) -> bool {
        self.total_instances > self.max_instances
    }

    pub fn add_event(
        &mut self,
        content: &ArchivedCalendarEventContent,
        selected: SelectedEvent,
        identities: Option<&CalendarAddresses>,
        role: PrincipalRole,
    ) {
        let mut components = content
            .unfiltered()
            .event
            .components
            .iter()
            .enumerate()
            .filter(|(_, component)| match component.component_type {
                ArchivedICalendarComponentType::VEvent => {
                    component
                        .transparency()
                        .is_none_or(|t| t == &ICalendarTransparency::Opaque)
                        && (!selected.attending_only
                            || identities.is_some_and(|identities| {
                                ComponentBusy::parse(component, identities, role)
                                    .is_some_and(|busy| busy.is_attending())
                            }))
                }
                ArchivedICalendarComponentType::VFreebusy => !selected.attending_only,
                _ => false,
            })
            .peekable();
        if components.peek().is_none() {
            return;
        }

        let instances = CalendarQueryHandler::new(content, Some(self.range), selected.tz);
        if instances.expanded_times.is_empty() {
            return;
        }
        self.total_instances = self
            .total_instances
            .saturating_add(instances.expanded_times.len());
        if self.is_exceeded() {
            return;
        }

        for (component_id, component) in components {
            if component.component_type.is_event() {
                self.add_instances(&instances, component_id as u32, component, selected.privacy);
            } else {
                self.add_freebusy(component, selected);
            }
        }
    }

    fn add_instances(
        &mut self,
        instances: &CalendarQueryHandler,
        component_id: u32,
        component: &ArchivedICalendarComponent,
        privacy: EventPrivacy,
    ) {
        let fb_type = match component.status() {
            Some(ArchivedICalendarStatus::Cancelled) => return,
            Some(ArchivedICalendarStatus::Tentative) if privacy.is_public() => {
                ICalendarFreeBusyType::BusyTentative
            }
            _ => ICalendarFreeBusyType::Busy,
        };
        let range = self.range;
        self.by_type.entry(fb_type).or_default().extend(
            instances
                .expansions_of(component_id)
                .iter()
                .filter(|instance| {
                    instance.start < instance.end
                        && range.is_in_range(OverlapCondition::Event, instance.start, instance.end)
                })
                .map(|instance| (instance.start, instance.end)),
        );
    }

    fn add_freebusy(&mut self, component: &ArchivedICalendarComponent, selected: SelectedEvent) {
        for entry in component
            .entries
            .iter()
            .filter(|entry| matches!(entry.name, ArchivedICalendarProperty::Freebusy))
        {
            let fb_type = entry
                .params
                .iter()
                .find_map(|param| match &param.value {
                    ArchivedICalendarParameterValue::Fbtype(fb_type) => {
                        rkyv_deserialize(fb_type).ok()
                    }
                    _ => None,
                })
                .filter(|fb_type| {
                    selected.privacy.is_public() || *fb_type == ICalendarFreeBusyType::Free
                })
                .unwrap_or(ICalendarFreeBusyType::Busy);
            let tz = entry
                .tz_id()
                .and_then(|tz_id| Tz::from_str(tz_id).ok())
                .unwrap_or(selected.tz);
            self.by_type.entry(fb_type).or_default().extend(
                entry
                    .periods_in_range(&self.range, tz)
                    .map(|(_, period)| period)
                    .filter(|(start, end)| start < end),
            );
        }
    }

    pub fn add_unavailable(&mut self, intervals: impl Iterator<Item = (i64, i64)>) {
        let unavailable = self
            .by_type
            .entry(ICalendarFreeBusyType::BusyUnavailable)
            .or_default();
        for interval in intervals {
            self.total_instances = self.total_instances.saturating_add(1);
            if self.total_instances > self.max_instances {
                break;
            }
            unavailable.push(interval);
        }
    }

    pub fn into_entries(self) -> impl Iterator<Item = ICalendarEntry> {
        self.by_type
            .into_iter()
            .filter(|(_, intervals)| !intervals.is_empty())
            .map(|(fb_type, mut intervals)| {
                intervals.sort_unstable_by_key(|(start, _)| *start);
                intervals.dedup_by(|(start, end), (_, merged_end)| {
                    let is_merged = *start <= *merged_end;
                    if is_merged {
                        *merged_end = (*merged_end).max(*end);
                    }
                    is_merged
                });
                ICalendarEntry::new(ICalendarProperty::Freebusy)
                    .with_param(ICalendarParameter::fbtype(fb_type))
                    .with_values(intervals.into_iter().map(|(start, end)| {
                        ICalendarPeriod::Range {
                            start: PartialDateTime::from_utc_timestamp(start),
                            end: PartialDateTime::from_utc_timestamp(end),
                        }
                        .into()
                    }))
            })
    }
}

impl FreeBusyPeriods for ArchivedICalendarEntry {
    fn periods_in_range(
        &self,
        range: &TimeRange,
        tz: Tz,
    ) -> impl Iterator<Item = (&ArchivedICalendarValue, (i64, i64))> {
        self.values.iter().filter_map(move |value| {
            let ArchivedICalendarValue::Period(period) = value else {
                return None;
            };
            let (start, end) = period.time_range(tz)?;
            let (start, end) = (start.timestamp(), end.timestamp());
            range.overlaps(start, end).then_some((value, (start, end)))
        })
    }
}
