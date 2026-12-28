/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::calendar_event::EventValue;
use calcard::{
    common::{PartialDateTime, timezone::Tz},
    icalendar::{
        ICalendar, ICalendarComponent, ICalendarComponentType, ICalendarDuration, ICalendarEntry,
        ICalendarParameter, ICalendarParameterName, ICalendarParameterValue, ICalendarProperty,
        ICalendarValue, ICalendarValueType,
    },
    jscalendar::{JSCalendarProperty, JSCalendarValue},
};
use groupware::calendar::{
    CalendarEventData,
    expand::{
        CalendarEventExpansion, ComponentRecurrenceId, LocalTimeResolver, RecurrenceZone,
        SECONDS_PER_DAY, SeriesRecurrence,
    },
    user::UserDataEntry,
};
use jmap_tools::{Key, Value};
use std::{ops::Range, str::FromStr};
use store::ahash::AHashSet;
use types::{blob::BlobId, id::Id};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum InstanceBinaries {
    Keep,
    Skip,
}

pub(super) trait InstanceDates {
    fn set_instance_dates(&mut self, expansion: &CalendarEventExpansion);
}

impl InstanceDates for EventValue<'static> {
    fn set_instance_dates(&mut self, expansion: &CalendarEventExpansion) {
        let Some(event) = self.as_object_mut() else {
            return;
        };
        for (property, timestamp) in [
            (JSCalendarProperty::Start, expansion.start_naive),
            (
                JSCalendarProperty::RecurrenceId,
                expansion.recurrence_id().naive,
            ),
        ] {
            if let Some(Value::Element(JSCalendarValue::DateTime(date_time))) =
                event.get_mut(&Key::Property(property))
            {
                date_time.timestamp = timestamp;
            }
        }
    }
}

pub(super) trait OverrideRange {
    fn retain_overrides_in(&mut self, range: &Range<i64>, default_tz: Tz);
}

impl OverrideRange for Value<'_, JSCalendarProperty<Id>, JSCalendarValue<Id, BlobId>> {
    fn retain_overrides_in(&mut self, range: &Range<i64>, default_tz: Tz) {
        let Some(event) = self.as_object_mut() else {
            return;
        };
        let tz = event
            .get(&Key::Property(JSCalendarProperty::TimeZone))
            .and_then(Value::as_str)
            .and_then(|tz| Tz::from_str(&tz).ok())
            .unwrap_or(default_tz);
        let key = Key::Property(JSCalendarProperty::RecurrenceOverrides);
        let Some(overrides) = event.get_mut(&key).and_then(Value::as_object_mut) else {
            return;
        };
        overrides.as_mut_vec().retain(|(key, _)| match key {
            Key::Property(JSCalendarProperty::DateTime(date_time)) => tz
                .resolve_local(date_time.timestamp)
                .is_some_and(|timestamp| range.contains(&timestamp)),
            _ => true,
        });
        if overrides.is_empty() {
            event.remove(&key);
        }
    }
}

impl OverrideRange for ICalendar {
    fn retain_overrides_in(&mut self, range: &Range<i64>, default_tz: Tz) {
        let time_zones = self.build_tz_resolver().with_default(default_tz);
        let remove_ids = self
            .components
            .iter()
            .enumerate()
            .filter(|(_, component)| {
                component
                    .property(&ICalendarProperty::RecurrenceId)
                    .and_then(|entry| {
                        let tz = time_zones.resolve_or_default(entry.tz_id());
                        entry
                            .values
                            .first()?
                            .as_partial_date_time()?
                            .to_date_time()?
                            .to_date_time_with_tz(tz)
                    })
                    .is_some_and(|date| !range.contains(&date.timestamp()))
            })
            .map(|(comp_id, _)| comp_id as u32)
            .collect::<AHashSet<_>>();
        if !remove_ids.is_empty() {
            for component in &mut self.components {
                component
                    .component_ids
                    .retain(|id| !remove_ids.contains(id));
            }
        }
    }
}

#[derive(Clone, Copy)]
enum InstanceParameters {
    All,
    TimeZone,
}

trait InstanceDateTime {
    fn with_date_time(
        &self,
        name: ICalendarProperty,
        naive: i64,
        fallback_tz: Option<Tz>,
        parameters: InstanceParameters,
    ) -> ICalendarEntry;

    fn with_date_time_in(
        &self,
        name: ICalendarProperty,
        naive: i64,
        tz: Option<Tz>,
    ) -> ICalendarEntry;
}

impl InstanceDateTime for ICalendarEntry {
    fn with_date_time_in(
        &self,
        name: ICalendarProperty,
        naive: i64,
        tz: Option<Tz>,
    ) -> ICalendarEntry {
        let is_date = self
            .values
            .first()
            .and_then(ICalendarValue::as_partial_date_time)
            .is_some_and(|value| !value.has_time());
        let (params, value) = match tz {
            _ if is_date => (
                vec![ICalendarParameter::value(ICalendarValueType::Date)],
                PartialDateTime::from_date_timestamp(naive),
            ),
            Some(tz) if tz.is_utc() => (vec![], PartialDateTime::from_utc_timestamp(naive)),
            tz => (
                tz.and_then(|tz| tz.name())
                    .map(|tz_name| ICalendarParameter::tzid(tz_name.into_owned()))
                    .into_iter()
                    .collect(),
                PartialDateTime::from_naive_timestamp(naive),
            ),
        };
        ICalendarEntry {
            name,
            params,
            values: [ICalendarValue::PartialDateTime(value)].into(),
        }
    }

    fn with_date_time(
        &self,
        name: ICalendarProperty,
        naive: i64,
        fallback_tz: Option<Tz>,
        parameters: InstanceParameters,
    ) -> ICalendarEntry {
        let value = match self
            .values
            .first()
            .and_then(ICalendarValue::as_partial_date_time)
        {
            Some(value) if !value.has_time() => PartialDateTime::from_date_timestamp(naive),
            Some(value) if value.has_zone() => PartialDateTime::from_utc_timestamp(naive),
            _ => PartialDateTime::from_naive_timestamp(naive),
        };

        ICalendarEntry {
            name,
            params: self
                .params
                .iter()
                .filter(|param| match parameters {
                    InstanceParameters::All => param.name != ICalendarParameterName::Range,
                    InstanceParameters::TimeZone => matches!(
                        param.name,
                        ICalendarParameterName::Tzid | ICalendarParameterName::Value
                    ),
                })
                .map(|param| match (&param.name, &param.value) {
                    (ICalendarParameterName::Tzid, ICalendarParameterValue::Text(tz_id)) => {
                        Tz::from_str(tz_id)
                            .ok()
                            .or(fallback_tz)
                            .and_then(|tz| tz.name())
                            .map_or_else(
                                || param.clone(),
                                |tz_name| ICalendarParameter::tzid(tz_name.into_owned()),
                            )
                    }
                    _ => param.clone(),
                })
                .collect(),
            values: [ICalendarValue::PartialDateTime(value)].into(),
        }
    }
}

pub(crate) trait StableInstanceDuration {
    fn has_stable_instance_duration(&self, comp_id: u32) -> bool;
}

impl StableInstanceDuration for CalendarEventData {
    fn has_stable_instance_duration(&self, comp_id: u32) -> bool {
        let Some(component) = self.event.components.get(comp_id as usize) else {
            return false;
        };
        if !component.has_property(&ICalendarProperty::Dtend)
            || (component.has_property(&ICalendarProperty::Duration)
                && !self.event.ends_by_date(component))
        {
            return true;
        }

        self.time_ranges
            .iter()
            .find(|range| range.id as u32 == comp_id)
            .is_some_and(|range| {
                [range.start_tz, range.end_tz]
                    .into_iter()
                    .all(|tz_id| Tz::from_id(tz_id).is_some_and(|tz| tz.has_fixed_offset()))
            })
    }
}

pub(crate) trait EventInstanceBuilder {
    fn instance(
        &self,
        expansion: &CalendarEventExpansion,
        user_data: Option<&ICalendarComponent>,
        binaries: InstanceBinaries,
    ) -> Option<ICalendar>;
}

impl EventInstanceBuilder for CalendarEventData {
    fn instance(
        &self,
        expansion: &CalendarEventExpansion,
        user_data: Option<&ICalendarComponent>,
        binaries: InstanceBinaries,
    ) -> Option<ICalendar> {
        let source = self.event.components.get(expansion.comp_id as usize)?;
        let is_recurrent = source.is_recurrent();
        let range = self
            .time_ranges
            .iter()
            .find(|range| range.id as u32 == expansion.comp_id);
        let start_tz = range.and_then(|range| Tz::from_id(range.start_tz));
        let end_tz = range.and_then(|range| Tz::from_id(range.end_tz));
        let mut dtstart = None;
        let mut dtend = None;
        let mut recurrence_id = None;
        let has_duration =
            source.has_property(&ICalendarProperty::Duration) && !self.event.ends_by_date(source);
        let mut entries = source
            .entries
            .iter()
            .filter(|entry| user_data.is_none() || !entry.is_user_data())
            .chain(user_data.into_iter().flat_map(|component| {
                component
                    .entries
                    .iter()
                    .filter(|entry| entry.is_user_data())
            }))
            .filter(|entry| binaries == InstanceBinaries::Keep || !entry.has_binary())
            .filter(|entry| match &entry.name {
                ICalendarProperty::Dtstart => {
                    dtstart = Some(*entry);
                    false
                }
                ICalendarProperty::Dtend => {
                    dtend = Some(*entry);
                    false
                }
                ICalendarProperty::RecurrenceId => {
                    recurrence_id = Some(*entry);
                    false
                }
                ICalendarProperty::Exdate
                | ICalendarProperty::Exrule
                | ICalendarProperty::Rdate
                | ICalendarProperty::Rrule => false,
                ICalendarProperty::Due
                | ICalendarProperty::Completed
                | ICalendarProperty::Created => is_recurrent,
                ICalendarProperty::Duration => has_duration,
                _ => true,
            })
            .cloned()
            .collect::<Vec<_>>();

        entries.push(match (dtstart, recurrence_id) {
            (Some(dtstart), _) => dtstart.with_date_time(
                ICalendarProperty::Dtstart,
                expansion.start_naive,
                start_tz,
                InstanceParameters::All,
            ),
            (None, Some(recurrence_id)) => recurrence_id.with_date_time_in(
                ICalendarProperty::Dtstart,
                expansion.start_naive,
                start_tz,
            ),
            (None, None) => ICalendarEntry {
                name: ICalendarProperty::Dtstart,
                params: vec![],
                values: [ICalendarValue::PartialDateTime(
                    PartialDateTime::from_naive_timestamp(expansion.start_naive),
                )]
                .into(),
            },
        });

        if is_recurrent || recurrence_id.is_some() {
            let instance_id = expansion.recurrence_id();
            let recurrence = source.series_recurrence(expansion.start_tz, || self.series_tz());
            if let Some((
                entry,
                SeriesRecurrence {
                    zone: RecurrenceZone::Series(tz),
                    ..
                },
            )) = recurrence_id.zip(recurrence)
            {
                entries.push(entry.with_date_time_in(
                    ICalendarProperty::RecurrenceId,
                    instance_id.naive,
                    Some(tz),
                ));
            } else if let Some(entry) = recurrence_id
                .map(|entry| (entry, InstanceParameters::All))
                .or_else(|| dtstart.map(|entry| (entry, InstanceParameters::TimeZone)))
            {
                entries.push(entry.0.with_date_time(
                    ICalendarProperty::RecurrenceId,
                    instance_id.naive,
                    start_tz,
                    entry.1,
                ));
            }
        }

        let rebased_end = if !has_duration
            && let Some(dtend) = dtend
            && let Some(end) = dtend
                .values
                .first()
                .and_then(ICalendarValue::as_partial_date_time)
                .and_then(|value| value.to_date_time())
            && let Some(start) = dtstart
                .and_then(|dtstart| dtstart.values.first())
                .and_then(ICalendarValue::as_partial_date_time)
                .and_then(|value| value.to_date_time())
        {
            Some(dtend.with_date_time(
                ICalendarProperty::Dtend,
                expansion.start_naive + end.date_time.duration_since(start.date_time).as_secs(),
                end_tz,
                InstanceParameters::All,
            ))
        } else {
            None
        };

        if let Some(rebased_end) = rebased_end {
            entries.push(rebased_end);
        } else if !has_duration
            && expansion.end > expansion.start
            && !entries
                .iter()
                .any(|entry| entry.name == ICalendarProperty::Due)
        {
            let is_date = dtstart
                .or(recurrence_id)
                .and_then(|entry| entry.values.first())
                .and_then(ICalendarValue::as_partial_date_time)
                .is_some_and(|value| !value.has_time());
            entries.push(ICalendarEntry {
                name: ICalendarProperty::Duration,
                params: vec![],
                values: [ICalendarValue::Duration(if is_date {
                    ICalendarDuration::from_days(
                        (expansion.end_naive - expansion.start_naive) / SECONDS_PER_DAY,
                    )
                } else {
                    ICalendarDuration::between_timestamps(
                        expansion.start,
                        expansion.end,
                        expansion.start_tz,
                    )
                })]
                .into(),
            });
        }

        let mut components = Vec::with_capacity(2 + source.component_ids.len());
        components.push(ICalendarComponent {
            component_type: ICalendarComponentType::VCalendar,
            entries: vec![],
            component_ids: vec![1],
        });
        components.push(ICalendarComponent {
            component_type: source.component_type.clone(),
            entries,
            component_ids: vec![],
        });
        components.extend(
            user_data
                .unwrap_or(source)
                .component_ids
                .iter()
                .filter_map(|component_id| self.event.components.get(*component_id as usize))
                .map(|component| ICalendarComponent {
                    component_type: component.component_type.clone(),
                    entries: if binaries == InstanceBinaries::Keep
                        || component.component_type == ICalendarComponentType::VAlarm
                    {
                        component.entries.clone()
                    } else {
                        component
                            .entries
                            .iter()
                            .filter(|entry| !entry.has_binary())
                            .cloned()
                            .collect()
                    },
                    component_ids: vec![],
                }),
        );
        let child_ids = (2..components.len() as u32).collect();
        if let Some(instance) = components.get_mut(1) {
            instance.component_ids = child_ids;
        }

        Some(ICalendar { components })
    }
}

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../../../stalwart-tests/unit/jmap/src/calendar_event/get/instance/tests.rs"]
mod tests;
