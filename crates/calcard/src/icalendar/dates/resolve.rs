/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::{
    CalendarErrorType, CalendarEvent,
    instances::{
        CalendarEventBuilder, DefaultDuration, InstanceEnd, InstanceLength, RecurrenceInstance,
    },
};
use crate::{
    common::{
        DateTimeResult,
        timezone::{NominalDuration, Tz},
    },
    icalendar::{
        ICalendarComponent, ICalendarComponentType, ICalendarParameterName, ICalendarPeriod,
        ICalendarProperty, ICalendarValue, timezone::TzResolver,
    },
};
use ahash::AHashSet;
use jiff::SignedDuration;

enum PeriodEnd {
    Time(DateTimeResult),
    Duration(NominalDuration),
}

impl ICalendarComponent {
    pub(super) fn build_calendar_date(
        &self,
        comp_id: u32,
        tz_resolver: &TzResolver<&'_ str>,
    ) -> Result<Option<CalendarEventBuilder<'_>>, CalendarErrorType> {
        let mut dt_start = None;
        let mut dt_start_tzid = None;
        let mut dt_start_has_time = false;
        let mut dt_end: Option<DateTimeResult> = None;
        let mut dt_end_tzid = None;
        let mut todo_dates = vec![];
        let mut rid: Option<DateTimeResult> = None;
        let mut rid_tzid = None;
        let mut rid_has_time = false;
        let mut rid_this_and_future = false;
        let mut duration = None;
        let mut rrule = None;
        let mut uid = None;
        let mut sequence = 0;
        let mut rdates = vec![];
        let mut rdates_periods = vec![];
        let mut exdates = vec![];

        for entry in &self.entries {
            match (&entry.name, entry.values.first()) {
                (ICalendarProperty::Dtstart, Some(ICalendarValue::PartialDateTime(dt))) => {
                    dt_start = dt.to_date_time();
                    dt_start_tzid = entry.tz_id();
                    dt_start_has_time = dt.has_time();
                }
                (ICalendarProperty::Dtend, Some(ICalendarValue::PartialDateTime(dt))) => {
                    if let Some(dt) = dt.to_date_time() {
                        dt_end = Some(dt);
                        dt_end_tzid = entry.tz_id();
                    }
                }
                (
                    ICalendarProperty::Due
                    | ICalendarProperty::Completed
                    | ICalendarProperty::Created,
                    Some(ICalendarValue::PartialDateTime(dt)),
                ) if self.component_type == ICalendarComponentType::VTodo => {
                    todo_dates.push((&entry.name, dt.to_date_time(), entry.tz_id()));
                }
                (ICalendarProperty::RecurrenceId, Some(ICalendarValue::PartialDateTime(value))) => {
                    if let Some(dt) = value.to_date_time() {
                        for param in &entry.params {
                            match &param.name {
                                ICalendarParameterName::Tzid => {
                                    rid_tzid = param.value.as_text();
                                }
                                ICalendarParameterName::Range => {
                                    rid_this_and_future = true;
                                }
                                _ => (),
                            }
                        }

                        rid_has_time = value.has_time();
                        rid = Some(dt);
                    }
                }
                (ICalendarProperty::Duration, Some(ICalendarValue::Duration(dur))) => {
                    duration = Some(dur);
                }
                (ICalendarProperty::Rrule, Some(ICalendarValue::RecurrenceRule(rule)))
                    if rrule.is_none() =>
                {
                    rrule = Some(rule);
                }
                (ICalendarProperty::Uid, Some(ICalendarValue::Text(value))) => {
                    uid = Some(value.as_str());
                }
                (ICalendarProperty::Sequence, Some(ICalendarValue::Integer(value))) => {
                    sequence = *value;
                }
                (ICalendarProperty::Rdate, _) => {
                    let tz = entry
                        .tz_id()
                        .map(|tz_id| tz_resolver.resolve_or_default(Some(tz_id)));
                    for value in &entry.values {
                        match value {
                            ICalendarValue::PartialDateTime(dt) => {
                                if let Some(dt) = dt.to_date_time() {
                                    rdates.push((tz, dt));
                                }
                            }
                            ICalendarValue::Period(period) => match period.as_ref() {
                                ICalendarPeriod::Range { start, end } => {
                                    if let (Some(start), Some(end)) =
                                        (start.to_date_time(), end.to_date_time())
                                    {
                                        rdates_periods.push((tz, start, PeriodEnd::Time(end)));
                                    }
                                }
                                ICalendarPeriod::Duration { start, duration } => {
                                    if let (Some(start), Some(duration)) =
                                        (start.to_date_time(), duration.to_nominal())
                                    {
                                        rdates_periods.push((
                                            tz,
                                            start,
                                            PeriodEnd::Duration(duration),
                                        ));
                                    }
                                }
                            },
                            _ => (),
                        }
                    }
                }
                (ICalendarProperty::Exdate, _) => {
                    let tz = entry
                        .tz_id()
                        .map(|tz_id| tz_resolver.resolve_or_default(Some(tz_id)));
                    for value in &entry.values {
                        if let ICalendarValue::PartialDateTime(dt) = value
                            && let Some(dt) = dt.to_date_time()
                        {
                            exdates.push((tz, dt));
                        }
                    }
                }
                _ => (),
            }
        }

        let has_start = dt_start.is_some();
        let dt_start = match dt_start {
            Some(dt_start) => dt_start,
            None => match &rid {
                Some(rid) => {
                    dt_start_tzid = rid_tzid;
                    dt_start_has_time = rid_has_time;
                    rid.clone()
                }
                None => match self.component_type {
                    ICalendarComponentType::VEvent => {
                        return Err(CalendarErrorType::MissingDtStart);
                    }
                    ICalendarComponentType::VTodo => {
                        let mut take_last = |name: ICalendarProperty| {
                            todo_dates
                                .iter_mut()
                                .rev()
                                .filter(|(property, _, _)| **property == name)
                                .find_map(|(_, dt, tz_id)| dt.take().map(|dt| (dt, *tz_id)))
                        };
                        let (start, tz_id) = match take_last(ICalendarProperty::Due) {
                            Some(due) => due,
                            None => match (
                                take_last(ICalendarProperty::Completed),
                                take_last(ICalendarProperty::Created),
                            ) {
                                (Some((completed, tz_id)), Some(created)) => {
                                    dt_end = Some(completed);
                                    dt_end_tzid = tz_id;
                                    created
                                }
                                (Some(date), None) | (None, Some(date)) => date,
                                (None, None) => return Ok(None),
                            },
                        };
                        dt_start_tzid = tz_id;
                        dt_start_has_time = true;
                        start
                    }
                    _ => {
                        return Ok(None);
                    }
                },
            },
        };
        let mut event = None;
        let is_instance = rid.is_some();
        let start_tz = dt_start
            .tz()
            .unwrap_or_else(|| tz_resolver.resolve_or_default(dt_start_tzid));
        let dt_start_tz = dt_start
            .to_date_time_with_tz(start_tz)
            .ok_or(CalendarErrorType::InvalidDtStart)?;
        let mut instance_end = InstanceEnd::Relative;
        let default_duration = if let Some(dt_end) = dt_end {
            let end = dt_end
                .to_date_time_with_tz(tz_resolver.resolve_or_default(dt_end_tzid.or(dt_start_tzid)))
                .ok_or(CalendarErrorType::InvalidDtEnd)?;

            if rrule.is_none() || is_instance {
                event = Some(CalendarEvent {
                    start: dt_start_tz,
                    end,
                    comp_id,
                });
            }
            instance_end = InstanceEnd::of(dt_end_tzid, &dt_end);
            DefaultDuration::between(dt_start_tz, end, dt_start_has_time)
        } else if let Some(duration) = duration {
            let duration = duration
                .to_nominal()
                .ok_or(CalendarErrorType::InvalidDuration)?;
            let duration = DefaultDuration::Nominal(duration);
            if rrule.is_none() || is_instance {
                event = Some(CalendarEvent {
                    start: dt_start_tz,
                    end: duration
                        .after(dt_start_tz)
                        .ok_or(CalendarErrorType::InvalidDuration)?,
                    comp_id,
                });
            }
            duration
        } else if let Some((due, due_tzid)) = todo_dates
            .into_iter()
            .filter(|(property, _, _)| *property == &ICalendarProperty::Due)
            .find_map(|(_, dt, tz_id)| dt.map(|dt| (dt, tz_id)))
        {
            let end = due
                .to_date_time_with_tz(tz_resolver.resolve_or_default(due_tzid.or(dt_start_tzid)))
                .ok_or(CalendarErrorType::InvalidDtEnd)?;

            if rrule.is_none() || is_instance {
                event = Some(CalendarEvent {
                    start: dt_start_tz,
                    end,
                    comp_id,
                });
            }
            instance_end = InstanceEnd::of(due_tzid, &due);
            DefaultDuration::between(dt_start_tz, end, dt_start_has_time)
        } else {
            instance_end = InstanceEnd::Inherited;
            let duration =
                if dt_start_has_time || self.component_type == ICalendarComponentType::VTodo {
                    DefaultDuration::Exact(SignedDuration::ZERO)
                } else {
                    DefaultDuration::Nominal(NominalDuration::DAY)
                };
            if rrule.is_none() || is_instance {
                event = Some(CalendarEvent {
                    start: dt_start_tz,
                    end: duration
                        .after(dt_start_tz)
                        .ok_or(CalendarErrorType::InvalidDuration)?,
                    comp_id,
                });
            }
            duration
        };
        let rid = rid.and_then(|rid| {
            rid.to_date_time_with_tz(rid_tzid.map_or(Tz::Floating, |tz_id| {
                tz_resolver.resolve_or_default(Some(tz_id))
            }))
        });

        let is_date = !dt_start_has_time;
        let series_length = InstanceLength {
            duration: default_duration,
            is_date,
        };
        let mut rdate_events = rdates
            .into_iter()
            .filter_map(|(tz, rdate)| {
                let start = rdate.to_date_time_with_tz(tz.unwrap_or(start_tz))?;
                Some(RecurrenceInstance {
                    event: CalendarEvent {
                        start,
                        end: default_duration.after(start)?,
                        comp_id,
                    },
                    length: series_length,
                })
            })
            .chain(rdates_periods.into_iter().filter_map(|(tz, start, end)| {
                let tz = tz.unwrap_or(start_tz);
                let start = start.to_date_time_with_tz(tz)?;
                let (end, duration) = match end {
                    PeriodEnd::Time(end) => {
                        let end = end.to_date_time_with_tz(tz)?;
                        (
                            end,
                            DefaultDuration::Exact(end.signed_duration_since(start)),
                        )
                    }
                    PeriodEnd::Duration(duration) => {
                        let duration = DefaultDuration::Nominal(duration);
                        (duration.after(start)?, duration)
                    }
                };
                Some(RecurrenceInstance {
                    event: CalendarEvent {
                        start,
                        end,
                        comp_id,
                    },
                    length: InstanceLength {
                        duration,
                        is_date: false,
                    },
                })
            }))
            .collect::<Vec<_>>();
        let mut rdate_starts = AHashSet::new();
        if !rdate_events.is_empty() {
            rdate_events.retain(|rdate| rdate_starts.insert(rdate.event.start));
            if event
                .as_ref()
                .is_some_and(|event| rdate_starts.contains(&event.start))
            {
                event = None;
            }
        }

        Ok(Some(CalendarEventBuilder {
            event,
            component_type: &self.component_type,
            default_duration,
            inherits_start: is_instance && !has_start,
            instance_end,
            dt_start_zoned: dt_start_tz,
            is_date,
            uid,
            sequence,
            rrule: rrule.map(|rule| &**rule),
            rdates: rdate_events,
            rdate_starts,
            exdates,
            start_tz,
            rid,
            rid_this_and_future,
        }))
    }
}
