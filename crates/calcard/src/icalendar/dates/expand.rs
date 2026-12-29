/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::{
    CalendarError, CalendarErrorType, CalendarEvent, CalendarExpand,
    instances::{DefaultDuration, OverriddenInstances, RecurrenceInstance},
};
use crate::{
    common::timezone::Tz,
    datecalc::{MAX_UNPRODUCTIVE_WORK, rrule::RRule},
    icalendar::ICalendar,
};
use ahash::AHashSet;

impl ICalendar {
    pub fn expand_dates(&self, default_tz: impl Into<Tz>, mut limit: usize) -> CalendarExpand {
        let tz_resolver = self.build_tz_resolver().with_default(default_tz);
        let mut expand = CalendarExpand::default();
        let mut recurrences = Vec::new();
        let mut overridden = OverriddenInstances::default();

        for (comp_id, comp) in self.components.iter().enumerate() {
            if comp.component_type.has_time_ranges() {
                match comp.build_calendar_date(comp_id as u32, &tz_resolver) {
                    Ok(Some(mut event)) => {
                        if event.rid.is_some() {
                            expand
                                .events
                                .extend(event.rdates.drain(..).map(|rdate| rdate.event));
                            overridden.insert(comp_id as u32, event);
                        } else if event.rrule.is_some()
                            || !event.rdates.is_empty()
                            || !event.exdates.is_empty()
                        {
                            recurrences.push((comp_id as u32, event));
                        } else if let Some(cal_event) = event.event {
                            expand.events.push(cal_event);
                        }
                    }
                    Ok(None) => {}
                    Err(error) => {
                        expand.errors.push(CalendarError {
                            comp_id: comp_id as u32,
                            error,
                        });
                    }
                }
            }
        }

        let mut unproductive_budget = MAX_UNPRODUCTIVE_WORK;
        for (series_id, event) in &mut recurrences {
            let mut comp_id = *series_id;
            let length = event.length();
            let exdates = event
                .exdates
                .iter()
                .filter_map(|(tz, dt)| dt.to_date_time_with_tz(tz.unwrap_or(event.start_tz)))
                .collect::<AHashSet<_>>();
            let start_instance = event
                .rrule
                .is_none()
                .then(|| event.event.take())
                .flatten()
                .map(|start| RecurrenceInstance {
                    event: start,
                    length,
                });
            for instance in std::mem::take(&mut event.rdates)
                .into_iter()
                .chain(start_instance)
            {
                match overridden.take(event, &instance.event.start) {
                    Some((_, overridden_event)) => expand.events.extend(
                        overridden_event
                            .replacing(instance.event.start, instance.length)
                            .map(|(replacement, _)| replacement),
                    ),
                    None if !exdates.contains(&instance.event.start) => {
                        expand.events.push(instance.event)
                    }
                    None => {}
                }
            }
            let Some(rrule) = event.rrule.take() else {
                continue;
            };
            let rrule = match RRule::from_ical(rrule, event.dt_start_zoned, event.is_date) {
                Ok(rrule) => rrule,
                Err(err) => {
                    expand.errors.push(CalendarError {
                        comp_id,
                        error: CalendarErrorType::RRule(err),
                    });
                    continue;
                }
            };
            let mut override_offset = None;
            let mut override_duration = None;
            let mut instances = rrule.iter().with_unproductive_budget(unproductive_budget);

            while limit != 0 {
                let Some(date) = instances.next() else {
                    break;
                };
                limit -= 1;
                if event.rdate_starts.contains(&date) {
                    continue;
                }
                match overridden.take(event, &date) {
                    Some((new_comp_id, overridden_event)) => {
                        if let Some((new_event, new_duration)) =
                            overridden_event.replacing(date, length)
                        {
                            if overridden_event.rid_this_and_future {
                                comp_id = new_comp_id;
                                override_offset =
                                    Some(DefaultDuration::shift(date, new_event.start));
                                override_duration = Some(new_duration);
                            }
                            expand.events.push(new_event);
                        }
                    }
                    None if !exdates.contains(&date) => {
                        let start = match override_offset {
                            Some(offset) => match offset.after(date) {
                                Some(start) => start,
                                None => continue,
                            },
                            None => date,
                        };
                        let duration = override_duration.unwrap_or(event.default_duration);
                        if let Some(end) = duration.after(start) {
                            expand.events.push(CalendarEvent {
                                start,
                                end,
                                comp_id,
                            });
                        }
                    }
                    None => {}
                }
            }

            unproductive_budget = instances.unproductive_budget();
            if instances.is_exhausted() {
                expand.errors.push(CalendarError {
                    comp_id,
                    error: CalendarErrorType::ExpansionLimitReached,
                });
            }
        }

        expand.events.extend(overridden.into_events(&recurrences));

        expand
    }
}
