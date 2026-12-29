/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::scheduling::{
    InstanceId, ItipSnapshot, ItipSnapshots, RecurrenceId, recipient::series::Series,
};
use calcard::{
    common::PartialDateTime,
    icalendar::{ICalendarComponent, ICalendarEntry, ICalendarMethod, ICalendarProperty},
};
use std::collections::hash_map::Entry;

pub(super) trait RecurrenceForm {
    fn date_time(&self) -> Option<&PartialDateTime>;
    fn is_zoned(&self) -> bool;
    fn has_form_of(&self, main: &ICalendarComponent) -> bool;
}

impl RecurrenceForm for ICalendarEntry {
    fn date_time(&self) -> Option<&PartialDateTime> {
        self.values.first()?.as_partial_date_time()
    }

    fn is_zoned(&self) -> bool {
        self.tz_id().is_some() || self.date_time().is_some_and(PartialDateTime::has_zone)
    }

    fn has_form_of(&self, main: &ICalendarComponent) -> bool {
        main.property(&ICalendarProperty::Dtstart)
            .is_some_and(|start| {
                let form = |entry: &ICalendarEntry| {
                    entry
                        .date_time()
                        .map(|date| (date.has_time(), date.has_zone()))
                };
                self.tz_id() == start.tz_id() && form(self) == form(start)
            })
    }
}

impl<'x> ItipSnapshots<'x> {
    pub(super) fn align_to<'y>(
        &mut self,
        stored: &ItipSnapshots<'_>,
        main: Option<&ICalendarComponent>,
        method: &ICalendarMethod,
        series: impl FnOnce() -> &'y Series<'y>,
    ) -> Vec<ItipSnapshot<'x>> {
        let mut unmatched = Vec::new();
        if !main
            .and_then(|main| main.property(&ICalendarProperty::Dtstart))
            .is_some_and(|start| {
                start.date_time().is_some_and(|date| !date.has_time()) || !start.is_zoned()
            })
        {
            return unmatched;
        }
        let is_answer = matches!(method, ICalendarMethod::Reply | ICalendarMethod::Counter);
        let has_zoned_id = |snapshot: &ItipSnapshot<'_>| {
            snapshot
                .comp
                .property(&ICalendarProperty::RecurrenceId)
                .is_some_and(ICalendarEntry::is_zoned)
        };
        let zoned = self
            .components
            .iter()
            .filter_map(|(instance_id, itip_snapshot)| match instance_id {
                InstanceId::Recurrence(recurrence_id) => {
                    let entry = itip_snapshot
                        .recurrence_entry(recurrence_id)
                        .filter(|entry| entry.is_zoned())?;
                    let known = if is_answer {
                        stored
                            .matching_instance(instance_id)
                            .map(|(_, snapshot)| snapshot)
                    } else {
                        stored.components.get(instance_id)
                    };
                    (!known.is_some_and(has_zoned_id)).then(|| (recurrence_id.clone(), entry))
                }
                InstanceId::Main => None,
            })
            .collect::<Vec<_>>();
        if zoned.is_empty() {
            return unmatched;
        }

        let series = series();
        let mut aligned = Vec::with_capacity(zoned.len());
        for (recurrence_id, entry) in zoned {
            let date = series.named_occurrence(entry, recurrence_id.date, |date| {
                [false, true].into_iter().any(|this_and_future| {
                    stored
                        .components
                        .get(&InstanceId::Recurrence(RecurrenceId {
                            date,
                            this_and_future,
                            ..recurrence_id
                        }))
                        .is_some_and(|snapshot| !has_zoned_id(snapshot))
                })
            });
            if date == Some(recurrence_id.date) {
                continue;
            }
            let Some(itip_snapshot) = self
                .components
                .remove(&InstanceId::Recurrence(recurrence_id.clone()))
            else {
                continue;
            };
            match date {
                Some(date) => aligned.push((
                    InstanceId::Recurrence(RecurrenceId {
                        date,
                        ..recurrence_id
                    }),
                    itip_snapshot,
                )),
                None => unmatched.push(itip_snapshot),
            }
        }
        for (instance_id, itip_snapshot) in aligned {
            match self.components.entry(instance_id) {
                Entry::Vacant(entry) => {
                    entry.insert(itip_snapshot);
                }
                Entry::Occupied(_) => unmatched.push(itip_snapshot),
            }
        }
        unmatched
    }
}
