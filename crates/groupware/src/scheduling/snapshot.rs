/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{
    calendar::expand::SECONDS_PER_DAY,
    scheduling::{
        Attendee, InstanceId, ItipEntry, ItipEntryValue, ItipField, ItipParticipant, ItipSnapshot,
        ItipSnapshots, ItipTime, ItipTimeKind, ItipValue, Organizer, RecurrenceId,
    },
};
use calcard::{
    common::{PartialDateTime, timezone::Tz},
    icalendar::{
        ICalendar, ICalendarDuration, ICalendarEntry, ICalendarParticipationStatus,
        ICalendarProperty, ICalendarValue,
    },
};
use std::{borrow::Borrow, mem};

mod builder;

impl<'x> ItipSnapshots<'x> {
    pub(crate) fn unanswered(&self) -> ItipSnapshots<'x> {
        ItipSnapshots {
            organizer: self.organizer.clone(),
            uid: self.uid,
            components: self
                .components
                .iter()
                .map(|(instance_id, instance)| (instance_id.clone(), instance.unanswered()))
                .collect(),
        }
    }

    pub fn sender_is_organizer_or_attendee(&self, email: &str) -> bool {
        self.organizer.email.email == email
            || self.components.values().any(|snapshot| {
                snapshot
                    .attendees
                    .iter()
                    .any(|attendee| attendee.email.email == email)
            })
    }

    pub fn main_instance(&self) -> Option<&ItipSnapshot<'x>> {
        self.components.get(&InstanceId::Main)
    }

    pub fn main_instance_or_default(&self) -> &ItipSnapshot<'_> {
        self.main_instance()
            .unwrap_or_else(|| self.components.values().next().unwrap())
    }

    pub fn matching_instance(
        &self,
        instance_id: &InstanceId,
    ) -> Option<(&InstanceId, &ItipSnapshot<'x>)> {
        self.components
            .get_key_value(instance_id)
            .or_else(|| match instance_id {
                InstanceId::Recurrence(recurrence_id) => {
                    self.components
                        .get_key_value(&InstanceId::Recurrence(RecurrenceId {
                            this_and_future: !recurrence_id.this_and_future,
                            ..recurrence_id.clone()
                        }))
                }
                InstanceId::Main => None,
            })
    }

    pub fn occurrence_source(&self, recurrence_id: &RecurrenceId) -> Option<&ItipSnapshot<'x>> {
        self.components
            .iter()
            .filter_map(|(instance_id, instance)| match instance_id {
                InstanceId::Recurrence(covering)
                    if covering.this_and_future && covering.date <= recurrence_id.date =>
                {
                    Some((covering.date, instance))
                }
                InstanceId::Recurrence(_) | InstanceId::Main => None,
            })
            .max_by_key(|(date, _)| *date)
            .map(|(_, instance)| instance)
            .or_else(|| self.components.get(&InstanceId::Main))
    }

    pub fn instance_time(&self, instance_id: &InstanceId) -> Option<ItipTime> {
        let instance = self.components.get(instance_id);
        if let Some(time) = instance.and_then(ItipSnapshot::start_time) {
            return Some(time);
        }

        match instance_id {
            InstanceId::Main => None,
            InstanceId::Recurrence(recurrence_id) => instance
                .and_then(|instance| instance.recurrence_time)
                .or_else(|| {
                    self.main_instance()
                        .and_then(ItipSnapshot::start_time)
                        .map(|master_start| ItipTime {
                            start: recurrence_id.date,
                            ..master_start
                        })
                }),
        }
    }

    pub fn build_instance_summary(
        &self,
        instance_id: &InstanceId,
        include_guests: Option<&Organizer<'_>>,
        skip_fields: &[ItipField],
    ) -> Vec<ItipField> {
        let instance = self.components.get(instance_id);
        let Some(master) = self.main_instance() else {
            return instance.map_or_else(Vec::new, |instance| {
                instance.build_summary(include_guests, skip_fields)
            });
        };
        let InstanceId::Recurrence(recurrence_id) = instance_id else {
            return master.build_summary(include_guests, skip_fields);
        };

        let mut fields = Vec::with_capacity(SUMMARY_IDENTITY.len() + 3);
        for name in SUMMARY_IDENTITY {
            let source = instance
                .filter(|instance| instance.entries.iter().any(|entry| entry.name == &name))
                .unwrap_or(master);
            fields.extend(source.summary_fields(&name));
        }
        if let Some(time) = self.instance_time(instance_id) {
            fields.push(ItipField {
                name: ICalendarProperty::Dtstart,
                value: ItipValue::Time(time),
            });
        }
        if recurrence_id.this_and_future {
            fields.extend(master.summary_fields(&ICalendarProperty::Rrule).take(1));
        }

        instance
            .unwrap_or(master)
            .finish_summary(fields, include_guests, skip_fields)
    }

    pub fn build_instances_summary(
        &self,
        instance_ids: &[impl Borrow<InstanceId>],
        include_guests: Option<&Organizer<'_>>,
        skip_fields: &[ItipField],
    ) -> Vec<ItipField> {
        let Some((first, rest)) = instance_ids.split_first() else {
            return Vec::new();
        };
        let mut fields = self.build_instance_summary(first.borrow(), include_guests, skip_fields);

        for instance_id in rest {
            let Some(time) = self.instance_time(instance_id.borrow()) else {
                continue;
            };
            let field = ItipField {
                name: ICalendarProperty::Dtstart,
                value: ItipValue::Time(time),
            };
            if !fields.contains(&field) && !skip_fields.contains(&field) {
                fields.push(field);
            }
        }

        fields
    }

    pub fn build_reply_summary(
        &self,
        instance_ids: &[impl Borrow<InstanceId>],
        include_guests: Option<&Organizer<'_>>,
        reply: &ICalendar,
    ) -> Vec<ItipField> {
        let mut fields = self.build_instances_summary(instance_ids, include_guests, &[]);
        for comment in reply
            .components
            .iter()
            .filter(|component| component.component_type.is_scheduling_object())
            .flat_map(|component| component.entries.iter())
            .filter(|entry| entry.name == ICalendarProperty::Comment)
            .filter_map(|entry| entry.values.first().and_then(|value| value.as_text()))
        {
            if !fields.iter().any(|field| {
                field.name == ICalendarProperty::Comment
                    && matches!(&field.value, ItipValue::Text(text) if text == comment)
            }) {
                fields.push(ItipField {
                    name: ICalendarProperty::Comment,
                    value: ItipValue::Text(comment.to_string()),
                });
            }
        }
        fields
    }
}

const SUMMARY_IDENTITY: [ICalendarProperty; 4] = [
    ICalendarProperty::Summary,
    ICalendarProperty::Description,
    ICalendarProperty::Location,
    ICalendarProperty::Conference,
];

impl<'x> ItipSnapshot<'x> {
    pub(crate) fn recurrence_entry(
        &self,
        recurrence_id: &RecurrenceId,
    ) -> Option<&'x ICalendarEntry> {
        self.comp.entries.get(usize::from(recurrence_id.entry_id))
    }

    pub(crate) fn has_known_recurrence_zone(&self, entry: &ICalendarEntry) -> bool {
        entry
            .values
            .first()
            .and_then(ICalendarValue::as_partial_date_time)
            .is_some_and(PartialDateTime::has_zone)
            || self
                .recurrence_time
                .and_then(|time| Tz::from_id(time.tz_id))
                .is_some_and(|tz| !tz.is_floating())
    }

    pub fn length(&self) -> Option<ICalendarDuration> {
        let mut start = None;
        let mut end = None;
        for entry in &self.entries {
            match (entry.name, &entry.value) {
                (ICalendarProperty::Duration, ItipEntryValue::Duration(duration)) => {
                    return Some((*duration).clone());
                }
                (ICalendarProperty::Dtstart, ItipEntryValue::DateTime(date)) => start = Some(date),
                (ICalendarProperty::Dtend, ItipEntryValue::DateTime(date)) => end = Some(date),
                _ => {}
            }
        }
        let (start, end) = (start?, end?);
        let seconds = end.timestamp - start.timestamp;
        (seconds > 0).then(|| {
            if start.date.has_time() {
                ICalendarDuration::from_seconds(seconds)
            } else {
                ICalendarDuration::from_days((seconds + SECONDS_PER_DAY / 2) / SECONDS_PER_DAY)
            }
        })
    }

    fn unanswered(&self) -> ItipSnapshot<'x> {
        ItipSnapshot {
            comp_id: self.comp_id,
            comp: self.comp,
            attendees: self
                .attendees
                .iter()
                .map(|attendee| {
                    let mut attendee = attendee.clone();
                    if attendee.email.is_local && attendee.part_stat.is_some() {
                        attendee.part_stat = Some(&ICalendarParticipationStatus::NeedsAction);
                    }
                    attendee
                })
                .collect(),
            dtstamp: self.dtstamp,
            entries: self.entries.clone(),
            sequence: self.sequence,
            request_status: self.request_status.clone(),
            recurrence_time: self.recurrence_time,
        }
    }

    pub(crate) fn entries_missing_in<'y>(
        &'y self,
        other: &'y ItipSnapshot<'x>,
    ) -> impl Iterator<Item = &'y ItipEntry<'x>> {
        self.entries
            .difference(&other.entries)
            .filter(|entry| !entry.value.is_derived())
    }

    pub(crate) fn has_same_entries(&self, other: &ItipSnapshot<'x>) -> bool {
        self.entries == other.entries
            || (self.entries_missing_in(other).next().is_none()
                && other.entries_missing_in(self).next().is_none())
    }

    pub fn has_local_attendee(&self) -> bool {
        self.attendees
            .iter()
            .any(|attendee| attendee.email.is_local)
    }

    pub fn local_attendee(&self) -> Option<&Attendee<'_>> {
        self.attendees
            .iter()
            .filter(|attendee| attendee.email.is_local)
            .min_by_key(|attendee| attendee.local_order())
    }

    pub(crate) fn is_declined(&self) -> bool {
        self.local_attendee().is_some_and(|attendee| {
            attendee.part_stat == Some(&ICalendarParticipationStatus::Declined)
        })
    }

    pub fn external_attendees(&self) -> impl Iterator<Item = &Attendee<'_>> + '_ {
        self.attendees.iter().filter(|item| !item.email.is_local)
    }

    pub fn attendee_by_email(&self, email: &str) -> Option<&Attendee<'_>> {
        self.attendees
            .iter()
            .find(|attendee| attendee.email.email == email)
    }

    pub fn build_summary(
        &self,
        include_guests: Option<&Organizer<'_>>,
        skip_fields: &[ItipField],
    ) -> Vec<ItipField> {
        let mut fields = Vec::with_capacity(6);
        let mut has_rrule = false;

        for entry in &self.entries {
            let is_summary_field = match entry.name {
                ICalendarProperty::Summary
                | ICalendarProperty::Description
                | ICalendarProperty::Dtstart
                | ICalendarProperty::Location
                | ICalendarProperty::Conference => true,
                ICalendarProperty::Rrule => !mem::replace(&mut has_rrule, true),
                _ => false,
            };
            if is_summary_field && let Some(value) = entry.value.to_summary_value() {
                fields.push(ItipField {
                    name: entry.name.clone(),
                    value,
                });
            }
        }

        self.finish_summary(fields, include_guests, skip_fields)
    }

    pub fn guest_field(&self, organizer: &Organizer<'_>) -> ItipField {
        let mut attendees = Vec::with_capacity(self.attendees.len() + 1);
        for attendee in &self.attendees {
            if attendee.email.email != organizer.email.email {
                attendees.push(ItipParticipant {
                    email: attendee.email.email.clone(),
                    name: attendee.name.map(|name| name.to_string()),
                    is_organizer: false,
                });
            }
        }
        attendees.push(ItipParticipant {
            email: organizer.email.email.clone(),
            name: organizer.name.map(|name| name.to_string()),
            is_organizer: true,
        });
        attendees.sort_unstable();

        ItipField {
            name: ICalendarProperty::Attendee,
            value: ItipValue::Participants(attendees),
        }
    }

    pub(super) fn start_time(&self) -> Option<ItipTime> {
        self.entries
            .iter()
            .find_map(|entry| match (entry.name, &entry.value) {
                (ICalendarProperty::Dtstart, ItipEntryValue::DateTime(start)) => Some(ItipTime {
                    start: start.timestamp,
                    tz_id: start.tz_code,
                    kind: ItipTimeKind::of(start.date),
                }),
                _ => None,
            })
    }

    fn summary_fields<'y>(
        &'y self,
        name: &'y ICalendarProperty,
    ) -> impl Iterator<Item = ItipField> + 'y {
        self.entries.iter().filter_map(move |entry| {
            if entry.name != name {
                return None;
            }
            entry.value.to_summary_value().map(|value| ItipField {
                name: name.clone(),
                value,
            })
        })
    }

    fn finish_summary(
        &self,
        mut fields: Vec<ItipField>,
        include_guests: Option<&Organizer<'_>>,
        skip_fields: &[ItipField],
    ) -> Vec<ItipField> {
        if !skip_fields.is_empty() {
            fields.retain(|field| !skip_fields.contains(field));
        }

        if let Some(organizer) = include_guests {
            let field = self.guest_field(organizer);
            if !skip_fields.contains(&field) {
                fields.push(field);
            }
        }

        fields
    }
}

impl ItipEntryValue<'_> {
    pub(crate) fn is_derived(&self) -> bool {
        matches!(self, ItipEntryValue::LocationNames(_))
    }

    pub(super) fn has_form_of(&self, other: &Self) -> bool {
        match (self, other) {
            (ItipEntryValue::DateTime(date), ItipEntryValue::DateTime(other)) => {
                date.tz_code == other.tz_code
                    && ItipTimeKind::of(date.date) == ItipTimeKind::of(other.date)
            }
            _ => true,
        }
    }

    fn to_summary_value(&self) -> Option<ItipValue> {
        match self {
            ItipEntryValue::DateTime(date) => Some(ItipValue::Time(ItipTime {
                start: date.timestamp,
                tz_id: date.tz_code,
                kind: ItipTimeKind::of(date.date),
            })),
            ItipEntryValue::RRule(rule) => Some(ItipValue::Rrule(Box::new((*rule).clone()))),
            ItipEntryValue::Text(value) | ItipEntryValue::LocationNames(value) => {
                Some(ItipValue::Text(value.to_string()))
            }
            _ => None,
        }
    }
}

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../../stalwart-tests/unit/groupware/src/scheduling/snapshot/tests.rs"]
mod tests;
