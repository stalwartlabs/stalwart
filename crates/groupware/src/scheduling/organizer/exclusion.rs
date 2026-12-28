/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::{OrganizerUpdate, SequenceIncrement};
use crate::scheduling::{
    InstanceId, ItipDateTime, ItipMessage, ItipSnapshot, ItipSummary, RecurrenceId,
    event_cancel::CancelScope,
    itip::{ItipExport, ItipExportEntry},
};
use ahash::AHashMap;
use calcard::{
    common::PartialDateTime,
    icalendar::{ICalendar, ICalendarEntry, ICalendarMethod, ICalendarProperty, ICalendarValue},
};

impl OrganizerUpdate<'_> {
    pub(super) fn exclusion_cancel(
        &self,
        exclusions: &[&ItipDateTime<'_>],
        recipients: &[&str],
        increment: Option<&mut SequenceIncrement<'_>>,
    ) -> Option<ItipMessage<ICalendar>> {
        if exclusions.is_empty() || recipients.is_empty() {
            return None;
        }
        let main_instance = self
            .itip
            .main_instance()
            .filter(|instance| instance.is_recurring())?;

        let sequence = main_instance.next_sequence(&InstanceId::Main, increment);
        let mut cancelled = CancelScope::Instance(recipients).build_component(
            main_instance.comp,
            sequence,
            PartialDateTime::now(),
        );
        cancelled.entries.retain(|entry| {
            !matches!(
                entry.name,
                ICalendarProperty::Dtstart
                    | ICalendarProperty::Dtend
                    | ICalendarProperty::Duration
                    | ICalendarProperty::Due
            )
        });
        let sources = main_instance.exclusion_entries();
        let overrides = self.overrides_by_date();
        let mut message = ICalendar::itip_message(ICalendarMethod::Cancel, exclusions.len());
        let mut instances = Vec::with_capacity(exclusions.len());

        for date in exclusions {
            let Some(source) = sources.get(&(date.tz_id, date.date)) else {
                continue;
            };
            let overridden = overrides.get(&date.timestamp);
            let recurrence_id = ICalendarEntry {
                name: ICalendarProperty::RecurrenceId,
                params: source.date_params(),
                values: [ICalendarValue::PartialDateTime(date.date.clone())].into(),
            };
            let dt_start = overridden
                .and_then(|(_, instance)| instance.comp.property(&ICalendarProperty::Dtstart))
                .unwrap_or(&recurrence_id)
                .to_date_entry(ICalendarProperty::Dtstart);
            let mut component = cancelled.clone();
            component.entries.reserve_exact(2);
            component.entries.push(recurrence_id);
            component.entries.push(dt_start);
            message.add_itip_component(component);
            instances.push(match overridden {
                Some((instance_id, _)) => (*instance_id).clone(),
                None => InstanceId::Recurrence(RecurrenceId {
                    entry_id: 0,
                    date: date.timestamp,
                    this_and_future: false,
                }),
            });
        }

        if instances.is_empty() {
            return None;
        }
        message.add_itip_timezones(self.ical);

        let mut fields = self.itip.build_instances_summary(&instances, None, &[]);
        fields.push(main_instance.guest_field(&self.itip.organizer));

        Some(ItipMessage {
            from: self.itip.organizer.email.email.clone(),
            from_organizer: true,
            to: recipients.iter().map(|email| email.to_string()).collect(),
            summary: ItipSummary::Cancel(fields),
            message,
        })
    }

    fn overrides_by_date(&self) -> AHashMap<i64, (&InstanceId, &ItipSnapshot<'_>)> {
        let mut overrides = AHashMap::with_capacity(self.itip.components.len());
        for (instance_id, instance) in &self.itip.components {
            if let InstanceId::Recurrence(recurrence_id) = instance_id {
                overrides
                    .entry(recurrence_id.date)
                    .or_insert((instance_id, instance));
            }
        }
        overrides
    }
}

impl<'x> ItipSnapshot<'x> {
    fn is_recurring(&self) -> bool {
        self.entries.iter().any(|entry| {
            matches!(
                entry.name,
                ICalendarProperty::Rrule | ICalendarProperty::Rdate
            )
        })
    }

    fn exclusion_entries(
        &self,
    ) -> AHashMap<(Option<&'x str>, &'x PartialDateTime), &'x ICalendarEntry> {
        let mut entries = AHashMap::new();
        for entry in &self.comp.entries {
            if entry.name == ICalendarProperty::Exdate {
                let tz_id = entry.tz_id();
                for value in &entry.values {
                    if let ICalendarValue::PartialDateTime(date) = value {
                        entries.entry((tz_id, date)).or_insert(entry);
                    }
                }
            }
        }
        entries
    }
}
