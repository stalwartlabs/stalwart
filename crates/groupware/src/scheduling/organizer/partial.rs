/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::{OrganizerUpdate, SequenceIncrement, diff::Notice, plan::PartialUpdate};
use crate::scheduling::{
    InstanceId, ItipMessage, ItipSnapshot, ItipSummary,
    event_cancel::CancelScope,
    itip::{ItipExport, ItipExportAs, ItipExportComponent},
};
use ahash::AHashMap;
use calcard::{
    common::PartialDateTime,
    icalendar::{
        ICalendar, ICalendarComponent, ICalendarDuration, ICalendarMethod,
        ICalendarParticipationStatus, ICalendarStatus,
    },
};

struct PartialBuilder<'x, 'y> {
    update: &'x OrganizerUpdate<'x>,
    increment: Option<&'x mut SequenceIncrement<'y>>,
    main_sequence: i64,
    series_length: Option<ICalendarDuration>,
    dt_stamp: PartialDateTime,
}

impl OrganizerUpdate<'_> {
    pub(super) fn partial_updates(
        &self,
        updates: AHashMap<PartialUpdate<'_>, Vec<&str>>,
        increment: Option<&mut SequenceIncrement<'_>>,
    ) -> Vec<ItipMessage<ICalendar>> {
        if updates.is_empty() {
            return Vec::new();
        }

        let main_instance = self.itip.main_instance();
        let mut builder = PartialBuilder {
            update: self,
            main_sequence: main_instance
                .map(|instance| match &increment {
                    Some(increment) => increment.sequence(&InstanceId::Main, instance),
                    None => instance.sequence.unwrap_or_default(),
                })
                .unwrap_or_default(),
            increment,
            series_length: main_instance.and_then(ItipSnapshot::length),
            dt_stamp: PartialDateTime::now(),
        };
        updates
            .into_iter()
            .map(|(update, recipients)| builder.message(update, &recipients))
            .collect()
    }
}

impl PartialBuilder<'_, '_> {
    fn message(
        &mut self,
        PartialUpdate { notice, instances }: PartialUpdate<'_>,
        recipients: &[&str],
    ) -> ItipMessage<ICalendar> {
        let OrganizerUpdate {
            ical,
            old_ical,
            itip,
            old_itip,
            ..
        } = *self.update;
        let method = match notice {
            Notice::Request => ICalendarMethod::Request,
            Notice::Cancel => ICalendarMethod::Cancel,
        };
        let mut message = ICalendar::itip_message(method.clone(), instances.len());
        for instance_id in &instances {
            let component = match notice {
                Notice::Request => self.request(instance_id),
                Notice::Cancel => self.cancel(instance_id, recipients),
            };
            if let Some(component) = component {
                message.add_itip_component(component);
            }
        }

        let is_in_old_event = notice == Notice::Cancel
            && instances
                .iter()
                .all(|instance_id| old_itip.components.contains_key(*instance_id));
        message.add_itip_timezones(if is_in_old_event { old_ical } else { ical });

        let guests = instances
            .iter()
            .any(|instance_id| itip.components.contains_key(*instance_id))
            .then_some(&itip.organizer);
        let mut current = itip.build_instances_summary(&instances, guests, &[]);
        let previous =
            old_itip.build_instances_summary(&instances, Some(&old_itip.organizer), &current);

        ItipMessage {
            from: itip.organizer.email.email.clone(),
            from_organizer: true,
            to: recipients.iter().map(|email| email.to_string()).collect(),
            summary: match notice {
                Notice::Request => ItipSummary::Update {
                    method,
                    current,
                    previous,
                },
                Notice::Cancel => {
                    for field in previous {
                        if !current.iter().any(|existing| existing.name == field.name) {
                            current.push(field);
                        }
                    }
                    ItipSummary::Cancel(current)
                }
            },
            message,
        }
    }

    fn request(&mut self, instance_id: &InstanceId) -> Option<ICalendarComponent> {
        let itip = self.update.itip;
        let instance = itip.components.get(instance_id)?;
        let sequence = instance.next_sequence(instance_id, self.increment.as_deref_mut());
        Some(instance.comp.export_itip(
            itip.uid,
            &self.dt_stamp,
            sequence,
            ItipExportAs::Organizer(&ICalendarParticipationStatus::NeedsAction),
            self.series_length.as_ref(),
        ))
    }

    fn cancel(
        &mut self,
        instance_id: &InstanceId,
        recipients: &[&str],
    ) -> Option<ICalendarComponent> {
        let instance = self.update.itip.components.get(instance_id);
        let old_instance = self.update.old_itip.components.get(instance_id);
        let cancelled = old_instance.or(instance)?;
        let old_sequence = cancelled.sequence.unwrap_or_default();

        let sequence = match (instance, &mut self.increment) {
            (None, _) => (old_sequence + 1).max(self.main_sequence),
            (Some(instance), Some(increment)) => increment
                .increment(instance_id, instance)
                .max(old_instance.map_or(0, |_| old_sequence + 1)),
            (Some(instance), None) => instance.sequence.unwrap_or(old_sequence),
        };
        let is_still_held = old_instance.is_some()
            && instance.is_some_and(|instance| {
                !matches!(instance.comp.status(), Some(ICalendarStatus::Cancelled))
            });
        let scope = if is_still_held {
            CancelScope::Attendees(recipients)
        } else {
            CancelScope::Instance(recipients)
        };
        Some(scope.build_component(cancelled.comp, sequence, self.dt_stamp.clone()))
    }
}
