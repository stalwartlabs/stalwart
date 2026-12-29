/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::scheduling::{InstanceId, ItipSnapshots, itip::ItipExport};
use calcard::{
    common::PartialDateTime,
    icalendar::{
        ICalendar, ICalendarComponent, ICalendarEntry, ICalendarMethod, ICalendarParameter,
        ICalendarParticipationStatus, ICalendarProperty, ICalendarValue,
    },
};

impl ItipSnapshots<'_> {
    pub(super) fn rsvp_reply(
        &self,
        instances: &[&InstanceId],
        attendee: &str,
        part_stat: &ICalendarParticipationStatus,
        comment: Option<&str>,
    ) -> ICalendar {
        let dt_stamp = PartialDateTime::now();
        let mut message = ICalendar::itip_message(ICalendarMethod::Reply, instances.len());

        for instance_id in instances {
            let Some(instance) = self.components.get(*instance_id) else {
                continue;
            };
            let mut reply = ICalendarComponent {
                component_type: instance.comp.component_type.clone(),
                entries: Vec::with_capacity(8),
                component_ids: vec![],
            };

            reply.add_property(
                ICalendarProperty::Organizer,
                ICalendarValue::Text(self.organizer.email.to_string()),
            );
            reply.add_property_with_params(
                ICalendarProperty::Attendee,
                [ICalendarParameter::partstat(part_stat.clone())],
                ICalendarValue::Text(format!("mailto:{attendee}")),
            );
            reply.add_uid(self.uid);
            reply.add_dtstamp(dt_stamp.clone());
            reply.add_sequence(instance.sequence.unwrap_or_default());

            if !matches!(instance_id, InstanceId::Main)
                && let Some(recurrence_id) = instance
                    .comp
                    .entries
                    .iter()
                    .find(|entry| entry.name == ICalendarProperty::RecurrenceId)
            {
                reply.entries.push(recurrence_id.clone());
            }

            if let Some(comment) = comment {
                reply.add_property(
                    ICalendarProperty::Comment,
                    ICalendarValue::Text(comment.to_string()),
                );
            }

            reply.entries.push(ICalendarEntry {
                name: ICalendarProperty::RequestStatus,
                params: vec![],
                values: vec![
                    ICalendarValue::Text("2.0".to_string()),
                    ICalendarValue::Text("Success".to_string()),
                ]
                .into(),
            });

            message.add_itip_component(reply);
        }

        message
    }
}
