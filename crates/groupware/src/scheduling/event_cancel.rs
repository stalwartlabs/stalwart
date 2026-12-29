/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::scheduling::{
    Email, InstanceId, ItipError, ItipMessage, ItipSnapshots, ItipSummary,
    itip::ItipExport,
    sender::{ItipSender, Unanswered},
};
use ahash::AHashSet;
use calcard::{
    common::PartialDateTime,
    icalendar::{
        ICalendar, ICalendarComponent, ICalendarComponentType, ICalendarMethod,
        ICalendarParticipationStatus, ICalendarProperty, ICalendarStatus, ICalendarValue,
    },
};

#[derive(Debug, Clone, Copy)]
pub(crate) enum CancelScope<'x> {
    Event,
    Instance(&'x [&'x str]),
    Attendees(&'x [&'x str]),
}

impl ItipSender<'_> {
    pub fn cancel(
        &self,
        ical: &ICalendar,
        unanswered: Unanswered,
    ) -> Result<Vec<ItipMessage<ICalendar>>, ItipError> {
        let itip = ItipSnapshots::new(ical, self.addresses)?;
        let dt_stamp = PartialDateTime::now();

        if itip.organizer.email.is_local {
            let mut recipients = AHashSet::new();
            let mut component_type = &ICalendarComponentType::VEvent;
            let mut sequence = 0;
            for (instance_id, comp) in &itip.components {
                component_type = &comp.comp.component_type;
                for attendee in &comp.attendees {
                    if attendee.send_update_messages() {
                        recipients.insert(attendee.email.email.as_str());
                    }
                }

                if instance_id == &InstanceId::Main {
                    sequence = comp.sequence.unwrap_or_default() + 1;
                }
            }

            if !recipients.is_empty() && component_type != &ICalendarComponentType::VFreebusy {
                let instance = itip.main_instance_or_default();
                let mut message = ICalendar::itip_message(ICalendarMethod::Cancel, 1);
                message.add_itip_component(CancelScope::Event.build_component(
                    instance.comp,
                    sequence,
                    dt_stamp,
                ));
                message.add_itip_timezones(ical);

                self.policy.split_messages(vec![ItipMessage {
                    to: recipients.into_iter().map(str::to_string).collect(),
                    summary: ItipSummary::Cancel(instance.build_summary(None, &[])),
                    from: itip.organizer.email.email,
                    from_organizer: true,
                    message,
                }])
            } else {
                Err(ItipError::NothingToSend)
            }
        } else {
            let mut message =
                ICalendar::itip_message(ICalendarMethod::Reply, itip.components.len());
            let mut mail_from = None;
            let mut email_rcpt = AHashSet::new();
            let mut declined_instances = Vec::with_capacity(itip.components.len());
            for (instance_id, comp) in &itip.components {
                if let Some((cancel_comp, attendee_email)) =
                    itip.decline(instance_id, comp, &dt_stamp, &mut email_rcpt, unanswered)
                {
                    message.add_itip_component(cancel_comp);
                    mail_from = Some(&attendee_email.email);
                    declined_instances.push(instance_id);
                }
            }

            if let Some(from) = mail_from {
                declined_instances.sort_unstable();
                message.add_itip_timezones(ical);

                email_rcpt.insert(&itip.organizer.email.email);

                Ok(vec![ItipMessage {
                    from: from.to_string(),
                    from_organizer: false,
                    to: email_rcpt.into_iter().map(|e| e.to_string()).collect(),
                    summary: ItipSummary::Rsvp {
                        part_stat: ICalendarParticipationStatus::Declined,
                        current: itip.build_instances_summary(&declined_instances, None, &[]),
                    },
                    message,
                }])
            } else {
                Err(ItipError::NothingToSend)
            }
        }
    }
}

impl CancelScope<'_> {
    pub(crate) fn build_component(
        self,
        component: &ICalendarComponent,
        sequence: i64,
        dt_stamp: PartialDateTime,
    ) -> ICalendarComponent {
        let mut cancel_comp = ICalendarComponent {
            component_type: component.component_type.clone(),
            entries: Vec::with_capacity(7),
            component_ids: vec![],
        };
        if !matches!(self, CancelScope::Attendees(_)) {
            cancel_comp.add_property(
                ICalendarProperty::Status,
                ICalendarValue::Status(ICalendarStatus::Cancelled),
            );
        }
        cancel_comp.add_dtstamp(dt_stamp);
        cancel_comp.add_sequence(sequence);
        cancel_comp.entries.extend(
            component
                .entries
                .iter()
                .filter(|e| match e.name {
                    ICalendarProperty::Organizer
                    | ICalendarProperty::Uid
                    | ICalendarProperty::Summary
                    | ICalendarProperty::Dtstart
                    | ICalendarProperty::Dtend
                    | ICalendarProperty::Duration
                    | ICalendarProperty::Due
                    | ICalendarProperty::RecurrenceId
                    | ICalendarProperty::Created
                    | ICalendarProperty::LastModified
                    | ICalendarProperty::Description
                    | ICalendarProperty::Location => true,
                    ICalendarProperty::Attendee => match self {
                        CancelScope::Event => true,
                        CancelScope::Instance(attendees) | CancelScope::Attendees(attendees) => e
                            .values
                            .first()
                            .and_then(|v| v.as_text())
                            .and_then(|address| Email::new(address, &[]))
                            .is_some_and(|email| attendees.contains(&email.email.as_str())),
                    },
                    _ => false,
                })
                .cloned(),
        );

        cancel_comp
    }
}

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../../stalwart-tests/unit/groupware/src/scheduling/event_cancel/tests.rs"]
mod tests;
