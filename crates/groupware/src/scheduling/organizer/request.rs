/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::{OrganizerUpdate, SequenceIncrement};
use crate::scheduling::{
    ItipError, ItipMessage, ItipSnapshot, ItipSnapshots, ItipSummary,
    itip::{ItipExportAs, ItipExportComponent},
};
use ahash::AHashSet;
use calcard::{
    common::PartialDateTime,
    icalendar::{
        ICalendar, ICalendarComponent, ICalendarComponentType, ICalendarMethod,
        ICalendarParticipationStatus,
    },
};

impl OrganizerUpdate<'_> {
    pub(super) fn full_request(
        &self,
        recipients: Option<&AHashSet<&str>>,
        increment: Option<&mut SequenceIncrement<'_>>,
    ) -> Result<Vec<ItipMessage<ICalendar>>, ItipError> {
        let mut messages = self.itip.request_full(self.ical, increment, false)?;
        let current = self
            .itip
            .main_instance_or_default()
            .build_summary(Some(&self.itip.organizer), &[]);
        let previous = self
            .old_itip
            .main_instance_or_default()
            .build_summary(Some(&self.old_itip.organizer), &current);
        for message in &mut messages {
            if let Some(recipients) = recipients {
                message
                    .to
                    .retain(|email| recipients.contains(email.as_str()));
            }
            message.summary = ItipSummary::Update {
                method: ICalendarMethod::Request,
                current: current.clone(),
                previous: previous.clone(),
            };
        }
        Ok(messages)
    }
}

impl ItipSnapshots<'_> {
    pub(crate) fn request_full(
        &self,
        ical: &ICalendar,
        mut increment: Option<&mut SequenceIncrement<'_>>,
        is_first_request: bool,
    ) -> Result<Vec<ItipMessage<ICalendar>>, ItipError> {
        let dt_stamp = PartialDateTime::now();
        let mut message = ICalendar {
            components: vec![ICalendarComponent::default(); ical.components.len()],
        };
        message.components[0] = ICalendarComponent::itip_envelope(ICalendarMethod::Request);

        let mut recipients = AHashSet::new();
        let mut copy_components = AHashSet::new();
        let series_length = self.main_instance().and_then(ItipSnapshot::length);

        for (instance_id, comp) in &self.components {
            if comp.attendees.is_empty() {
                continue;
            }

            let sequence = comp.next_sequence(instance_id, increment.as_deref_mut());
            let orig_component = &ical.components[comp.comp_id as usize];
            let mut component = orig_component.export_itip(
                self.uid,
                &dt_stamp,
                sequence,
                ItipExportAs::Organizer(&ICalendarParticipationStatus::NeedsAction),
                series_length.as_ref(),
            );

            if is_first_request {
                for sub_comp_id in &orig_component.component_ids {
                    if matches!(
                        ical.components[*sub_comp_id as usize].component_type,
                        ICalendarComponentType::VAlarm
                    ) {
                        copy_components.insert(*sub_comp_id);
                        component.component_ids.push(*sub_comp_id);
                    }
                }
            }

            message.components[comp.comp_id as usize] = component;
            message.components[0]
                .component_ids
                .push(comp.comp_id as u32);

            for attendee in &comp.attendees {
                if (is_first_request && attendee.send_invite_messages())
                    || (!is_first_request && attendee.send_update_messages())
                {
                    recipients.insert(&attendee.email.email);
                }
            }
        }

        for (comp_id, comp) in ical.components.iter().enumerate() {
            if matches!(comp.component_type, ICalendarComponentType::VTimezone) {
                copy_components.extend(comp.component_ids.iter().copied());
                message.components[0].component_ids.push(comp_id as u32);
            } else if !copy_components.contains(&(comp_id as u32)) {
                continue;
            }
            message.components[comp_id] = comp.clone();
        }
        message.components[0].component_ids.sort_unstable();
        message.remove_unused_durations();
        message.add_missing_timezones();

        if !recipients.is_empty() {
            Ok(vec![ItipMessage {
                from: self.organizer.email.email.clone(),
                from_organizer: true,
                to: recipients.into_iter().map(|e| e.to_string()).collect(),
                summary: ItipSummary::Invite(
                    self.main_instance_or_default()
                        .build_summary(Some(&self.organizer), &[]),
                ),
                message,
            }])
        } else {
            Err(ItipError::NothingToSend)
        }
    }
}
