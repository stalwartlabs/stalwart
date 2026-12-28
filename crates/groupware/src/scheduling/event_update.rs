/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::scheduling::{
    InstanceId, ItipError, ItipMessage, ItipSnapshots,
    attendee::OrganizerSequences,
    busy_status::AcceptedInstances,
    itip::ItipExport,
    sender::{ItipSender, Unanswered},
};
use ahash::AHashSet;
use calcard::icalendar::ICalendar;

impl ItipSender<'_> {
    pub fn update(
        &self,
        ical: &mut ICalendar,
        old_ical: &ICalendar,
    ) -> Result<Vec<ItipMessage<ICalendar>>, ItipError> {
        let old_itip = ItipSnapshots::new(old_ical, self.addresses)?;
        match ItipSnapshots::updated(ical, self.addresses, &old_itip) {
            Ok(new_itip) => {
                let mut sequences = Vec::new();
                if old_itip.organizer.email != new_itip.organizer.email {
                    Err(ItipError::OrganizerMismatch)
                } else if old_itip.organizer.email.is_local {
                    new_itip
                        .organizer_update(ical, old_ical, old_itip, self.updates, &mut sequences)
                        .and_then(|messages| self.policy.split_messages(messages))
                } else {
                    let organizer_sequences = OrganizerSequences::of(&old_itip, &new_itip);
                    let accepted = AcceptedInstances::of(&old_itip, &new_itip);
                    if organizer_sequences.is_empty() && accepted.is_empty() {
                        new_itip.attendee_update(ical, old_itip, self.policy.max_instances)
                    } else {
                        drop(new_itip);
                        organizer_sequences.restore(ical);
                        accepted.apply(ical);
                        ItipSnapshots::updated(ical, self.addresses, &old_itip).and_then(
                            |new_itip| {
                                new_itip.attendee_update(ical, old_itip, self.policy.max_instances)
                            },
                        )
                    }
                    .and_then(|messages| self.policy.split_delegations(messages))
                }
                .inspect(|_| {
                    ical.finalize_itip(&sequences);
                })
            }
            Err(err) => match &err {
                ItipError::NoSchedulingInfo
                | ItipError::NotOrganizer
                | ItipError::NotOrganizerNorAttendee
                | ItipError::OtherSchedulingAgent => {
                    if old_itip.organizer.email.is_local {
                        self.cancel(old_ical, Unanswered::Decline)
                    } else {
                        Err(ItipError::CannotModifyAddress)
                    }
                }
                _ => Err(err),
            },
        }
    }

    pub fn retain_changed(
        &self,
        mut messages: Vec<ItipMessage<ICalendar>>,
        old_ical: &ICalendar,
        ical: &ICalendar,
    ) -> Result<Vec<ItipMessage<ICalendar>>, ItipError> {
        if !messages.iter().any(|message| message.from_organizer) {
            return Ok(messages);
        }
        let (Ok(old), Ok(new)) = (
            ItipSnapshots::new(old_ical, self.addresses),
            ItipSnapshots::new(ical, self.addresses),
        ) else {
            return Ok(messages);
        };
        let changed = new.changed_attendees(&old);
        messages.retain_mut(|message| {
            if message.from_organizer {
                message.to.retain(|to| changed.contains(to.as_str()));
            }
            !message.to.is_empty()
        });
        if messages.is_empty() {
            Err(ItipError::NothingToSend)
        } else {
            Ok(messages)
        }
    }
}

impl ItipSnapshots<'_> {
    fn changed_attendees<'x>(&'x self, old: &'x ItipSnapshots<'_>) -> AHashSet<&'x str> {
        let mut changed = AHashSet::new();
        let mut before = AHashSet::new();
        let mut after = AHashSet::new();
        let instances = old.components.keys().chain(
            self.components
                .keys()
                .filter(|id| !old.components.contains_key(*id)),
        );
        for id in instances {
            before.clear();
            after.clear();
            before.extend(old.instance_attendees(id));
            after.extend(self.instance_attendees(id));
            changed.extend(before.symmetric_difference(&after).copied());
        }
        changed
    }

    fn instance_attendees(&self, id: &InstanceId) -> impl Iterator<Item = &str> {
        self.components
            .get(id)
            .or_else(|| self.components.get(&InstanceId::Main))
            .into_iter()
            .flat_map(|component| &component.attendees)
            .map(|attendee| attendee.email.email.as_str())
    }
}
