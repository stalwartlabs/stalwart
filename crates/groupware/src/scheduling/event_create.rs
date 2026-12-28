/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::scheduling::{
    ItipError, ItipMessage, ItipSnapshots, itip::ItipExport, sender::ItipSender,
};
use calcard::icalendar::ICalendar;

impl ItipSender<'_> {
    pub fn create(&self, ical: &mut ICalendar) -> Result<Vec<ItipMessage<ICalendar>>, ItipError> {
        let itip = ItipSnapshots::new(ical, self.addresses)?;
        if !itip.organizer.email.is_local {
            Err(ItipError::NotOrganizer)
        } else {
            itip.request_full(ical, None, true)
                .and_then(|messages| self.policy.split_messages(messages))
                .inspect(|_| {
                    ical.finalize_itip(&[]);
                })
        }
    }

    pub fn attendee_create(
        &self,
        ical: &mut ICalendar,
    ) -> Result<Vec<ItipMessage<ICalendar>>, ItipError> {
        let new_itip = ItipSnapshots::new(ical, self.addresses)?;
        if new_itip.organizer.email.is_local {
            Err(ItipError::NothingToSend)
        } else {
            let old_itip = new_itip.unanswered();
            new_itip
                .attendee_update(ical, old_itip, self.policy.max_instances)
                .inspect(|_| {
                    ical.finalize_itip(&[]);
                })
        }
    }

    pub fn unscheduled_update(
        &self,
        ical: &mut ICalendar,
        old_ical: &ICalendar,
    ) -> Result<Vec<ItipMessage<ICalendar>>, ItipError> {
        match self.create(ical) {
            Err(ItipError::NotOrganizer) => match self.update(ical, old_ical) {
                Err(ItipError::NoSchedulingInfo | ItipError::NotOrganizerNorAttendee) => {
                    self.attendee_create(ical)
                }
                result => result,
            },
            result => result,
        }
    }
}

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../../stalwart-tests/unit/groupware/src/scheduling/event_create/tests.rs"]
mod tests;
