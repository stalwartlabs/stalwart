/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{
    calendar::EVENT_HIDE_ATTENDEES,
    scheduling::{ItipError, ItipMessage, ItipSummary},
};
use calcard::icalendar::ICalendar;
use common::config::groupware::GroupwareConfig;
use split::RecipientSplit;

pub(crate) mod series;
mod split;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AttendeeVisibility {
    #[default]
    All,
    RecipientOnly,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecipientPolicy {
    pub visibility: AttendeeVisibility,
    pub max_recipients: usize,
    pub max_instances: usize,
    pub max_ical_size: usize,
}

impl AttendeeVisibility {
    pub fn from_event_flags(flags: u16) -> Self {
        if flags & EVENT_HIDE_ATTENDEES != 0 {
            AttendeeVisibility::RecipientOnly
        } else {
            AttendeeVisibility::All
        }
    }
}

impl RecipientPolicy {
    pub fn new(config: &GroupwareConfig, event_flags: u16) -> Self {
        RecipientPolicy {
            visibility: AttendeeVisibility::from_event_flags(event_flags),
            max_recipients: config.itip_outbound_max_recipients,
            max_instances: config.max_ical_instances,
            max_ical_size: config.max_ical_size,
        }
    }

    pub(crate) fn split_messages(
        self,
        messages: Vec<ItipMessage<ICalendar>>,
    ) -> Result<Vec<ItipMessage<ICalendar>>, ItipError> {
        if messages
            .iter()
            .map(|message| message.to.len())
            .sum::<usize>()
            >= self.max_recipients
        {
            return Err(ItipError::TooManyRecipients);
        }

        let mut result = Vec::with_capacity(messages.len());
        for message in messages {
            if message.from_organizer {
                RecipientSplit::split(message, self, &mut result);
            } else {
                result.push(message);
            }
        }
        Ok(result)
    }

    pub(crate) fn split_delegations(
        self,
        messages: Vec<ItipMessage<ICalendar>>,
    ) -> Result<Vec<ItipMessage<ICalendar>>, ItipError> {
        let is_delegation = |message: &ItipMessage<ICalendar>| {
            !message.from_organizer && matches!(message.summary, ItipSummary::Invite(_))
        };
        if self.visibility == AttendeeVisibility::All || !messages.iter().any(is_delegation) {
            return Ok(messages);
        }

        let mut result = Vec::with_capacity(messages.len());
        for message in messages {
            if !is_delegation(&message) {
                result.push(message);
            } else if message.to.len() < self.max_recipients {
                RecipientSplit::split(message, self, &mut result);
            } else {
                return Err(ItipError::TooManyRecipients);
            }
        }
        Ok(result)
    }
}

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../../stalwart-tests/unit/groupware/src/scheduling/recipient/tests.rs"]
mod tests;
