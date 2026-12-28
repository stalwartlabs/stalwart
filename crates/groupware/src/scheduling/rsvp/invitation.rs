/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{
    calendar::expand::SECONDS_PER_DAY,
    scheduling::{
        Attendee, ItipDateTime, ItipEntryValue, ItipSnapshots,
        format::hyperlink,
        rsvp::{RsvpConference, RsvpError, RsvpInvitation, RsvpParticipant},
    },
};
use calcard::{
    common::{IanaString, PartialDateTime},
    icalendar::{ICalendar, ICalendarParticipationStatus, ICalendarProperty},
};

impl RsvpInvitation {
    pub(super) fn new(
        ical: &ICalendar,
        attendee: &str,
        account_emails: &[String],
        hide_attendees: bool,
    ) -> Result<Self, RsvpError> {
        let Ok(snapshots) = ItipSnapshots::new(ical, account_emails) else {
            return Err(RsvpError::NotParticipant);
        };
        let instance = snapshots.main_instance_or_default();
        let Some(participant) = instance
            .attendees
            .iter()
            .find(|candidate| candidate.email.email.eq_ignore_ascii_case(attendee))
        else {
            return Err(RsvpError::NotParticipant);
        };

        let mut invitation = RsvpInvitation {
            kind: if instance.comp.entries.iter().any(|entry| {
                entry.name == ICalendarProperty::Status
                    && entry
                        .values
                        .first()
                        .and_then(|value| value.as_text())
                        .is_some_and(|value| value.eq_ignore_ascii_case("CANCELLED"))
            }) {
                "cancel"
            } else if instance.sequence.is_some_and(|sequence| sequence > 0) {
                "update"
            } else {
                "request"
            },
            attendee: RsvpParticipant::new(participant),
            ..Default::default()
        };

        let mut end = None;
        let mut length = None;
        for entry in &instance.entries {
            match (&entry.name, &entry.value) {
                (ICalendarProperty::Summary, ItipEntryValue::Text(text)) => {
                    invitation.summary = Some(text.to_string())
                }
                (ICalendarProperty::Description, ItipEntryValue::Text(text)) => {
                    invitation.description = Some(text.to_string())
                }
                (
                    ICalendarProperty::Location,
                    ItipEntryValue::Text(text) | ItipEntryValue::LocationNames(text),
                ) => invitation.location = Some(text.to_string()),
                (ICalendarProperty::Conference, ItipEntryValue::Text(text))
                    if invitation.conference.is_none() =>
                {
                    invitation.conference = Some(RsvpConference {
                        url: hyperlink(text).map(|url| url.to_string()),
                        value: text.to_string(),
                    });
                }
                (ICalendarProperty::Rrule, ItipEntryValue::RRule(rrule))
                    if invitation.rrule.is_none() =>
                {
                    invitation.rrule = Some(rrule.to_string())
                }
                (ICalendarProperty::Dtstart, ItipEntryValue::DateTime(start)) => {
                    invitation.all_day = !start.date.has_time();
                    if invitation.all_day {
                        invitation.start = start.utc_midnight();
                        invitation.time_zone = None;
                    } else {
                        invitation.start = start.timestamp;
                        invitation.time_zone = start.tz_id.map(|tz| tz.to_string());
                    }
                }
                (ICalendarProperty::Dtend, ItipEntryValue::DateTime(date)) => {
                    end = Some(if date.date.has_time() {
                        date.timestamp
                    } else {
                        date.utc_midnight()
                    })
                }
                (ICalendarProperty::Duration, ItipEntryValue::Duration(duration)) => {
                    length = Some(duration.as_seconds())
                }
                _ => {}
            }
        }
        invitation.end = end.unwrap_or_else(|| {
            invitation
                .start
                .saturating_add(length.unwrap_or(if invitation.all_day {
                    SECONDS_PER_DAY
                } else {
                    0
                }))
        });

        let mut attendees = Vec::with_capacity(if hide_attendees {
            2
        } else {
            instance.attendees.len() + 1
        });
        attendees.push(RsvpParticipant {
            name: snapshots.organizer.name.map(|name| name.to_string()),
            email: snapshots.organizer.email.email.clone(),
            partstat: instance
                .attendees
                .iter()
                .find(|candidate| {
                    candidate
                        .email
                        .email
                        .eq_ignore_ascii_case(&snapshots.organizer.email.email)
                })
                .map(Attendee::part_stat_name),
            is_organizer: true,
        });
        attendees.extend(
            instance
                .attendees
                .iter()
                .filter(|candidate| {
                    !candidate
                        .email
                        .email
                        .eq_ignore_ascii_case(&snapshots.organizer.email.email)
                        && (!hide_attendees
                            || candidate.is_owner
                            || candidate.email.email.eq_ignore_ascii_case(attendee))
                })
                .map(RsvpParticipant::new),
        );

        attendees[1..].sort_unstable_by(|a, b| a.email.cmp(&b.email));
        invitation.attendees = attendees;

        Ok(invitation)
    }
}

impl RsvpParticipant {
    fn new(attendee: &Attendee<'_>) -> Self {
        RsvpParticipant {
            name: attendee.name.map(|name| name.to_string()),
            email: attendee.email.email.clone(),
            partstat: Some(attendee.part_stat_name()),
            is_organizer: false,
        }
    }
}

impl Attendee<'_> {
    fn part_stat_name(&self) -> &'static str {
        self.part_stat
            .unwrap_or(&ICalendarParticipationStatus::NeedsAction)
            .as_str()
    }
}

impl ItipDateTime<'_> {
    fn utc_midnight(&self) -> i64 {
        PartialDateTime {
            hour: Some(0),
            minute: Some(0),
            second: Some(0),
            tz_hour: None,
            tz_minute: None,
            tz_minus: false,
            ..self.date.clone()
        }
        .to_timestamp()
        .unwrap_or(self.timestamp)
    }
}
