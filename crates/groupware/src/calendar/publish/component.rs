/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::Disclosure;
use crate::calendar::identity::CalendarAddresses;
use calcard::icalendar::{
    ArchivedICalendar, ArchivedICalendarComponent, ArchivedICalendarEntry,
    ArchivedICalendarParameterValue, ArchivedICalendarParticipationStatus,
    ArchivedICalendarProperty, ArchivedICalendarStatus, ArchivedICalendarTransparency,
    ICalendarEntry, ICalendarParameterName, ICalendarProperty,
};

pub(super) trait ContentLine {
    fn to_content_line(&self) -> String;
}

pub(super) trait PropertyLine {
    fn content_line(self, value: &str) -> String;
}

pub(super) trait PublishedSource {
    fn publishable_events(&self) -> impl Iterator<Item = &ArchivedICalendarComponent>;
}

pub(super) trait PublishedComponent {
    fn exception_id(&self) -> Option<&ArchivedICalendarEntry>;

    fn is_all_day(&self) -> bool;

    fn is_declined_by(&self, owner: &CalendarAddresses) -> bool;

    fn is_busy_for(&self, owner: &CalendarAddresses) -> bool;
}

pub(super) trait PublishedEntry {
    fn is_date_time(&self) -> bool;

    fn is_this_and_future(&self) -> bool;

    fn is_declined_reply(&self) -> bool;
}

pub(super) trait PublishedProperty {
    fn is_time(&self) -> bool;

    fn is_disclosed(&self, disclosure: Disclosure) -> bool;
}

impl ContentLine for ICalendarEntry {
    fn to_content_line(&self) -> String {
        let mut line = String::new();
        let _ = self.write_to(&mut line);
        line
    }
}

impl PropertyLine for ICalendarProperty {
    fn content_line(self, value: &str) -> String {
        ICalendarEntry::new(self)
            .with_value(value)
            .to_content_line()
    }
}

impl PublishedSource for ArchivedICalendar {
    fn publishable_events(&self) -> impl Iterator<Item = &ArchivedICalendarComponent> {
        self.components.iter().filter(|component| {
            component.component_type.is_event()
                && component
                    .property(&ICalendarProperty::Dtstart)
                    .is_some_and(PublishedEntry::is_date_time)
        })
    }
}

impl PublishedComponent for ArchivedICalendarComponent {
    fn exception_id(&self) -> Option<&ArchivedICalendarEntry> {
        self.property(&ICalendarProperty::RecurrenceId)
            .filter(|entry| entry.is_date_time())
    }

    fn is_all_day(&self) -> bool {
        self.property(&ICalendarProperty::Dtstart)
            .and_then(|entry| entry.values.first())
            .and_then(|value| value.as_partial_date_time())
            .is_some_and(|start| !start.has_time())
    }

    fn is_declined_by(&self, owner: &CalendarAddresses) -> bool {
        let has_own_reply = |is_declined: bool| {
            self.properties(&ICalendarProperty::Attendee)
                .filter(|attendee| attendee.is_declined_reply() == is_declined)
                .filter_map(|attendee| attendee.values.first())
                .filter_map(|value| value.as_text())
                .any(|address| owner.contains(address))
        };
        has_own_reply(true) && !has_own_reply(false)
    }

    fn is_busy_for(&self, owner: &CalendarAddresses) -> bool {
        !matches!(self.status(), Some(ArchivedICalendarStatus::Cancelled))
            && !matches!(
                self.transparency(),
                Some(ArchivedICalendarTransparency::Transparent)
            )
            && !self.is_declined_by(owner)
    }
}

impl PublishedEntry for ArchivedICalendarEntry {
    fn is_date_time(&self) -> bool {
        self.values
            .first()
            .is_some_and(|value| value.as_partial_date_time().is_some())
    }

    fn is_this_and_future(&self) -> bool {
        self.parameters(&ICalendarParameterName::Range)
            .next()
            .is_some()
    }

    fn is_declined_reply(&self) -> bool {
        matches!(
            self.parameters(&ICalendarParameterName::Partstat).next(),
            Some(ArchivedICalendarParameterValue::Partstat(
                ArchivedICalendarParticipationStatus::Declined
            ))
        )
    }
}

impl PublishedProperty for ArchivedICalendarProperty {
    fn is_time(&self) -> bool {
        matches!(
            self,
            ArchivedICalendarProperty::Dtstart
                | ArchivedICalendarProperty::Dtend
                | ArchivedICalendarProperty::Duration
                | ArchivedICalendarProperty::Rrule
                | ArchivedICalendarProperty::Rdate
                | ArchivedICalendarProperty::Exrule
                | ArchivedICalendarProperty::Exdate
        )
    }

    fn is_disclosed(&self, disclosure: Disclosure) -> bool {
        match self {
            ArchivedICalendarProperty::Uid
            | ArchivedICalendarProperty::Summary
            | ArchivedICalendarProperty::Status
            | ArchivedICalendarProperty::Transp => disclosure >= Disclosure::Title,
            ArchivedICalendarProperty::Description
            | ArchivedICalendarProperty::Location
            | ArchivedICalendarProperty::Geo
            | ArchivedICalendarProperty::Coordinates
            | ArchivedICalendarProperty::Url
            | ArchivedICalendarProperty::Conference
            | ArchivedICalendarProperty::Categories
            | ArchivedICalendarProperty::Color => disclosure == Disclosure::Details,
            _ => false,
        }
    }
}
