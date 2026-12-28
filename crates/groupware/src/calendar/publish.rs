/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

mod component;
mod selection;
mod times;
mod zones;

pub use selection::{PublishedEvents, PublishedPeriod};

use super::{
    ArchivedCalendarEventData,
    booking::{BOOKING_UID_PREFIX, SESSION_UID_PREFIX},
    expand::CalendarEventExpansion,
    identity::CalendarAddresses,
    privacy::EventPrivacy,
};
use calcard::{
    common::{PartialDateTime, timezone::Tz},
    icalendar::{
        ArchivedICalendar, ArchivedICalendarComponent, ArchivedICalendarEntry,
        ArchivedICalendarProperty, ArchivedICalendarValueType, ICalendarDuration, ICalendarEntry,
        ICalendarParameter, ICalendarParameterName, ICalendarProperty, ICalendarValueType,
    },
};
use common::PROD_ID;
use component::{
    ContentLine, PropertyLine, PublishedComponent, PublishedEntry, PublishedProperty,
    PublishedSource,
};
use std::{cmp::Reverse, fmt::Write, mem};
use store::write::serialize::rkyv_deserialize;
use times::{PublishedTimes, TimeUse, Written};
use trc::AddContext;
use types::{OverlapRule, TimeRange};
use zones::{PublishedZones, ZoneName, ZoneNaming};

const REFRESH_INTERVAL: ICalendarDuration = ICalendarDuration {
    neg: false,
    weeks: 0,
    days: 0,
    hours: 1,
    minutes: 0,
    seconds: 0,
};

static DETAIL_PARAMS: [ICalendarParameterName; 5] = [
    ICalendarParameterName::Value,
    ICalendarParameterName::Language,
    ICalendarParameterName::Fmttype,
    ICalendarParameterName::Feature,
    ICalendarParameterName::Label,
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PublishedView {
    Busy,
    Full,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Disclosure {
    Nothing,
    Times,
    Title,
    Details,
}

pub struct CalendarPublisher {
    view: PublishedView,
    owner: CalendarAddresses,
    history_start: i64,
    uid_prefix: String,
    busy_summary: String,
    default_stamp: String,
    zones: PublishedZones,
    body: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SeriesState {
    Busy,
    Free,
}

#[derive(Clone, Copy)]
enum BusyBlock<'x> {
    Series,
    DuplicateSeries,
    Occurrence(&'x ArchivedICalendarEntry),
    Standalone(&'x ArchivedICalendarEntry),
}

impl CalendarPublisher {
    pub fn new(
        view: PublishedView,
        owner: CalendarAddresses,
        uid_prefix: String,
        busy_title: &str,
        events: &PublishedEvents,
        now: i64,
    ) -> Self {
        CalendarPublisher {
            view,
            owner,
            history_start: events.history_start(),
            uid_prefix,
            busy_summary: ICalendarProperty::Summary.content_line(busy_title),
            default_stamp: ICalendarEntry::new(ICalendarProperty::Dtstamp)
                .with_value(PartialDateTime::from_utc_timestamp(now))
                .to_content_line(),
            zones: PublishedZones::new(events.zone_range(now)),
            body: String::new(),
        }
    }

    pub fn write_header(&self, name: &str, out: &mut String) {
        out.push_str("BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:");
        out.push_str(PROD_ID);
        out.push_str("\r\nCALSCALE:GREGORIAN\r\n");
        for property in [
            ICalendarProperty::Name,
            ICalendarProperty::Other("X-WR-CALNAME".to_string()),
        ] {
            out.push_str(&property.content_line(name));
        }
        let interval =
            ICalendarParameter::new(ICalendarParameterName::Value, ICalendarValueType::Duration);
        out.push_str(
            &ICalendarEntry::new(ICalendarProperty::RefreshInterval)
                .with_param(interval)
                .with_value(REFRESH_INTERVAL)
                .to_content_line(),
        );
        let _ = write!(out, "X-PUBLISHED-TTL:{REFRESH_INTERVAL}\r\n");
    }

    pub fn write_footer(&self, out: &mut String) {
        out.push_str("END:VCALENDAR\r\n");
    }

    pub fn write_event(
        &mut self,
        document_id: u32,
        data: &ArchivedCalendarEventData,
        out: &mut String,
    ) -> trc::Result<()> {
        self.body.clear();
        let event = &data.event;
        match self.disclosure(event) {
            Disclosure::Nothing => return Ok(()),
            Disclosure::Times => {
                self.zones.start_event(ZoneNaming::Anonymous);
                let series = self.series_state(event);
                if self.has_changed_tail(event, series) {
                    self.write_busy_occurrences(document_id, data, out)?;
                } else {
                    self.write_busy_times(document_id, event, series, out)?;
                }
            }
            disclosure @ (Disclosure::Title | Disclosure::Details) => {
                self.zones.start_event(ZoneNaming::Original);
                for component in event.publishable_events() {
                    self.write_details(document_id, event, component, disclosure, out)?;
                }
            }
        }
        out.push_str(&self.body);
        Ok(())
    }

    fn disclosure(&self, event: &ArchivedICalendar) -> Disclosure {
        match (EventPrivacy::of_event(event), self.view) {
            (EventPrivacy::Secret, _) => Disclosure::Nothing,
            (EventPrivacy::Private, _) | (_, PublishedView::Busy) => Disclosure::Times,
            (EventPrivacy::Public, PublishedView::Full) => match event
                .uids()
                .map(|uid| {
                    if uid.starts_with(SESSION_UID_PREFIX) {
                        Disclosure::Title
                    } else if uid.starts_with(BOOKING_UID_PREFIX) {
                        Disclosure::Times
                    } else {
                        Disclosure::Details
                    }
                })
                .min()
                .unwrap_or(Disclosure::Details)
            {
                Disclosure::Title if self.may_name_booker(event) => Disclosure::Times,
                disclosure => disclosure,
            },
        }
    }

    fn may_name_booker(&self, event: &ArchivedICalendar) -> bool {
        event.publishable_events().any(|component| {
            component
                .property(&ICalendarProperty::Description)
                .is_some()
                || component
                    .property(&ICalendarProperty::Summary)
                    .and_then(|entry| entry.values.first())
                    .and_then(|value| value.as_text())
                    .is_some_and(|title| {
                        title.contains('(') && self.names_attendee(component, title)
                    })
        })
    }

    fn names_attendee(&self, component: &ArchivedICalendarComponent, title: &str) -> bool {
        component
            .properties(&ICalendarProperty::Attendee)
            .filter(|attendee| {
                attendee
                    .parameters(&ICalendarParameterName::Cn)
                    .filter_map(|name| name.as_text())
                    .any(|name| !name.is_empty() && title.contains(&format!("({name})")))
            })
            .filter_map(|attendee| attendee.values.first())
            .filter_map(|value| value.as_text())
            .any(|address| !self.owner.contains(address))
    }

    fn series_state(&self, event: &ArchivedICalendar) -> SeriesState {
        if event.publishable_events().any(|component| {
            component.exception_id().is_none() && component.is_busy_for(&self.owner)
        }) {
            SeriesState::Busy
        } else {
            SeriesState::Free
        }
    }

    fn has_changed_tail(&self, event: &ArchivedICalendar, series: SeriesState) -> bool {
        event
            .publishable_events()
            .filter(|component| {
                component
                    .exception_id()
                    .is_some_and(PublishedEntry::is_this_and_future)
            })
            .any(|component| component.is_busy_for(&self.owner) != (series == SeriesState::Busy))
    }

    fn write_busy_occurrences(
        &mut self,
        document_id: u32,
        data: &ArchivedCalendarEventData,
        out: &mut String,
    ) -> trc::Result<()> {
        let event = &data.event;
        let busy_components = event
            .components
            .iter()
            .map(|component| {
                (component.component_type.is_event() && component.is_busy_for(&self.owner))
                    .then_some(component)
            })
            .collect::<Vec<_>>();
        let limit = TimeRange {
            start: self.history_start,
            ..Default::default()
        };
        let mut occurrences = data
            .expand(Tz::Floating, limit, OverlapRule::Jmap)
            .unwrap_or_default()
            .into_iter()
            .filter_map(|occurrence| {
                busy_components
                    .get(occurrence.comp_id as usize)
                    .copied()
                    .flatten()
                    .map(|component| (occurrence, component))
            })
            .collect::<Vec<_>>();
        occurrences
            .sort_unstable_by_key(|(occurrence, _)| (occurrence.start, Reverse(occurrence.end)));
        occurrences.dedup_by_key(|(occurrence, _)| occurrence.start);
        for (occurrence, component) in occurrences {
            self.write_busy_occurrence(document_id, event, component, &occurrence, out)?;
        }
        Ok(())
    }

    fn write_busy_occurrence(
        &mut self,
        document_id: u32,
        event: &ArchivedICalendar,
        component: &ArchivedICalendarComponent,
        occurrence: &CalendarEventExpansion,
        out: &mut String,
    ) -> trc::Result<()> {
        let has_end = occurrence.end > occurrence.start;
        let (value_type, params, start, end) = if component.is_all_day() {
            (
                ICalendarValueType::Date,
                ";VALUE=DATE",
                PartialDateTime::from_date_timestamp(occurrence.start_naive),
                PartialDateTime::from_date_timestamp(occurrence.end_naive),
            )
        } else if occurrence.start_tz.is_floating() {
            (
                ICalendarValueType::DateTime,
                "",
                PartialDateTime::from_naive_timestamp(occurrence.start_naive),
                PartialDateTime::from_naive_timestamp(occurrence.end_naive),
            )
        } else {
            (
                ICalendarValueType::DateTime,
                "",
                PartialDateTime::from_utc_timestamp(occurrence.start),
                PartialDateTime::from_utc_timestamp(occurrence.end),
            )
        };
        let _ = write!(
            self.body,
            "BEGIN:VEVENT\r\nUID:{}-{document_id}-",
            self.uid_prefix
        );
        let _ = start.format_as_ical(&mut self.body, &value_type);
        self.body.push_str("\r\n");
        self.write_stamp(event, component, out)?;
        for (name, time) in [("DTSTART", Some(start)), ("DTEND", has_end.then_some(end))] {
            let Some(time) = time else {
                continue;
            };
            let _ = write!(self.body, "{name}{params}:");
            let _ = time.format_as_ical(&mut self.body, &value_type);
            self.body.push_str("\r\n");
        }
        self.body.push_str(&self.busy_summary);
        self.body.push_str("END:VEVENT\r\n");
        Ok(())
    }

    fn write_details(
        &mut self,
        document_id: u32,
        event: &ArchivedICalendar,
        component: &ArchivedICalendarComponent,
        disclosure: Disclosure,
        out: &mut String,
    ) -> trc::Result<()> {
        let is_declined = component.is_declined_by(&self.owner);
        self.body.push_str("BEGIN:VEVENT\r\n");
        if component.uid().is_none() {
            self.write_uid(document_id, None);
        }
        self.write_stamp(event, component, out)?;
        for entry in component.entries.iter() {
            if entry.name.is_time() || matches!(entry.name, ArchivedICalendarProperty::RecurrenceId)
            {
                self.write_time(event, entry, TimeUse::Original, out)?;
            } else if entry.name.is_disclosed(disclosure)
                && !(is_declined && matches!(entry.name, ArchivedICalendarProperty::Transp))
            {
                self.write_detail(entry)?;
            }
        }
        if is_declined {
            self.body.push_str("TRANSP:TRANSPARENT\r\n");
        }
        self.body.push_str("END:VEVENT\r\n");
        Ok(())
    }

    fn write_busy_times(
        &mut self,
        document_id: u32,
        event: &ArchivedICalendar,
        series: SeriesState,
        out: &mut String,
    ) -> trc::Result<()> {
        let mut series_block = BusyBlock::Series;
        for component in event.publishable_events() {
            if !component.is_busy_for(&self.owner) {
                continue;
            }
            let block = match component.exception_id() {
                None => mem::replace(&mut series_block, BusyBlock::DuplicateSeries),
                Some(id) if series == SeriesState::Busy => BusyBlock::Occurrence(id),
                Some(id) => BusyBlock::Standalone(id),
            };
            self.write_busy_block(document_id, event, component, block, out)?;
        }
        Ok(())
    }

    fn write_busy_block(
        &mut self,
        document_id: u32,
        event: &ArchivedICalendar,
        component: &ArchivedICalendarComponent,
        block: BusyBlock<'_>,
        out: &mut String,
    ) -> trc::Result<()> {
        self.body.push_str("BEGIN:VEVENT\r\n");
        self.write_uid(
            document_id,
            match block {
                BusyBlock::Standalone(id) => Some(id),
                BusyBlock::Series | BusyBlock::DuplicateSeries | BusyBlock::Occurrence(_) => None,
            },
        );
        self.write_stamp(event, component, out)?;
        for entry in component.entries.iter() {
            if entry.name.is_time() {
                self.write_time(event, entry, TimeUse::Original, out)?;
            }
        }
        match block {
            BusyBlock::Series => {
                for component in event.publishable_events() {
                    if let Some(id) = component.exception_id()
                        && !component.is_busy_for(&self.owner)
                    {
                        self.write_time(event, id, TimeUse::ExceptionDate, out)?;
                    }
                }
            }
            BusyBlock::Occurrence(id) => {
                self.write_time(event, id, TimeUse::Original, out)?;
            }
            BusyBlock::DuplicateSeries | BusyBlock::Standalone(_) => {}
        }
        self.body.push_str(&self.busy_summary);
        self.body.push_str("END:VEVENT\r\n");
        Ok(())
    }

    fn write_uid(&mut self, document_id: u32, occurrence: Option<&ArchivedICalendarEntry>) {
        let _ = write!(self.body, "UID:{}-{document_id}", self.uid_prefix);
        if let Some(start) = occurrence
            .and_then(|id| id.values.first())
            .and_then(|value| value.as_partial_date_time())
        {
            self.body.push('-');
            let _ = start.format_as_ical(&mut self.body, &ArchivedICalendarValueType::DateTime);
        }
        self.body.push_str("\r\n");
    }

    fn write_stamp(
        &mut self,
        event: &ArchivedICalendar,
        component: &ArchivedICalendarComponent,
        out: &mut String,
    ) -> trc::Result<()> {
        let stamp = match component.property(&ICalendarProperty::Dtstamp) {
            Some(entry) => self.write_time(event, entry, TimeUse::Original, out)?,
            None => Written::No,
        };
        if stamp == Written::No {
            self.body.push_str(&self.default_stamp);
        }
        Ok(())
    }

    fn write_time(
        &mut self,
        event: &ArchivedICalendar,
        entry: &ArchivedICalendarEntry,
        time_use: TimeUse,
        out: &mut String,
    ) -> trc::Result<Written> {
        let zone = match entry.tz_id() {
            Some(tz_id) => self.zones.resolve(event, tz_id, out)?,
            None => ZoneName::Original,
        };
        entry.write_times(zone, time_use, &mut self.body)
    }

    fn write_detail(&mut self, entry: &ArchivedICalendarEntry) -> trc::Result<()> {
        if entry
            .params
            .iter()
            .all(|param| DETAIL_PARAMS.iter().any(|name| param.name == *name))
        {
            let _ = entry.write_to(&mut self.body);
            return Ok(());
        }
        let mut entry = rkyv_deserialize::<_, ICalendarEntry>(entry).caused_by(trc::location!())?;
        entry
            .params
            .retain(|param| DETAIL_PARAMS.contains(&param.name));
        let _ = entry.write_to(&mut self.body);
        Ok(())
    }
}

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../../stalwart-tests/unit/groupware/src/calendar/publish/tests.rs"]
mod tests;
