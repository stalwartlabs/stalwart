/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{
    calendar::expand::SECONDS_PER_DAY,
    scheduling::{
        ItipDateTime, ItipEntryValue, ItipError, ItipMessage, ItipSnapshot, ItipSnapshots,
        ItipSummary,
        itip::{ItipExport, ItipExportAs, ItipExportComponent},
    },
};
use calcard::{
    common::{PartialDateTime, timezone::Tz},
    icalendar::{
        ICalendar, ICalendarComponent, ICalendarComponentType, ICalendarEntry, ICalendarMethod,
        ICalendarParameter, ICalendarParticipationStatus, ICalendarProperty, ICalendarValue,
        ICalendarValueType,
    },
};
use jiff::{Timestamp, ToSpan, civil::Date};
use std::{borrow::Cow, mem};

const DISALLOW_COUNTER: &str = "X-MICROSOFT-DISALLOW-COUNTER";
const ORIGINAL_START: &str = "X-MS-OLK-ORIGINALSTART";
const ORIGINAL_END: &str = "X-MS-OLK-ORIGINALEND";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TimeProposal {
    pub start: Timestamp,
    pub end: Timestamp,
    pub zone: Tz,
}

impl TimeProposal {
    pub fn counter(
        &self,
        ical: &ICalendar,
        addresses: &[String],
        component_id: u16,
    ) -> Result<ItipMessage<ICalendar>, ItipError> {
        if self.end <= self.start {
            return Err(ItipError::InvalidProposal);
        }
        let itip = ItipSnapshots::new(ical, addresses)?;
        if itip.organizer.email.is_local {
            return Err(ItipError::OrganizerIsLocalAddress);
        }
        let snapshot = itip
            .components
            .values()
            .find(|snapshot| snapshot.comp_id == component_id)
            .ok_or(ItipError::CannotModifyInstance)?;
        if snapshot.comp.component_type != ICalendarComponentType::VEvent {
            return Err(ItipError::InvalidComponentType);
        }
        if snapshot.disallows_counter()
            || itip
                .main_instance()
                .is_some_and(ItipSnapshot::disallows_counter)
        {
            return Err(ItipError::CounterNotAllowed);
        }
        let from = snapshot
            .local_attendee()
            .ok_or(ItipError::NotOrganizerNorAttendee)?
            .email
            .email
            .clone();

        let series_length = itip.main_instance().and_then(|main| main.length());
        let mut component = snapshot.comp.export_itip(
            itip.uid,
            &PartialDateTime::now(),
            snapshot.sequence.unwrap_or_default(),
            ItipExportAs::Organizer(&ICalendarParticipationStatus::NeedsAction),
            series_length.as_ref(),
        );
        let form = TimeForm::of(&component, ical, self.zone);
        let mut original_start = None;
        let mut original_end = None;
        for entry in mem::take(&mut component.entries) {
            match entry.name {
                ICalendarProperty::Dtstart => {
                    original_start = Some(entry.into_original_time(ORIGINAL_START));
                }
                ICalendarProperty::Dtend => {
                    original_end = Some(entry.into_original_time(ORIGINAL_END));
                }
                ICalendarProperty::Duration => {}
                ICalendarProperty::Other(ref name)
                    if name.eq_ignore_ascii_case(ORIGINAL_START)
                        || name.eq_ignore_ascii_case(ORIGINAL_END) => {}
                _ => component.entries.push(entry),
            }
        }
        if original_end.is_none() {
            original_end = snapshot
                .derived_end(ical)
                .map(|entry| entry.into_original_time(ORIGINAL_END));
        }
        component
            .entries
            .extend(original_start.into_iter().chain(original_end));
        component.entries.extend(match form {
            TimeForm::Date(tz) => {
                let start = TimeForm::local_date(self.start, tz);
                let end = TimeForm::local_date(self.end, tz)
                    .max(start.checked_add(1.day()).unwrap_or(start));
                [
                    TimeForm::date_entry(ICalendarProperty::Dtstart, start),
                    TimeForm::date_entry(ICalendarProperty::Dtend, end),
                ]
            }
            form => [
                form.entry(ICalendarProperty::Dtstart, self.start),
                form.entry(ICalendarProperty::Dtend, self.end),
            ],
        });

        let mut envelope = ICalendarComponent::itip_envelope(ICalendarMethod::Counter);
        envelope.component_ids.push(1);
        let mut message = ICalendar {
            components: vec![envelope, component],
        };
        message.add_itip_timezones(ical);

        let current = ItipSnapshots::new(&message, addresses)?
            .main_instance_or_default()
            .build_summary(Some(&itip.organizer), &[]);
        let previous = snapshot.build_summary(Some(&itip.organizer), &current);

        Ok(ItipMessage {
            from,
            from_organizer: false,
            to: vec![itip.organizer.email.email.clone()],
            summary: ItipSummary::Update {
                method: ICalendarMethod::Counter,
                current,
                previous,
            },
            message,
        })
    }
}

enum TimeForm<'x> {
    Date(Tz),
    Utc,
    Local { tz_id: Option<Cow<'x, str>>, tz: Tz },
}

trait OriginalTime {
    fn into_original_time(self, name: &'static str) -> Self;
}

impl<'x> TimeForm<'x> {
    fn of(component: &ICalendarComponent, ical: &ICalendar, zone: Tz) -> Self {
        let Some(entry) = component.property(&ICalendarProperty::Dtstart) else {
            return TimeForm::Utc;
        };
        let Some(start) = entry
            .values
            .first()
            .and_then(ICalendarValue::as_partial_date_time)
        else {
            return TimeForm::Utc;
        };
        if !start.has_time() {
            TimeForm::Date(zone)
        } else if !component.has_property(&ICalendarProperty::Rrule) {
            TimeForm::Utc
        } else if let Some(tz_id) = entry.tz_id() {
            TimeForm::Local {
                tz: ical.build_tz_resolver().resolve_or_default(Some(tz_id)),
                tz_id: Some(Cow::Owned(tz_id.to_string())),
            }
        } else if start.tz_hour.is_some() {
            TimeForm::Utc
        } else {
            TimeForm::Local {
                tz_id: None,
                tz: zone,
            }
        }
    }

    fn of_start(start: &ItipDateTime<'x>, ical: &ICalendar) -> Self {
        if start.date.has_time() && start.date.tz_hour.is_some() {
            return TimeForm::Utc;
        }
        let tz = ical.build_tz_resolver().resolve_or_default(start.tz_id);
        if start.date.has_time() {
            TimeForm::Local {
                tz_id: start.tz_id.map(Cow::Borrowed),
                tz,
            }
        } else {
            TimeForm::Date(tz)
        }
    }

    fn entry(&self, name: ICalendarProperty, timestamp: Timestamp) -> ICalendarEntry {
        match self {
            TimeForm::Date(tz) => Self::date_entry(name, Self::local_date(timestamp, *tz)),
            TimeForm::Utc => ICalendarEntry {
                name,
                params: vec![],
                values: [ICalendarValue::PartialDateTime(
                    PartialDateTime::from_utc_timestamp(timestamp.as_second()),
                )]
                .into(),
            },
            TimeForm::Local { tz_id, tz } => {
                let local = tz.from_timestamp(timestamp).naive_local();
                ICalendarEntry {
                    name,
                    params: tz_id
                        .as_deref()
                        .map(|tz_id| ICalendarParameter::tzid(tz_id.to_string()))
                        .into_iter()
                        .collect(),
                    values: [ICalendarValue::PartialDateTime(PartialDateTime {
                        year: u16::try_from(local.year()).ok(),
                        month: u8::try_from(local.month()).ok(),
                        day: u8::try_from(local.day()).ok(),
                        hour: u8::try_from(local.hour()).ok(),
                        minute: u8::try_from(local.minute()).ok(),
                        second: u8::try_from(local.second()).ok(),
                        ..Default::default()
                    })]
                    .into(),
                }
            }
        }
    }

    fn date_entry(name: ICalendarProperty, date: Date) -> ICalendarEntry {
        ICalendarEntry {
            name,
            params: vec![ICalendarParameter::value(ICalendarValueType::Date)],
            values: [ICalendarValue::PartialDateTime(PartialDateTime {
                year: u16::try_from(date.year()).ok(),
                month: u8::try_from(date.month()).ok(),
                day: u8::try_from(date.day()).ok(),
                ..Default::default()
            })]
            .into(),
        }
    }

    fn local_date(timestamp: Timestamp, tz: Tz) -> Date {
        tz.from_timestamp(timestamp).naive_local().date()
    }
}

impl ItipSnapshot<'_> {
    fn derived_end(&self, ical: &ICalendar) -> Option<ICalendarEntry> {
        let start = self
            .entries
            .iter()
            .find_map(|entry| match (entry.name, &entry.value) {
                (ICalendarProperty::Dtstart, ItipEntryValue::DateTime(start)) => Some(start),
                _ => None,
            })?;
        let default_length = if start.date.has_time() {
            0
        } else {
            SECONDS_PER_DAY
        };
        let length = self
            .length()
            .map_or(default_length, |length| length.as_seconds());
        let end = Timestamp::from_second(start.timestamp.checked_add(length)?).ok()?;
        Some(TimeForm::of_start(start, ical).entry(ICalendarProperty::Dtend, end))
    }

    fn disallows_counter(&self) -> bool {
        self.comp.entries.iter().any(|entry| {
            entry.name.as_str().eq_ignore_ascii_case(DISALLOW_COUNTER)
                && entry
                    .values
                    .first()
                    .and_then(ICalendarValue::as_text)
                    .is_some_and(|value| value.trim().eq_ignore_ascii_case("TRUE"))
        })
    }
}

impl OriginalTime for ICalendarEntry {
    fn into_original_time(mut self, name: &'static str) -> Self {
        self.name = ICalendarProperty::Other(name.into());
        for value in &mut self.values {
            if let ICalendarValue::PartialDateTime(date) = value {
                let form = if date.has_time() {
                    ICalendarValueType::DateTime
                } else {
                    ICalendarValueType::Date
                };
                let mut text = String::with_capacity(16);
                if date.format_as_ical(&mut text, &form).is_ok() {
                    *value = ICalendarValue::Text(text);
                }
            }
        }
        self
    }
}

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../../stalwart-tests/unit/groupware/src/scheduling/counter/tests.rs"]
mod tests;
