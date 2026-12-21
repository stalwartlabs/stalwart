/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::scheduling::{
    ItipEntryValue, ItipError, ItipMessage, ItipSnapshot, ItipSummary,
    itip::{ItipExportAs, itip_add_tz, itip_build_envelope, itip_export_component},
    snapshot::itip_snapshot,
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
use std::mem;

const DISALLOW_COUNTER: &str = "X-MICROSOFT-DISALLOW-COUNTER";
const ORIGINAL_START: &str = "X-MS-OLK-ORIGINALSTART";
const ORIGINAL_END: &str = "X-MS-OLK-ORIGINALEND";
const SECONDS_PER_DAY: i64 = 86_400;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TimeProposal {
    pub start: Timestamp,
    pub end: Timestamp,
    pub zone: Tz,
}

pub fn itip_counter(
    ical: &ICalendar,
    account_addresses: &[String],
    component_id: u16,
    proposal: &TimeProposal,
) -> Result<ItipMessage<ICalendar>, ItipError> {
    if proposal.end <= proposal.start {
        return Err(ItipError::InvalidProposal);
    }
    let itip = itip_snapshot(ical, account_addresses, false)?;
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
    if disallows_counter(snapshot.comp)
        || itip
            .main_instance()
            .is_some_and(|main| disallows_counter(main.comp))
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
    let mut component = itip_export_component(
        snapshot.comp,
        itip.uid,
        &PartialDateTime::now(),
        snapshot.sequence.unwrap_or_default(),
        ItipExportAs::Organizer(&ICalendarParticipationStatus::NeedsAction),
        series_length.as_ref(),
    );
    let form = StartForm::of(&component, ical, proposal.zone);
    let mut original_start = None;
    let mut original_end = None;
    for mut entry in mem::take(&mut component.entries) {
        match entry.name {
            ICalendarProperty::Dtstart => {
                entry.name = ICalendarProperty::Other(ORIGINAL_START.into());
                original_start = Some(entry);
            }
            ICalendarProperty::Dtend => {
                entry.name = ICalendarProperty::Other(ORIGINAL_END.into());
                original_end = Some(entry);
            }
            ICalendarProperty::Duration => {}
            ICalendarProperty::Other(ref name)
                if name.eq_ignore_ascii_case(ORIGINAL_START)
                    || name.eq_ignore_ascii_case(ORIGINAL_END) => {}
            _ => component.entries.push(entry),
        }
    }
    if original_end.is_none() {
        original_end = derived_end(snapshot, ical);
    }
    component.entries.extend(
        original_start
            .into_iter()
            .chain(original_end)
            .map(original_time_text),
    );
    match form {
        StartForm::Date => {
            let start = local_date(proposal.start, proposal.zone);
            let end = local_date(proposal.end, proposal.zone)
                .max(start.checked_add(1.day()).unwrap_or(start));
            component
                .entries
                .push(date_entry(ICalendarProperty::Dtstart, start));
            component
                .entries
                .push(date_entry(ICalendarProperty::Dtend, end));
        }
        StartForm::Utc => {
            component.add_property(
                ICalendarProperty::Dtstart,
                PartialDateTime::from_utc_timestamp(proposal.start.as_second()),
            );
            component.add_property(
                ICalendarProperty::Dtend,
                PartialDateTime::from_utc_timestamp(proposal.end.as_second()),
            );
        }
        StartForm::Local { tz_id, tz } => {
            for (name, timestamp) in [
                (ICalendarProperty::Dtstart, proposal.start),
                (ICalendarProperty::Dtend, proposal.end),
            ] {
                component
                    .entries
                    .push(local_entry(name, timestamp, tz, tz_id.as_deref()));
            }
        }
    }

    let mut envelope = itip_build_envelope(ICalendarMethod::Counter);
    envelope.component_ids.push(1);
    let mut message = ICalendar {
        components: vec![envelope, component],
    };
    itip_add_tz(&mut message, ical);

    let current = itip_snapshot(&message, account_addresses, false)?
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

enum StartForm {
    Date,
    Utc,
    Local { tz_id: Option<String>, tz: Tz },
}

impl StartForm {
    fn of(component: &ICalendarComponent, ical: &ICalendar, zone: Tz) -> Self {
        let Some(entry) = component.property(&ICalendarProperty::Dtstart) else {
            return StartForm::Utc;
        };
        let Some(start) = entry
            .values
            .first()
            .and_then(ICalendarValue::as_partial_date_time)
        else {
            return StartForm::Utc;
        };
        if !start.has_time() {
            StartForm::Date
        } else if !component.has_property(&ICalendarProperty::Rrule) {
            StartForm::Utc
        } else if let Some(tz_id) = entry.tz_id() {
            StartForm::Local {
                tz: ical.build_tz_resolver().resolve_or_default(Some(tz_id)),
                tz_id: Some(tz_id.to_string()),
            }
        } else if start.tz_hour.is_some() {
            StartForm::Utc
        } else {
            StartForm::Local {
                tz_id: None,
                tz: zone,
            }
        }
    }
}

fn derived_end(snapshot: &ItipSnapshot<'_>, ical: &ICalendar) -> Option<ICalendarEntry> {
    let start = snapshot
        .entries
        .iter()
        .find_map(|entry| match (entry.name, &entry.value) {
            (ICalendarProperty::Dtstart, ItipEntryValue::DateTime(start)) => Some(start),
            _ => None,
        })?;
    let has_time = start.date.has_time();
    let length = snapshot
        .length()
        .map_or(if has_time { 0 } else { SECONDS_PER_DAY }, |length| {
            length.as_seconds()
        });
    let end = Timestamp::from_second(start.timestamp.checked_add(length)?).ok()?;
    let name = ICalendarProperty::Other(ORIGINAL_END.into());
    let tz = ical.build_tz_resolver().resolve_or_default(start.tz_id);
    Some(if !has_time {
        date_entry(name, local_date(end, tz))
    } else if start.date.tz_hour.is_some() {
        ICalendarEntry {
            name,
            params: vec![],
            values: [ICalendarValue::PartialDateTime(
                PartialDateTime::from_utc_timestamp(end.as_second()),
            )]
            .into(),
        }
    } else {
        local_entry(name, end, tz, start.tz_id)
    })
}

fn original_time_text(mut entry: ICalendarEntry) -> ICalendarEntry {
    for value in &mut entry.values {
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
    entry
}

fn disallows_counter(component: &ICalendarComponent) -> bool {
    component.entries.iter().any(|entry| {
        entry.name.as_str().eq_ignore_ascii_case(DISALLOW_COUNTER)
            && entry
                .values
                .first()
                .and_then(ICalendarValue::as_text)
                .is_some_and(|value| value.trim().eq_ignore_ascii_case("TRUE"))
    })
}

fn local_date(timestamp: Timestamp, zone: Tz) -> Date {
    zone.from_timestamp(timestamp).naive_local().date()
}

fn local_entry(
    name: ICalendarProperty,
    timestamp: Timestamp,
    tz: Tz,
    tz_id: Option<&str>,
) -> ICalendarEntry {
    let local = tz.from_timestamp(timestamp).naive_local();
    ICalendarEntry {
        name,
        params: tz_id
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

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../../stalwart-tests/unit/groupware/src/scheduling/counter/tests.rs"]
mod tests;
