/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

use std::{borrow::Cow, str::FromStr};

use calcard::{
    common::{PartialDateTime, timezone::Tz},
    icalendar::{
        ICalendar, ICalendarComponent, ICalendarComponentType, ICalendarEntry, ICalendarMethod,
        ICalendarParameter, ICalendarParameterName, ICalendarParameterValue,
        ICalendarParticipationStatus, ICalendarProperty, ICalendarStatus, ICalendarValue,
        ICalendarValueType,
    },
};
use jiff::{Timestamp, civil::Date, tz::TimeZone};
use smallvec::SmallVec;

use super::{
    RecurrenceId,
    attendees::{set_attendees, set_reply},
    patch::{self, ReminderMode, TimeTarget, clear_draft, remove_components, target, timestamp},
    props::{
        CLEAN_GLOBAL_OBJECT_ID, EXCEPTION_REPLACE, GLOBAL_OBJECT_ID, INTENDED_BUSY_STATUS,
        INTENDED_STATUS_NAME, RESPONSE_STATUS, START_WHOLE, track_status,
    },
    series::{Series, TimeForm, time_form},
};
use crate::{
    convert::{
        ConvertError,
        blob::GlobalObjectId,
        context::AddressResolver,
        model::{MessageContent, PropBag},
    },
    mapi::prop::OwnedPropValue,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MeetingMessage {
    Request,
    Cancel,
    Accepted,
    Tentative,
    Declined,
}

impl MeetingMessage {
    pub fn of_class(class: &str) -> Option<Self> {
        hashify::map_ignore_case!(class.trim().as_bytes(), MeetingMessage,
            "IPM.Schedule.Meeting.Request" => MeetingMessage::Request,
            "IPM.Schedule.Meeting.Canceled" => MeetingMessage::Cancel,
            "IPM.Schedule.Meeting.Resp.Pos" => MeetingMessage::Accepted,
            "IPM.Schedule.Meeting.Resp.Tent" => MeetingMessage::Tentative,
            "IPM.Schedule.Meeting.Resp.Neg" => MeetingMessage::Declined,
        )
        .copied()
    }

    pub fn method(self) -> ICalendarMethod {
        match self {
            MeetingMessage::Request => ICalendarMethod::Request,
            MeetingMessage::Cancel => ICalendarMethod::Cancel,
            MeetingMessage::Accepted | MeetingMessage::Tentative | MeetingMessage::Declined => {
                ICalendarMethod::Reply
            }
        }
    }

    fn partstat(self) -> Option<ICalendarParticipationStatus> {
        match self {
            MeetingMessage::Accepted => Some(ICalendarParticipationStatus::Accepted),
            MeetingMessage::Tentative => Some(ICalendarParticipationStatus::Tentative),
            MeetingMessage::Declined => Some(ICalendarParticipationStatus::Declined),
            MeetingMessage::Request | MeetingMessage::Cancel => None,
        }
    }
}

pub(super) fn message_uid(props: &PropBag) -> Option<Cow<'_, str>> {
    [GLOBAL_OBJECT_ID, CLEAN_GLOBAL_OBJECT_ID]
        .into_iter()
        .find_map(|lid| match props.get_any(lid.prop()) {
            Some(OwnedPropValue::Binary(goid)) => GlobalObjectId::uid_of(goid),
            _ => None,
        })
}

pub(super) fn response_status(props: &PropBag) -> Option<ICalendarParticipationStatus> {
    match props.get_any(RESPONSE_STATUS.prop())? {
        OwnedPropValue::I32(track_status::TENTATIVE) => {
            Some(ICalendarParticipationStatus::Tentative)
        }
        OwnedPropValue::I32(track_status::ACCEPTED) => Some(ICalendarParticipationStatus::Accepted),
        OwnedPropValue::I32(track_status::DECLINED) => Some(ICalendarParticipationStatus::Declined),
        OwnedPropValue::I32(track_status::NOT_RESPONDED) => {
            Some(ICalendarParticipationStatus::NeedsAction)
        }
        _ => None,
    }
}

fn goid_date(props: &PropBag) -> Option<(u16, u8, u8)> {
    let Some(OwnedPropValue::Binary(goid)) = props.get_any(GLOBAL_OBJECT_ID.prop()) else {
        return None;
    };
    GlobalObjectId::decode(goid).and_then(|goid| goid.instance_date)
}

fn civil_date((year, month, day): (u16, u8, u8)) -> Option<Date> {
    Date::new(
        i16::try_from(year).ok()?,
        i8::try_from(month).ok()?,
        i8::try_from(day).ok()?,
    )
    .ok()
}

pub(super) fn instance_start(props: &PropBag) -> Result<Option<Timestamp>, ConvertError> {
    let Some(date) = goid_date(props) else {
        return Ok(None);
    };
    if let Some(OwnedPropValue::Time(replace)) = props.get_any(EXCEPTION_REPLACE.prop()) {
        return Ok(Some(timestamp(*replace)));
    }
    let Some(OwnedPropValue::Time(start)) = props.get_any(START_WHOLE.prop()) else {
        return Err(ConvertError::Unsupported);
    };
    let time = timestamp(*start).to_zoned_datetime(TimeZone::UTC).time();
    civil_date(date)
        .and_then(|date| date.to_datetime(time).to_zoned_datetime(TimeZone::UTC).ok())
        .map(|zoned| Some(zoned.timestamp()))
        .ok_or(ConvertError::Unsupported)
}

pub(super) fn names_occurrence(props: &PropBag) -> bool {
    goid_date(props).is_some()
}

pub(super) fn unresolved_instance_date(props: &PropBag) -> Option<Date> {
    let date = goid_date(props)?;
    match props.get_any(EXCEPTION_REPLACE.prop()) {
        Some(OwnedPropValue::Time(_)) => None,
        _ => civil_date(date),
    }
}

fn series_recurrence_id(
    ical: &mut ICalendar,
    stored: &ICalendar,
    props: &PropBag,
    start: Timestamp,
) -> Option<ICalendarEntry> {
    let series = Series::new(stored)?;
    let id = RecurrenceId(start);
    let source = match series.master {
        Some(master) => series
            .component(master)?
            .property(&ICalendarProperty::Dtstart),
        None => series
            .component(series.find_override(id)?)?
            .property(&ICalendarProperty::RecurrenceId),
    }?;
    let stored_id = || {
        (series.find_override(id).is_some() || series.excluded(id) || series.is_instance(id))
            .then_some(id)
    };
    let (param, value) = match time_form(source)? {
        TimeForm::Date => {
            let RecurrenceId(start) = goid_date(props)
                .and_then(civil_date)
                .and_then(|date| series.occurrence_on(date))
                .or_else(stored_id)?;
            (
                Some(ICalendarParameter {
                    name: ICalendarParameterName::Value,
                    value: ICalendarParameterValue::Value(ICalendarValueType::Date),
                }),
                PartialDateTime::from_date_timestamp(start.as_second()),
            )
        }
        TimeForm::Floating => {
            stored_id()?;
            (
                None,
                PartialDateTime::from_naive_timestamp(start.as_second()),
            )
        }
        TimeForm::Utc => (None, PartialDateTime::from_utc_timestamp(start.as_second())),
        TimeForm::Zoned => {
            let zone = series.entry_zone(source);
            if zone.is_floating() {
                return None;
            }
            let local = zone.from_timestamp(start);
            let reads_back = zone
                .from_local(local.naive_local())
                .is_some_and(|read| read.to_timestamp() == start);
            if !reads_back && stored_id().is_some() {
                return None;
            }
            let tz_id = source.tz_id()?;
            match Tz::from_str(tz_id) {
                Ok(known) if known == zone => {}
                Ok(_) => return None,
                Err(_) => copy_timezone(ical, stored, tz_id)?,
            }
            (
                Some(ICalendarParameter {
                    name: ICalendarParameterName::Tzid,
                    value: ICalendarParameterValue::Text(tz_id.to_string()),
                }),
                PartialDateTime::from_naive_timestamp(local.naive_timestamp()),
            )
        }
    };
    Some(ICalendarEntry {
        name: ICalendarProperty::RecurrenceId,
        params: param.into_iter().collect(),
        values: SmallVec::from([ICalendarValue::PartialDateTime(value)]),
    })
}

fn copy_timezone(ical: &mut ICalendar, stored: &ICalendar, tz_id: &str) -> Option<()> {
    let definition = stored.components.iter().find(|component| {
        component.component_type == ICalendarComponentType::VTimezone
            && component
                .property(&ICalendarProperty::Tzid)
                .and_then(|entry| entry.values.first())
                .and_then(ICalendarValue::as_text)
                == Some(tz_id)
    })?;
    let observances = definition
        .component_ids
        .iter()
        .filter_map(|id| stored.component_by_id(*id))
        .filter(|component| {
            matches!(
                component.component_type,
                ICalendarComponentType::Standard | ICalendarComponentType::Daylight
            )
        });
    let index = u32::try_from(ical.components.len()).ok()?;
    let first = index.checked_add(1)?;
    let last = first.checked_add(u32::try_from(observances.clone().count()).ok()?)?;
    if first == last {
        return None;
    }
    let root = ical
        .components
        .iter_mut()
        .find(|component| component.component_type == ICalendarComponentType::VCalendar)?;
    root.component_ids.insert(0, index);
    ical.components.push(ICalendarComponent {
        component_type: ICalendarComponentType::VTimezone,
        entries: definition.entries.clone(),
        component_ids: (first..last).collect(),
    });
    ical.components
        .extend(observances.map(|component| ICalendarComponent {
            component_type: component.component_type.clone(),
            entries: component.entries.clone(),
            component_ids: Vec::new(),
        }));
    Some(())
}

fn set_recurrence_id(
    ical: &mut ICalendar,
    start: Timestamp,
    stored: Option<ICalendarEntry>,
) -> Result<(), ConvertError> {
    let series = Series::new(ical).ok_or(ConvertError::Unsupported)?;
    let index = series.main;
    let entry = stored
        .or_else(|| {
            let component = series.component(index)?;
            let all_day = series.span(component)?.all_day;
            let dtstart = component.property(&ICalendarProperty::Dtstart)?;
            Some(TimeTarget::of_start(&series, dtstart).entry(
                ICalendarProperty::RecurrenceId,
                start,
                all_day,
            ))
        })
        .ok_or(ConvertError::Unsupported)?;
    drop(series);
    let component = ical
        .components
        .get_mut(index)
        .ok_or(ConvertError::Unsupported)?;
    component.entries.retain(|entry| {
        !matches!(
            entry.name,
            ICalendarProperty::RecurrenceId
                | ICalendarProperty::Rrule
                | ICalendarProperty::Rdate
                | ICalendarProperty::Exdate
                | ICalendarProperty::Exrule
        )
    });
    component.entries.push(entry);
    Ok(())
}

pub(super) fn to_itip(
    ical: &mut ICalendar,
    message: MeetingMessage,
    content: &MessageContent,
    sender: &str,
    resolver: &dyn AddressResolver,
    occurrence: Option<RecurrenceId>,
    stored: Option<&ICalendar>,
) -> Result<(), ConvertError> {
    let instance = match occurrence {
        Some(RecurrenceId(start)) => Some(start),
        None => instance_start(&content.props)?,
    };
    if let Some(start) = instance {
        set_recurrence_id(ical, start, None)?;
    }
    patch::event(ical, None, &content.props, ReminderMode::Untracked)?;
    if message != MeetingMessage::Request {
        let alarms: Vec<usize> = ical
            .components
            .iter()
            .enumerate()
            .filter(|(_, component)| component.component_type == ICalendarComponentType::VAlarm)
            .map(|(index, _)| index)
            .collect();
        remove_components(ical, &alarms);
    }
    if let Some(start) = instance {
        let entry =
            stored.and_then(|stored| series_recurrence_id(ical, stored, &content.props, start));
        set_recurrence_id(ical, start, entry)?;
    }
    if message == MeetingMessage::Request
        && let Some(OwnedPropValue::I32(status)) =
            content.props.get_any(INTENDED_BUSY_STATUS.prop())
    {
        let index = target(ical, None)?;
        let component = ical
            .components
            .get_mut(index)
            .ok_or(ConvertError::Unsupported)?;
        patch::set_status_name(component, INTENDED_STATUS_NAME, *status);
    }
    match message.partstat() {
        Some(partstat) => set_reply(ical, &content.recipients, sender, partstat, resolver)?,
        None => set_attendees(ical, content, sender, resolver)?,
    }
    clear_draft(ical);
    if message == MeetingMessage::Cancel {
        let index = target(ical, None)?;
        let component = ical
            .components
            .get_mut(index)
            .ok_or(ConvertError::Unsupported)?;
        component
            .entries
            .retain(|entry| entry.name != ICalendarProperty::Status);
        component.entries.push(ICalendarEntry {
            name: ICalendarProperty::Status,
            params: Vec::new(),
            values: SmallVec::from([ICalendarValue::Status(ICalendarStatus::Cancelled)]),
        });
    }
    let calendar = ical
        .components
        .iter_mut()
        .find(|component| component.component_type == ICalendarComponentType::VCalendar)
        .ok_or(ConvertError::Unsupported)?;
    calendar
        .entries
        .retain(|entry| entry.name != ICalendarProperty::Method);
    calendar.entries.push(ICalendarEntry {
        name: ICalendarProperty::Method,
        params: Vec::new(),
        values: SmallVec::from([ICalendarValue::Method(message.method())]),
    });
    ical.add_missing_timezones();
    Ok(())
}
