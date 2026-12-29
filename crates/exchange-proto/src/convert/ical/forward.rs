/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

use calcard::icalendar::{
    ICalendar, ICalendarComponent, ICalendarComponentType, ICalendarEntry, ICalendarMethod,
    ICalendarParameter, ICalendarParameterName, ICalendarParameterValue, ICalendarProperty,
    ICalendarValue, ICalendarValueType, Uri,
};
use smallvec::SmallVec;
use std::borrow::Cow;

use super::{
    RecurrenceId, keep_event, override_ical, patch::target, props::BUSY_STATUS_NAME,
    series::Series, series_occurrence,
};

const PARTICIPATION_COMMENT: &str = "participationComment";
const PARTICIPANTS: &str = "participants";
const JSON_PARTICIPANTS: &str = "\"participants";
const LINKS: &str = "links";
const DATA_SCHEME: &str = "data:";
const JSON_DATA_URI: &[u8] = b"\"data:";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ForwardError {
    NoEvent,
    NoInstance,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Organizer<'c> {
    pub address: &'c str,
    pub name: Option<&'c str>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EventText<'c> {
    pub summary: Option<&'c str>,
    pub description: Option<&'c str>,
    pub organizer: Option<Organizer<'c>>,
}

impl Organizer<'_> {
    fn entry(self) -> ICalendarEntry {
        ICalendarEntry {
            name: ICalendarProperty::Organizer,
            params: self
                .name
                .map(|name| vec![ICalendarParameter::cn(name.to_string())])
                .unwrap_or_default(),
            values: SmallVec::from([ICalendarValue::Text(format!("mailto:{}", self.address))]),
        }
    }
}

pub fn forwarded_event(
    ical: &ICalendar,
    instance: Option<RecurrenceId>,
) -> Result<Cow<'_, ICalendar>, ForwardError> {
    let series = Series::new(ical).ok_or(ForwardError::NoEvent)?;
    let Some(instance) = instance.map(|id| series_occurrence(&series, id)) else {
        return Ok(Cow::Borrowed(ical));
    };
    if let Some(keep) = series.find_override(instance) {
        return override_ical(ical, keep)
            .map(Cow::Owned)
            .ok_or(ForwardError::NoEvent);
    }
    if !series
        .master
        .and_then(|master| series.component(master))
        .is_some_and(ICalendarComponent::is_recurrent)
        || !series.is_instance(instance)
    {
        return Err(ForwardError::NoInstance);
    }
    let mut expanded = ical.clone();
    let keep = target(&mut expanded, Some(instance)).map_err(|_| ForwardError::NoInstance)?;
    if keep_event(&mut expanded, keep) {
        Ok(Cow::Owned(expanded))
    } else {
        Err(ForwardError::NoEvent)
    }
}

pub fn event_text(ical: &ICalendar) -> Option<EventText<'_>> {
    let series = Series::new(ical)?;
    let event = series.component(series.main)?;
    let text = |property: ICalendarProperty| {
        event
            .property(&property)
            .and_then(|entry| entry.values.first())
            .and_then(ICalendarValue::as_text)
    };
    Some(EventText {
        summary: text(ICalendarProperty::Summary),
        description: text(ICalendarProperty::Description),
        organizer: event
            .property(&ICalendarProperty::Organizer)
            .and_then(|entry| {
                Some(Organizer {
                    address: entry.calendar_address()?,
                    name: entry
                        .parameter(&ICalendarParameterName::Cn)
                        .and_then(ICalendarParameterValue::as_text),
                })
            }),
    })
}

#[must_use]
pub fn request(ical: &mut ICalendar, fallback: Option<Organizer<'_>>) -> bool {
    if !remove_components(ical, &[ICalendarComponentType::VAlarm]) {
        return false;
    }
    for component in &mut ical.components {
        component.entries.retain(|entry| {
            !matches!(
                entry.name,
                ICalendarProperty::Method | ICalendarProperty::RequestStatus
            ) && !is_personal(entry)
                && !embeds_data(entry)
        });
        for entry in &mut component.entries {
            let is_party = matches!(
                entry.name,
                ICalendarProperty::Organizer | ICalendarProperty::Attendee
            );
            entry.params.retain(|param| {
                !param_embeds_data(param) && !(is_party && is_scheduling_param(&param.name))
            });
        }
        if component.component_type == ICalendarComponentType::VCalendar {
            component.entries.push(method(ICalendarMethod::Request));
        }
    }
    fill_organizer(ical, fallback);
    ical.remove_unused_durations();
    ical.add_missing_timezones();
    true
}

#[must_use]
pub fn publish(ical: &mut ICalendar, fallback: Option<Organizer<'_>>) -> bool {
    if !remove_components(
        ical,
        &[
            ICalendarComponentType::VAlarm,
            ICalendarComponentType::Participant,
        ],
    ) {
        return false;
    }
    for component in &mut ical.components {
        component.entries.retain(|entry| {
            !matches!(
                entry.name,
                ICalendarProperty::Attendee
                    | ICalendarProperty::Method
                    | ICalendarProperty::RequestStatus
            ) && !is_personal(entry)
                && !describes_participant(entry)
        });
        for entry in &mut component.entries {
            if entry.name == ICalendarProperty::Organizer {
                entry
                    .params
                    .retain(|param| !is_scheduling_param(&param.name));
            }
        }
        if component.component_type == ICalendarComponentType::VCalendar {
            component.entries.push(method(ICalendarMethod::Publish));
        }
    }
    fill_organizer(ical, fallback);
    ical.remove_unused_durations();
    true
}

fn remove_components(ical: &mut ICalendar, types: &[ICalendarComponentType]) -> bool {
    let removed = ical
        .components
        .iter()
        .enumerate()
        .filter(|(_, component)| types.contains(&component.component_type))
        .filter_map(|(index, _)| u32::try_from(index).ok())
        .collect::<Vec<_>>();
    removed.is_empty() || ical.remove_component_ids(&removed)
}

fn fill_organizer(ical: &mut ICalendar, fallback: Option<Organizer<'_>>) {
    let lacks_organizer = |component: &ICalendarComponent| {
        component.component_type == ICalendarComponentType::VEvent
            && !component.has_property(&ICalendarProperty::Organizer)
    };
    if !ical.components.iter().any(lacks_organizer) {
        return;
    }
    let Some(organizer) = fallback.map(Organizer::entry).or_else(|| {
        ical.components
            .iter()
            .find_map(|component| component.property(&ICalendarProperty::Organizer))
            .cloned()
    }) else {
        return;
    };
    for component in ical
        .components
        .iter_mut()
        .filter(|component| lacks_organizer(component))
    {
        component.entries.push(organizer.clone());
    }
}

fn is_personal(entry: &ICalendarEntry) -> bool {
    match &entry.name {
        ICalendarProperty::Comment | ICalendarProperty::Categories | ICalendarProperty::Color => {
            true
        }
        ICalendarProperty::Other(name) => name.eq_ignore_ascii_case(BUSY_STATUS_NAME),
        ICalendarProperty::Jsprop => json_pointer(entry).is_some_and(|pointer| {
            pointer.rsplit('/').next() == Some(PARTICIPATION_COMMENT)
                || pointer.split('/').next().is_some_and(|property| {
                    hashify::set!(
                        property.as_bytes(),
                        "alerts",
                        "color",
                        "freeBusyStatus",
                        "keywords",
                        "useDefaultAlerts"
                    )
                })
        }),
        _ => false,
    }
}

fn describes_participant(entry: &ICalendarEntry) -> bool {
    entry.name == ICalendarProperty::Jsprop
        && (json_pointer(entry).is_some_and(|pointer| {
            pointer
                .split('/')
                .any(|segment| segment.starts_with(PARTICIPANTS))
        }) || entry.values.iter().any(
            |value| matches!(value, ICalendarValue::Text(text) if text.contains(JSON_PARTICIPANTS)),
        ))
}

fn json_pointer(entry: &ICalendarEntry) -> Option<&str> {
    entry
        .parameter(&ICalendarParameterName::Jsptr)
        .and_then(ICalendarParameterValue::as_text)
        .map(|pointer| pointer.strip_prefix('/').unwrap_or(pointer))
}

fn embeds_data(entry: &ICalendarEntry) -> bool {
    let text_embeds = |embeds: fn(&str) -> bool| {
        entry
            .values
            .iter()
            .any(|value| matches!(value, ICalendarValue::Text(text) if embeds(text)))
    };
    let is_location = |value: &ICalendarValue| match value {
        ICalendarValue::Uri(Uri::Location(uri)) => uri.contains(':'),
        _ => false,
    };
    entry.values.iter().any(|value| match value {
        ICalendarValue::Binary(_) => true,
        ICalendarValue::Uri(uri) => is_data_uri(uri),
        _ => false,
    }) || entry.params.iter().any(|param| {
        matches!(
            param.value,
            ICalendarParameterValue::Value(ICalendarValueType::Binary)
        )
    }) || match entry.name {
        ICalendarProperty::Attach
        | ICalendarProperty::Image
        | ICalendarProperty::StructuredData => !entry.values.iter().all(is_location),
        ICalendarProperty::Jsprop => {
            json_pointer(entry)
                .is_some_and(|pointer| pointer.split('/').any(|segment| segment == LINKS))
                || text_embeds(|text| {
                    text.as_bytes()
                        .windows(JSON_DATA_URI.len())
                        .any(|window| window.eq_ignore_ascii_case(JSON_DATA_URI))
                })
        }
        ICalendarProperty::Url | ICalendarProperty::Link | ICalendarProperty::Other(_) => {
            text_embeds(has_data_scheme)
        }
        _ => false,
    }
}

fn param_embeds_data(param: &ICalendarParameter) -> bool {
    match &param.value {
        ICalendarParameterValue::Uri(uri) => is_data_uri(uri),
        ICalendarParameterValue::Text(text) => {
            matches!(param.name, ICalendarParameterName::Other(_)) && has_data_scheme(text)
        }
        _ => false,
    }
}

fn is_data_uri(uri: &Uri) -> bool {
    match uri {
        Uri::Data(_) => true,
        Uri::Location(location) => has_data_scheme(location),
    }
}

fn has_data_scheme(text: &str) -> bool {
    text.trim_start()
        .get(..DATA_SCHEME.len())
        .is_some_and(|scheme| scheme.eq_ignore_ascii_case(DATA_SCHEME))
}

fn is_scheduling_param(name: &ICalendarParameterName) -> bool {
    matches!(
        name,
        ICalendarParameterName::ScheduleAgent
            | ICalendarParameterName::ScheduleForceSend
            | ICalendarParameterName::ScheduleStatus
    )
}

fn method(method: ICalendarMethod) -> ICalendarEntry {
    ICalendarEntry {
        name: ICalendarProperty::Method,
        params: Vec::new(),
        values: SmallVec::from([ICalendarValue::Method(method)]),
    }
}

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../../../stalwart-tests/unit/exchange-proto/src/convert/ical/forward/tests.rs"]
mod tests;
