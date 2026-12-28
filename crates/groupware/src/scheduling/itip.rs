/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{
    calendar::participants::UnaddressedParticipants,
    is_same_mailbox,
    scheduling::{Email, ItipField, ItipMessage, ItipMessages, ItipSummary},
};
use calcard::{
    common::{IanaString, PartialDateTime},
    icalendar::{
        ICalendar, ICalendarComponent, ICalendarComponentType, ICalendarDuration, ICalendarEntry,
        ICalendarMethod, ICalendarParameter, ICalendarParameterName, ICalendarParameterValue,
        ICalendarParticipationStatus, ICalendarProperty, ICalendarScheduleAgentValue,
        ICalendarValue,
    },
};
use common::PROD_ID;
use registry::schema::structs::{
    Task, TaskCalendarItipContents, TaskCalendarItipMessage, TaskStatus,
};
use store::write::BatchBuilder;
use types::id::Id;

pub(crate) const ITIP_STATUS_INVALID_USER: &str = "3.7";

const MAX_SENDER_NAME: usize = 255;
const MAILTO_SCHEME: &[u8] = b"mailto:";

pub(crate) enum ItipExportAs<'x> {
    Organizer(&'x ICalendarParticipationStatus),
    Attendee(Vec<u16>),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OrganizedGuests {
    Addressed,
    All,
    Filtered { adds_hidden: bool },
}

pub trait ICalendarItip {
    fn assign_organizer(&mut self, addresses: &[String], guests: OrganizedGuests) -> bool;
    fn strip_force_send(&mut self) -> bool;
    fn unreachable_recipient(&self, addresses: &[String]) -> Option<&str>;
    fn set_unreachable_status(&mut self, addresses: &[String]) -> bool;
}

pub(crate) trait ItipExport {
    fn itip_message(method: ICalendarMethod, num_components: usize) -> Self;
    fn add_itip_component(&mut self, component: ICalendarComponent);
    fn finalize_itip(&mut self, scheduling_object_ids: &[u16]);
    fn add_itip_timezones(&mut self, source: &ICalendar);
}

pub(crate) trait ItipExportComponent {
    fn itip_envelope(method: ICalendarMethod) -> Self;
    fn export_itip(
        &self,
        uid: &str,
        dt_stamp: &PartialDateTime,
        sequence: i64,
        export_as: ItipExportAs<'_>,
        series_length: Option<&ICalendarDuration>,
    ) -> Self;
}

pub(crate) trait ItipExportEntry {
    fn to_date_entry(&self, name: ICalendarProperty) -> ICalendarEntry;
    fn date_params(&self) -> Vec<ICalendarParameter>;
}

trait ServerScheduling {
    fn is_server_scheduling(&self) -> bool;
}

trait OwnParticipant {
    fn own_participant_address<'y>(&self, addresses: &'y [String]) -> Option<&'y String>;
}

trait UnreachableEntries {
    fn unreachable_entries(&self, addresses: &[String]) -> Option<Vec<(usize, usize)>>;
}

impl ICalendarItip for ICalendar {
    fn assign_organizer(&mut self, addresses: &[String], guests: OrganizedGuests) -> bool {
        let is_unorganized = |component: &ICalendarComponent| {
            component.component_type.is_scheduling_object()
                && !component.has_property(&ICalendarProperty::Organizer)
        };
        let has_guests = |component: &ICalendarComponent| {
            component.has_property(&ICalendarProperty::Attendee)
                || (guests != OrganizedGuests::Addressed
                    && self.unaddressed_participants(component).next().is_some())
        };
        let assigns_every_date = match guests {
            OrganizedGuests::Addressed | OrganizedGuests::All => false,
            OrganizedGuests::Filtered { adds_hidden } => {
                let mut objects = self
                    .components
                    .iter()
                    .filter(|component| component.component_type.is_scheduling_object());
                objects.clone().all(is_unorganized) && (adds_hidden || objects.any(has_guests))
            }
        };
        let unorganized = self
            .components
            .iter()
            .enumerate()
            .filter(|(_, component)| {
                is_unorganized(component) && (assigns_every_date || has_guests(component))
            })
            .map(|(component_id, _)| component_id)
            .collect::<Vec<_>>();
        if unorganized.is_empty() {
            return false;
        }
        let Some(organizer_address) = self
            .own_participant_address(addresses)
            .or_else(|| addresses.first())
        else {
            return false;
        };

        for component_id in unorganized {
            if let Some(component) = self.components.get_mut(component_id) {
                component.entries.push(ICalendarEntry {
                    name: ICalendarProperty::Organizer,
                    params: vec![],
                    values: [ICalendarValue::Text(format!("mailto:{organizer_address}"))].into(),
                });
            }
        }

        true
    }

    fn strip_force_send(&mut self) -> bool {
        let mut is_changed = false;
        for comp in self.components.iter_mut() {
            if comp.component_type.is_scheduling_object() {
                for entry in comp.entries.iter_mut() {
                    if matches!(
                        entry.name,
                        ICalendarProperty::Organizer | ICalendarProperty::Attendee
                    ) {
                        let param_count = entry.params.len();
                        entry.params.retain(|param| {
                            !matches!(param.name, ICalendarParameterName::ScheduleForceSend)
                        });
                        is_changed |= entry.params.len() != param_count;
                    }
                }
            }
        }
        is_changed
    }

    fn unreachable_recipient(&self, addresses: &[String]) -> Option<&str> {
        self.unreachable_entries(addresses)?
            .first()
            .and_then(|(comp_id, entry_id)| {
                self.components[*comp_id].entries[*entry_id]
                    .values
                    .first()
                    .and_then(|value| value.as_text())
            })
    }

    fn set_unreachable_status(&mut self, addresses: &[String]) -> bool {
        let Some(unreachable) = self.unreachable_entries(addresses) else {
            return false;
        };
        let mut is_changed = false;

        for (comp_id, comp) in self.components.iter_mut().enumerate() {
            if !comp.component_type.is_scheduling_object() {
                continue;
            }

            for (entry_id, entry) in comp.entries.iter_mut().enumerate() {
                if !matches!(
                    entry.name,
                    ICalendarProperty::Organizer | ICalendarProperty::Attendee
                ) {
                    continue;
                }

                let param_count = entry.params.len();
                entry.params.retain(|param| {
                    param.name != ICalendarParameterName::ScheduleStatus
                        || param.value.as_text() != Some(ITIP_STATUS_INVALID_USER)
                });
                is_changed |= entry.params.len() != param_count;

                if unreachable.contains(&(comp_id, entry_id)) {
                    entry.params.push(ICalendarParameter::schedule_status(
                        ITIP_STATUS_INVALID_USER.to_string(),
                    ));
                    is_changed = true;
                }
            }
        }
        is_changed
    }
}

impl ItipExport for ICalendar {
    fn itip_message(method: ICalendarMethod, num_components: usize) -> Self {
        let mut components = Vec::with_capacity(num_components + 1);
        components.push(ICalendarComponent::itip_envelope(method));
        ICalendar { components }
    }

    fn add_itip_component(&mut self, component: ICalendarComponent) {
        let comp_id = self.components.len() as u32;
        if let Some(envelope) = self.components.first_mut() {
            envelope.component_ids.push(comp_id);
        }
        self.components.push(component);
    }

    fn finalize_itip(&mut self, scheduling_object_ids: &[u16]) {
        self.strip_force_send();

        for comp_id in scheduling_object_ids {
            let comp = &mut self.components[*comp_id as usize];
            let mut found_sequence = false;
            for entry in &mut comp.entries {
                if entry.name == ICalendarProperty::Sequence {
                    if let Some(ICalendarValue::Integer(seq)) = entry.values.first_mut() {
                        *seq += 1;
                    } else {
                        entry.values = [ICalendarValue::Integer(1)].into();
                    }
                    found_sequence = true;
                    break;
                }
            }

            if !found_sequence {
                comp.add_sequence(1);
            }
        }
    }

    fn add_itip_timezones(&mut self, source: &ICalendar) {
        let mut has_timezones = false;

        if self.components.iter().any(|c| {
            has_timezones = has_timezones || c.component_type == ICalendarComponentType::VTimezone;

            !has_timezones
                && c.entries.iter().any(|e| {
                    e.params
                        .iter()
                        .any(|p| matches!(p.name, ICalendarParameterName::Tzid))
                })
        }) && !has_timezones
        {
            self.copy_timezones(source);
        }

        self.remove_unused_durations();
        self.add_missing_timezones();
    }
}

impl ItipExportComponent for ICalendarComponent {
    fn itip_envelope(method: ICalendarMethod) -> ICalendarComponent {
        ICalendarComponent {
            component_type: ICalendarComponentType::VCalendar,
            entries: vec![
                ICalendarEntry {
                    name: ICalendarProperty::Version,
                    params: vec![],
                    values: [ICalendarValue::Text("2.0".to_string())].into(),
                },
                ICalendarEntry {
                    name: ICalendarProperty::Prodid,
                    params: vec![],
                    values: [ICalendarValue::Text(PROD_ID.to_string())].into(),
                },
                ICalendarEntry {
                    name: ICalendarProperty::Method,
                    params: vec![],
                    values: [ICalendarValue::Method(method)].into(),
                },
            ],
            component_ids: Default::default(),
        }
    }

    fn export_itip(
        &self,
        uid: &str,
        dt_stamp: &PartialDateTime,
        sequence: i64,
        export_as: ItipExportAs<'_>,
        series_length: Option<&ICalendarDuration>,
    ) -> ICalendarComponent {
        let is_todo = self.component_type == ICalendarComponentType::VTodo;
        let is_event = self.component_type == ICalendarComponentType::VEvent;
        let mut comp = ICalendarComponent {
            component_type: self.component_type.clone(),
            entries: Vec::with_capacity(self.entries.len() + 1),
            component_ids: Default::default(),
        };

        comp.add_dtstamp(dt_stamp.clone());
        comp.add_sequence(sequence);
        comp.add_uid(uid);

        for (entry_id, entry) in self.entries.iter().enumerate() {
            match (&entry.name, &export_as) {
                (
                    ICalendarProperty::Organizer | ICalendarProperty::Attendee,
                    ItipExportAs::Organizer(partstat),
                ) => {
                    let mut new_entry = ICalendarEntry {
                        name: entry.name.clone(),
                        params: Vec::with_capacity(entry.params.len()),
                        values: entry.values.clone(),
                    };
                    let mut has_partstat = false;
                    let mut rsvp = true;

                    for entry in &entry.params {
                        match &entry.name {
                            ICalendarParameterName::ScheduleStatus
                            | ICalendarParameterName::ScheduleAgent
                            | ICalendarParameterName::ScheduleForceSend => {}
                            _ => {
                                match &entry.name {
                                    ICalendarParameterName::Rsvp => {
                                        rsvp = !matches!(
                                            entry.value,
                                            ICalendarParameterValue::Bool(false)
                                        );
                                    }
                                    ICalendarParameterName::Partstat => {
                                        has_partstat = true;
                                    }
                                    _ => {}
                                }

                                new_entry.params.push(entry.clone())
                            }
                        }
                    }

                    if !has_partstat && rsvp && entry.name == ICalendarProperty::Attendee {
                        new_entry
                            .params
                            .push(ICalendarParameter::partstat((*partstat).clone()));
                    }

                    comp.entries.push(new_entry);
                }
                (
                    ICalendarProperty::Organizer | ICalendarProperty::Attendee,
                    ItipExportAs::Attendee(attendee_entry_ids),
                ) if attendee_entry_ids.contains(&(entry_id as u16))
                    || entry.name == ICalendarProperty::Organizer =>
                {
                    comp.entries.push(ICalendarEntry {
                        name: entry.name.clone(),
                        params: entry
                            .params
                            .iter()
                            .filter(|param| {
                                !matches!(
                                    &param.name,
                                    ICalendarParameterName::ScheduleStatus
                                        | ICalendarParameterName::ScheduleAgent
                                        | ICalendarParameterName::ScheduleForceSend
                                )
                            })
                            .cloned()
                            .collect(),
                        values: entry.values.clone(),
                    });
                }
                (
                    ICalendarProperty::RequestStatus
                    | ICalendarProperty::Dtstamp
                    | ICalendarProperty::Sequence
                    | ICalendarProperty::Uid,
                    _,
                ) => {}
                (_, ItipExportAs::Organizer(_))
                | (
                    ICalendarProperty::RecurrenceId
                    | ICalendarProperty::Dtstart
                    | ICalendarProperty::Dtend
                    | ICalendarProperty::Duration
                    | ICalendarProperty::Due
                    | ICalendarProperty::Description
                    | ICalendarProperty::Summary
                    | ICalendarProperty::Comment,
                    _,
                ) => {
                    comp.entries.push(entry.clone());
                }
                (
                    ICalendarProperty::Status
                    | ICalendarProperty::PercentComplete
                    | ICalendarProperty::Completed,
                    _,
                ) if is_todo => {
                    comp.entries.push(entry.clone());
                }
                _ => {}
            }
        }

        match export_as {
            ItipExportAs::Attendee(_) => {
                comp.entries.push(ICalendarEntry {
                    name: ICalendarProperty::RequestStatus,
                    params: vec![],
                    values: vec![
                        ICalendarValue::Text("2.0".to_string()),
                        ICalendarValue::Text("Success".to_string()),
                    ]
                    .into(),
                });
            }
            ItipExportAs::Organizer(_) => {
                if is_event
                    && !self.has_property(&ICalendarProperty::Dtstart)
                    && let Some(recurrence_id) = self.property(&ICalendarProperty::RecurrenceId)
                {
                    comp.entries
                        .push(recurrence_id.to_date_entry(ICalendarProperty::Dtstart));
                    if !self.has_property(&ICalendarProperty::Dtend)
                        && !self.has_property(&ICalendarProperty::Duration)
                        && let Some(series_length) = series_length
                    {
                        comp.entries.push(ICalendarEntry {
                            name: ICalendarProperty::Duration,
                            params: vec![],
                            values: [ICalendarValue::Duration(series_length.clone())].into(),
                        });
                    }
                }
            }
        }

        comp
    }
}

impl ItipExportEntry for ICalendarEntry {
    fn to_date_entry(&self, name: ICalendarProperty) -> ICalendarEntry {
        ICalendarEntry {
            name,
            params: self.date_params(),
            values: self.values.clone(),
        }
    }

    fn date_params(&self) -> Vec<ICalendarParameter> {
        self.params
            .iter()
            .filter(|param| {
                matches!(
                    param.name,
                    ICalendarParameterName::Tzid | ICalendarParameterName::Value
                )
            })
            .cloned()
            .collect()
    }
}

impl ServerScheduling for ICalendarEntry {
    fn is_server_scheduling(&self) -> bool {
        !self.params.iter().any(|param| {
            matches!(
                (&param.name, &param.value),
                (
                    ICalendarParameterName::ScheduleAgent,
                    ICalendarParameterValue::ScheduleAgent(
                        ICalendarScheduleAgentValue::Client | ICalendarScheduleAgentValue::None
                    )
                )
            )
        })
    }
}

impl OwnParticipant for ICalendar {
    fn own_participant_address<'y>(&self, addresses: &'y [String]) -> Option<&'y String> {
        let mut own_address = None;
        for entry in self
            .components
            .iter()
            .filter(|component| component.component_type.is_scheduling_object())
            .flat_map(|component| component.entries.iter())
            .filter(|entry| entry.name == ICalendarProperty::Attendee)
        {
            let Some(address) = entry.calendar_address().and_then(|address| {
                addresses
                    .iter()
                    .find(|own_address| is_same_mailbox(address, own_address))
            }) else {
                continue;
            };
            if entry.is_owner() {
                return Some(address);
            }
            own_address.get_or_insert(address);
        }
        own_address
    }
}

impl UnreachableEntries for ICalendar {
    fn unreachable_entries(&self, addresses: &[String]) -> Option<Vec<(usize, usize)>> {
        let (comp_id, entry_id, entry) = self
            .components
            .iter()
            .enumerate()
            .filter(|(_, comp)| comp.component_type.is_scheduling_object())
            .find_map(|(comp_id, comp)| {
                comp.entries
                    .iter()
                    .enumerate()
                    .find(|(_, entry)| entry.name == ICalendarProperty::Organizer)
                    .map(|(entry_id, entry)| (comp_id, entry_id, entry))
            })?;

        if !entry.is_server_scheduling() {
            return None;
        }

        match Email::new(entry.values.first()?.as_text()?, addresses) {
            Some(email) if !email.is_local => return None,
            Some(_) => {}
            None => return Some(vec![(comp_id, entry_id)]),
        }

        let mut unreachable = Vec::new();

        for (comp_id, comp) in self.components.iter().enumerate() {
            if !comp.component_type.is_scheduling_object() {
                continue;
            }

            for (entry_id, entry) in comp.entries.iter().enumerate() {
                if entry.name != ICalendarProperty::Attendee || !entry.is_server_scheduling() {
                    continue;
                }

                if entry
                    .values
                    .first()
                    .and_then(|value| value.as_text())
                    .is_some_and(|value| Email::new(value, addresses).is_none())
                {
                    unreachable.push((comp_id, entry_id));
                }
            }
        }

        Some(unreachable)
    }
}

impl ItipMessages {
    pub fn new(messages: Vec<ItipMessage<ICalendar>>) -> Self {
        ItipMessages {
            messages: messages
                .into_iter()
                .map(|m| TaskCalendarItipContents {
                    from_name: m.sender_name(),
                    from: m.from,
                    i_calendar_data: m.message.to_string(),
                    is_from_organizer: m.from_organizer,
                    summary: serde_json::to_string(&m.summary).unwrap_or_default(),
                    to: m.to.into(),
                })
                .collect(),
        }
    }

    pub fn new_except(mut messages: Vec<ItipMessage<ICalendar>>, skip: &[String]) -> Option<Self> {
        if skip.is_empty() {
            return Some(ItipMessages::new(messages));
        }
        messages.retain_mut(|message| {
            message
                .to
                .retain(|to| !skip.iter().any(|skip| skip.eq_ignore_ascii_case(to)));
            !message.to.is_empty()
        });
        (!messages.is_empty()).then(|| ItipMessages::new(messages))
    }

    pub fn queue(self, batch: &mut BatchBuilder) -> trc::Result<()> {
        let account_id = batch.last_account_id().ok_or_else(|| {
            trc::StoreEvent::UnexpectedError
                .caused_by(trc::location!())
                .ctx(trc::Key::Reason, "No account is set for an iTIP task.")
        })?;
        batch.schedule_task_with_document(Task::CalendarItipMessage(TaskCalendarItipMessage {
            account_id: account_id.into(),
            document_id: Id::default(),
            messages: self.messages.into(),
            status: TaskStatus::now(),
        }))?;

        Ok(())
    }
}

impl ItipMessage<ICalendar> {
    fn sender_name(&self) -> Option<String> {
        let property = if self.from_organizer {
            ICalendarProperty::Organizer
        } else {
            ICalendarProperty::Attendee
        };
        let raw_name = self
            .message
            .components
            .iter()
            .filter(|component| component.component_type.is_scheduling_object())
            .flat_map(|component| component.entries.iter())
            .filter(|entry| entry.name == property)
            .filter(|entry| {
                entry
                    .calendar_address()
                    .is_some_and(|address| is_same_mailbox(address, &self.from))
            })
            .find_map(|entry| entry.parameter(&ICalendarParameterName::Cn)?.as_text())?;
        let cleaned;
        let name = if raw_name.contains(is_unsafe_name_char) {
            cleaned = clean_sender_name(raw_name);
            cleaned.as_str()
        } else {
            raw_name
        }
        .trim();
        let name = name
            .get(..name.floor_char_boundary(MAX_SENDER_NAME))?
            .trim_end();
        if name.is_empty()
            || name.eq_ignore_ascii_case(&self.from)
            || name
                .as_bytes()
                .get(..MAILTO_SCHEME.len())
                .is_some_and(|scheme| scheme.eq_ignore_ascii_case(MAILTO_SCHEME))
        {
            None
        } else {
            Some(name.to_string())
        }
    }
}

impl From<ItipMessage<ICalendar>> for ItipMessage<String> {
    fn from(message: ItipMessage<ICalendar>) -> Self {
        ItipMessage {
            from: message.from,
            from_organizer: message.from_organizer,
            to: message.to,
            summary: message.summary,
            message: message.message.to_string(),
        }
    }
}

impl ItipSummary {
    pub fn method(&self) -> &str {
        match self {
            ItipSummary::Invite(_) => ICalendarMethod::Request.as_str(),
            ItipSummary::Update { method, .. } => method.as_str(),
            ItipSummary::Cancel(_) => ICalendarMethod::Cancel.as_str(),
            ItipSummary::Rsvp { .. } => ICalendarMethod::Reply.as_str(),
        }
    }

    pub fn fields(&self) -> &[ItipField] {
        match self {
            ItipSummary::Invite(current)
            | ItipSummary::Update { current, .. }
            | ItipSummary::Cancel(current)
            | ItipSummary::Rsvp { current, .. } => current,
        }
    }

    pub fn previous_fields(&self) -> &[ItipField] {
        match self {
            ItipSummary::Update { previous, .. } => previous,
            ItipSummary::Invite(_) | ItipSummary::Cancel(_) | ItipSummary::Rsvp { .. } => &[],
        }
    }

    pub fn accepts_reply(&self) -> bool {
        match self {
            ItipSummary::Invite(_) => true,
            ItipSummary::Update { method, .. } => *method != ICalendarMethod::Counter,
            ItipSummary::Cancel(_) | ItipSummary::Rsvp { .. } => false,
        }
    }
}

fn is_unsafe_name_char(ch: char) -> bool {
    ch.is_control()
        || matches!(
            ch,
            '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}'
        )
}

#[cold]
fn clean_sender_name(name: &str) -> String {
    let mut cleaned = String::with_capacity(name.len());
    let mut last_is_space = false;
    for ch in name.chars() {
        if is_unsafe_name_char(ch) || ch.is_whitespace() {
            if !last_is_space {
                cleaned.push(' ');
                last_is_space = true;
            }
        } else {
            cleaned.push(ch);
            last_is_space = false;
        }
    }
    cleaned
}

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../../stalwart-tests/unit/groupware/src/scheduling/itip/tests.rs"]
mod tests;
