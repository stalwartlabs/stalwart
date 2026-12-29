/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{
    calendar::compare::LocationNames,
    scheduling::{
        Attendee, Email, InstanceId, ItipDateTime, ItipEntry, ItipEntryValue, ItipError,
        ItipSnapshot, ItipSnapshots, ItipTime, ItipTimeKind, Organizer, RecurrenceId,
    },
};
use ahash::AHashMap;
use calcard::{
    common::{DateTimeResult, PartialDateTime, timezone::Tz},
    icalendar::{
        ICalendar, ICalendarComponent, ICalendarEntry, ICalendarParameterName,
        ICalendarParameterValue, ICalendarProperty, ICalendarScheduleAgentValue, ICalendarValue,
        Uri, timezone::TzResolver,
    },
};

struct SnapshotBuilder<'x, 'y> {
    ical: &'x ICalendar,
    addresses: &'y [String],
    organizer: Option<Organizer<'x>>,
    uid: Option<&'x str>,
    has_local_emails: bool,
    tz_resolver: Option<TzResolver<&'x str>>,
}

enum UnnamedAccount<'y> {
    Allowed,
    InvitedBy(&'y str),
    Refused,
}

impl<'x> ItipSnapshots<'x> {
    pub fn new(ical: &'x ICalendar, addresses: &[String]) -> Result<Self, ItipError> {
        Self::build(ical, addresses, UnnamedAccount::Refused)
    }

    pub(crate) fn updated(
        ical: &'x ICalendar,
        addresses: &[String],
        stored: &ItipSnapshots<'_>,
    ) -> Result<Self, ItipError> {
        let unnamed = if stored.is_guest_of_dates() {
            UnnamedAccount::Allowed
        } else {
            UnnamedAccount::Refused
        };
        Self::build(ical, addresses, unnamed)
    }

    pub(crate) fn invited_by(
        organizer: &str,
        ical: &'x ICalendar,
        addresses: &[String],
    ) -> Result<Self, ItipError> {
        Self::build(ical, addresses, UnnamedAccount::InvitedBy(organizer))
    }

    pub(crate) fn is_guest_of_dates(&self) -> bool {
        !self.organizer.email.is_local
            && self
                .main_instance()
                .is_some_and(|series| !series.has_local_attendee())
    }

    fn build(
        ical: &'x ICalendar,
        addresses: &[String],
        unnamed: UnnamedAccount<'_>,
    ) -> Result<Self, ItipError> {
        if !ical.components.iter().any(|comp| {
            comp.component_type.is_scheduling_object()
                && comp
                    .entries
                    .iter()
                    .any(|entry| matches!(entry.name, ICalendarProperty::Organizer))
        }) {
            return Err(ItipError::NoSchedulingInfo);
        }

        let mut builder = SnapshotBuilder {
            ical,
            addresses,
            organizer: None,
            uid: None,
            has_local_emails: false,
            tz_resolver: None,
        };
        let mut components = AHashMap::new();
        let mut object_type = None;

        for (comp_id, comp) in ical.components.iter().enumerate() {
            if !comp.component_type.is_scheduling_object() {
                continue;
            }
            if object_type.get_or_insert(&comp.component_type) != &&comp.component_type {
                return Err(ItipError::MultipleObjectTypes);
            }
            let (instance_id, snapshot) = builder.component(comp_id as u16, comp)?;
            if components.insert(instance_id, snapshot).is_some() {
                return Err(ItipError::MultipleObjectInstances);
            }
        }

        let is_accepted = builder.has_local_emails
            || match unnamed {
                UnnamedAccount::Allowed => true,
                UnnamedAccount::InvitedBy(address) => builder
                    .organizer
                    .as_ref()
                    .is_some_and(|organizer| organizer.email.email == address),
                UnnamedAccount::Refused => false,
            };
        if is_accepted {
            Ok(ItipSnapshots {
                organizer: builder.organizer.ok_or(ItipError::NoSchedulingInfo)?,
                uid: builder.uid.ok_or(ItipError::MissingUid)?,
                components,
            })
        } else {
            Err(ItipError::NotOrganizerNorAttendee)
        }
    }
}

impl<'x> SnapshotBuilder<'x, '_> {
    fn component(
        &mut self,
        comp_id: u16,
        comp: &'x ICalendarComponent,
    ) -> Result<(InstanceId, ItipSnapshot<'x>), ItipError> {
        let mut instance_id = InstanceId::Main;
        let mut snapshot = ItipSnapshot {
            comp_id,
            comp,
            attendees: Default::default(),
            dtstamp: None,
            entries: Default::default(),
            sequence: None,
            request_status: Vec::new(),
            recurrence_time: None,
        };

        for (entry_id, entry) in comp.entries.iter().enumerate() {
            let entry_id = entry_id as u16;
            match &entry.name {
                ICalendarProperty::Organizer => {
                    if let Some(organizer) = Organizer::new(entry_id, entry, self.addresses)? {
                        self.set_organizer(organizer)?;
                    }
                }
                ICalendarProperty::Attendee => {
                    if let Some(attendee) = Attendee::new(entry_id, entry, self.addresses) {
                        self.has_local_emails |= attendee.email.is_local;
                        snapshot.attendees.insert(attendee);
                    }
                }
                ICalendarProperty::Uid => self.set_uid(entry)?,
                ICalendarProperty::Sequence => {
                    if let Some(sequence) = entry.values.first().and_then(|v| v.as_integer()) {
                        snapshot.sequence = Some(sequence);
                    }
                }
                ICalendarProperty::RecurrenceId => {
                    if let Some((recurrence_id, time)) = self.recurrence(entry_id, entry) {
                        snapshot.recurrence_time = Some(time);
                        instance_id = InstanceId::Recurrence(recurrence_id);
                    }
                }
                ICalendarProperty::RequestStatus => {
                    snapshot
                        .request_status
                        .extend(entry.values.first().and_then(|v| v.as_text()));
                }
                ICalendarProperty::Dtstamp => {
                    snapshot.dtstamp = entry.values.first().and_then(|v| v.as_partial_date_time());
                }
                ICalendarProperty::Location if self.ical.derives_location_names(comp, entry) => {
                    snapshot.entries.extend(
                        entry
                            .values
                            .iter()
                            .filter_map(ICalendarValue::as_text)
                            .map(|names| ItipEntry {
                                name: &entry.name,
                                value: ItipEntryValue::LocationNames(names),
                            }),
                    );
                }
                ICalendarProperty::Duration if self.ical.ends_by_date(comp) => {}
                ICalendarProperty::Dtstart
                | ICalendarProperty::Dtend
                | ICalendarProperty::Duration
                | ICalendarProperty::Due
                | ICalendarProperty::Rrule
                | ICalendarProperty::Rdate
                | ICalendarProperty::Exdate
                | ICalendarProperty::Status
                | ICalendarProperty::Location
                | ICalendarProperty::Conference
                | ICalendarProperty::Summary
                | ICalendarProperty::Description
                | ICalendarProperty::Priority
                | ICalendarProperty::PercentComplete
                | ICalendarProperty::Completed => {
                    let tz_id = entry.tz_id();
                    snapshot
                        .entries
                        .extend(entry.values.iter().filter_map(|value| {
                            Some(ItipEntry {
                                name: &entry.name,
                                value: self.entry_value(value, tz_id)?,
                            })
                        }));
                }
                _ => {}
            }
        }

        Ok((instance_id, snapshot))
    }

    fn set_organizer(&mut self, organizer: Organizer<'x>) -> Result<(), ItipError> {
        self.has_local_emails |= organizer.email.is_local;
        match &self.organizer {
            Some(existing) if existing.email.email != organizer.email.email => {
                Err(ItipError::MultipleOrganizer)
            }
            Some(_) => Ok(()),
            None => {
                self.organizer = Some(organizer);
                Ok(())
            }
        }
    }

    fn set_uid(&mut self, entry: &'x ICalendarEntry) -> Result<(), ItipError> {
        let uid = entry
            .values
            .first()
            .and_then(|v| v.as_text())
            .map(str::trim)
            .filter(|uid| !uid.is_empty());
        if let Some(uid) = uid
            && *self.uid.get_or_insert(uid) != uid
        {
            return Err(ItipError::MultipleUid);
        }
        Ok(())
    }

    fn recurrence(
        &mut self,
        entry_id: u16,
        entry: &'x ICalendarEntry,
    ) -> Option<(RecurrenceId, ItipTime)> {
        let date = entry
            .values
            .first()
            .and_then(|v| v.as_partial_date_time())?;
        let mut this_and_future = false;
        let mut tz_id = None;
        for param in &entry.params {
            match (&param.name, &param.value) {
                (ICalendarParameterName::Tzid, ICalendarParameterValue::Text(id)) => {
                    tz_id = Some(id.as_str());
                }
                (ICalendarParameterName::Range, _) => this_and_future = true,
                _ => {}
            }
        }

        let tz = self.resolve_tz(tz_id);
        let start = date
            .to_date_time_with_tz(tz)
            .map(|dt| dt.timestamp())
            .unwrap_or_else(|| date.to_timestamp().unwrap_or_default());
        Some((
            RecurrenceId {
                entry_id,
                date: start,
                this_and_future,
            },
            ItipTime {
                start,
                tz_id: tz.as_id(),
                kind: ItipTimeKind::of(date),
            },
        ))
    }

    fn entry_value(
        &mut self,
        value: &'x ICalendarValue,
        tz_id: Option<&'x str>,
    ) -> Option<ItipEntryValue<'x>> {
        Some(match value {
            ICalendarValue::Uri(Uri::Location(v)) => ItipEntryValue::Text(v.as_str()),
            ICalendarValue::PartialDateTime(date) => {
                ItipEntryValue::DateTime(self.date_time(date, tz_id))
            }
            ICalendarValue::Duration(v) => ItipEntryValue::Duration(v),
            ICalendarValue::RecurrenceRule(v) => ItipEntryValue::RRule(v),
            ICalendarValue::Period(v) => ItipEntryValue::Period(v),
            ICalendarValue::Integer(v) => ItipEntryValue::Integer(*v),
            ICalendarValue::Text(v) => ItipEntryValue::Text(v.as_str()),
            ICalendarValue::Status(v) => ItipEntryValue::Status(v),
            _ => return None,
        })
    }

    fn date_time(&mut self, date: &'x PartialDateTime, tz_id: Option<&'x str>) -> ItipDateTime<'x> {
        let resolved = date.to_date_time();
        let tz = match resolved.as_ref().and_then(DateTimeResult::tz) {
            Some(tz) => tz,
            None => self.resolve_tz(tz_id),
        };
        ItipDateTime {
            date,
            tz_id,
            tz_code: tz.as_id(),
            timestamp: resolved
                .and_then(|dt| dt.to_date_time_with_tz(tz))
                .map(|dt| dt.timestamp())
                .unwrap_or_else(|| date.to_timestamp().unwrap_or_default()),
        }
    }

    fn resolve_tz(&mut self, tz_id: Option<&str>) -> Tz {
        self.tz_resolver
            .get_or_insert_with(|| self.ical.build_tz_resolver())
            .resolve_or_default(tz_id)
    }
}

impl<'x> Organizer<'x> {
    fn new(
        entry_id: u16,
        entry: &'x ICalendarEntry,
        addresses: &[String],
    ) -> Result<Option<Self>, ItipError> {
        let Some(email) = Email::of_entry(entry, addresses) else {
            return Ok(None);
        };
        let mut organizer = Organizer {
            entry_id,
            email,
            name: None,
            force_send: None,
        };
        for param in &entry.params {
            match (&param.name, &param.value) {
                (
                    ICalendarParameterName::ScheduleAgent,
                    ICalendarParameterValue::ScheduleAgent(
                        ICalendarScheduleAgentValue::Client | ICalendarScheduleAgentValue::None,
                    ),
                ) => {
                    return Err(ItipError::OtherSchedulingAgent);
                }
                (
                    ICalendarParameterName::ScheduleForceSend,
                    ICalendarParameterValue::ScheduleForceSend(force_send),
                ) => {
                    organizer.force_send = Some(force_send);
                }
                (ICalendarParameterName::Cn, ICalendarParameterValue::Text(name)) => {
                    organizer.name = Some(name.as_str());
                }
                _ => {}
            }
        }
        Ok(Some(organizer))
    }
}

impl<'x> Attendee<'x> {
    fn new(entry_id: u16, entry: &'x ICalendarEntry, addresses: &[String]) -> Option<Self> {
        let mut attendee = Attendee {
            entry_id,
            email: Email::of_entry(entry, addresses)?,
            name: None,
            rsvp: None,
            is_server_scheduling: true,
            force_send: None,
            part_stat: None,
            delegated_from: vec![],
            delegated_to: vec![],
            cu_type: None,
            role: None,
            is_owner: entry.is_owner(),
            sent_by: None,
        };
        for param in &entry.params {
            match (&param.name, &param.value) {
                (
                    ICalendarParameterName::ScheduleAgent,
                    ICalendarParameterValue::ScheduleAgent(agent),
                ) => {
                    attendee.is_server_scheduling = agent == &ICalendarScheduleAgentValue::Server;
                }
                (ICalendarParameterName::Rsvp, ICalendarParameterValue::Bool(rsvp)) => {
                    attendee.rsvp = Some(*rsvp);
                }
                (
                    ICalendarParameterName::ScheduleForceSend,
                    ICalendarParameterValue::ScheduleForceSend(force_send),
                ) => {
                    attendee.force_send = Some(force_send);
                }
                (ICalendarParameterName::Partstat, ICalendarParameterValue::Partstat(value)) => {
                    attendee.part_stat = Some(value);
                }
                (ICalendarParameterName::Cutype, ICalendarParameterValue::Cutype(value)) => {
                    attendee.cu_type = Some(value);
                }
                (ICalendarParameterName::DelegatedFrom, ICalendarParameterValue::Uri(uri)) => {
                    attendee
                        .delegated_from
                        .extend(Email::from_uri(uri, addresses));
                }
                (ICalendarParameterName::DelegatedTo, ICalendarParameterValue::Uri(uri)) => {
                    attendee
                        .delegated_to
                        .extend(Email::from_uri(uri, addresses));
                }
                (ICalendarParameterName::Role, ICalendarParameterValue::Role(value))
                    if !param.is_owner_role() =>
                {
                    attendee.role = Some(value);
                }
                (ICalendarParameterName::SentBy, ICalendarParameterValue::Uri(uri)) => {
                    attendee.sent_by = Email::from_uri(uri, addresses);
                }
                (ICalendarParameterName::Cn, ICalendarParameterValue::Text(name)) => {
                    attendee.name = Some(name.as_str());
                }
                _ => {}
            }
        }
        Some(attendee)
    }
}

impl Email {
    fn of_entry(entry: &ICalendarEntry, addresses: &[String]) -> Option<Self> {
        entry
            .values
            .first()
            .and_then(|value| value.as_text())
            .and_then(|address| Email::new(address, addresses))
    }
}
