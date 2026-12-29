/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::Scheduler;
use calcard::{
    common::{PartialDateTime, timezone::Tz},
    icalendar::{
        ArchivedICalendar, ICalendar, ICalendarComponent, ICalendarComponentType,
        ICalendarFeatureType, ICalendarMethod, ICalendarParameter, ICalendarParticipationRole,
        ICalendarParticipationStatus, ICalendarProperty, ICalendarScheduleAgentValue,
        ICalendarScheduleForceSendValue, ICalendarStatus, ICalendarTransparency,
        ICalendarUserTypes, ICalendarValue, ICalendarValueType, Uri,
    },
};
use common::{DavName, auth::BuildAccessToken};
use groupware::{
    cache::GroupwareCache,
    calendar::{
        CalendarEventContent,
        event::{
            scheduling::{GuestView, ItipDispatch},
            writer::{
                AttendeeLimit, CreateOptions, DeleteOptions, EventCreate, EventWrite,
                EventWriteError, EventWriter, ItipMode, UpdateOptions,
            },
        },
    },
    scheduling::itip::ICalendarItip,
    write::WriteContext,
};
use jiff::{Timestamp, civil::DateTime};
use std::borrow::Cow;
use store::{
    ValueKey,
    write::{Archive, ArchiveBytes, now},
};
use trc::AddContext;
use types::{
    collection::{Collection, SyncCollection},
    field::CalendarEventField,
};

pub(crate) const MAX_SEQUENCE: u64 = i64::MAX as u64;
const PRODID: &str = "-//Stalwart Labs//Booking//EN";
const EVENT_PROPERTIES: usize = 14;

pub(crate) struct EventSpec<'x> {
    pub uid: &'x str,
    pub start: i64,
    pub end: i64,
    pub all_day: bool,
    pub summary: &'x str,
    pub description: Option<&'x str>,
    pub location: Option<&'x str>,
    pub status: EventStatus,
    pub sequence: u64,
    pub organizer: Person<'x>,
    pub attendees: Vec<Attendee<'x>>,
    pub conference_url: Option<&'x str>,
    pub time_zone: Option<Tz>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum EventStatus {
    Confirmed,
    Tentative,
    Cancelled,
}

pub(crate) struct Person<'x> {
    pub name: Option<&'x str>,
    pub email: &'x str,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum PartStat {
    NeedsAction,
    Accepted,
    Tentative,
}

pub(crate) struct Attendee<'x> {
    pub person: Person<'x>,
    pub partstat: PartStat,
    pub optional: bool,
    pub resource: bool,
    pub client_scheduled: bool,
    pub language: Option<&'x str>,
}

pub(crate) struct WrittenEventRef {
    pub calendar_id: u32,
    pub document_id: u32,
    pub etag: String,
}

impl EventSpec<'_> {
    pub fn render(&self, method: ICalendarMethod) -> String {
        self.build(Some(method)).to_string()
    }

    pub fn ical(&self) -> ICalendar {
        self.build(None)
    }

    fn zone(&self) -> Option<(Cow<'static, str>, DateTime, DateTime)> {
        let tz = self
            .time_zone
            .filter(|tz| !self.all_day && !tz.is_utc() && !tz.is_floating())?;
        let start = unambiguous_local(tz, self.start)?;
        let end = unambiguous_local(tz, self.end)?;
        Some((tz.name()?, start, end))
    }

    fn build(&self, method: Option<ICalendarMethod>) -> ICalendar {
        let mut calendar = ICalendarComponent::new(ICalendarComponentType::VCalendar);
        calendar.add_property(ICalendarProperty::Version, "2.0");
        calendar.add_property(ICalendarProperty::Prodid, PRODID);
        let is_message = method.is_some();
        if let Some(method) = method {
            calendar.add_property(ICalendarProperty::Method, method);
        }
        calendar.component_ids.push(1);

        let mut event = ICalendarComponent::new(ICalendarComponentType::VEvent);
        event
            .entries
            .reserve(EVENT_PROPERTIES + self.attendees.len());
        event.add_property(ICalendarProperty::Uid, clean_text(self.uid));
        event.add_dtstamp(PartialDateTime::from_utc_timestamp(now() as i64));
        let zone = self.zone();
        let has_zone = zone.is_some();
        if self.all_day {
            for (name, timestamp) in [
                (ICalendarProperty::Dtstart, self.start),
                (ICalendarProperty::Dtend, self.end),
            ] {
                event.add_property_with_params(
                    name,
                    [ICalendarParameter::value(ICalendarValueType::Date)],
                    PartialDateTime::from_date_timestamp(timestamp),
                );
            }
        } else if let Some((tz_name, start, end)) = zone {
            for (name, local) in [
                (ICalendarProperty::Dtstart, start),
                (ICalendarProperty::Dtend, end),
            ] {
                event.add_property_with_params(
                    name,
                    [ICalendarParameter::tzid(tz_name.to_string())],
                    local_date_time(local),
                );
            }
        } else {
            event.add_property(
                ICalendarProperty::Dtstart,
                PartialDateTime::from_utc_timestamp(self.start),
            );
            event.add_property(
                ICalendarProperty::Dtend,
                PartialDateTime::from_utc_timestamp(self.end),
            );
        }
        event.add_sequence(i64::try_from(self.sequence).unwrap_or(i64::MAX));
        event.add_property(ICalendarProperty::Summary, clean_text(self.summary));
        if let Some(description) = self.description.filter(|text| !text.is_empty()) {
            event.add_property(ICalendarProperty::Description, clean_text(description));
        }
        if let Some(location) = self.location.filter(|text| !text.is_empty()) {
            event.add_property(ICalendarProperty::Location, clean_text(location));
        }
        if let Some(url) = self.conference_url.filter(|url| is_safe_uri(url)) {
            event.add_property_with_params(
                ICalendarProperty::Conference,
                [
                    ICalendarParameter::feature(ICalendarFeatureType::Audio),
                    ICalendarParameter::feature(ICalendarFeatureType::Video),
                    ICalendarParameter::value(ICalendarValueType::Uri),
                ],
                Uri::Location(url.to_string()),
            );
            event.add_property(ICalendarProperty::Url, Uri::Location(url.to_string()));
        }
        event.add_property(
            ICalendarProperty::Status,
            match self.status {
                EventStatus::Confirmed => ICalendarStatus::Confirmed,
                EventStatus::Tentative => ICalendarStatus::Tentative,
                EventStatus::Cancelled => ICalendarStatus::Cancelled,
            },
        );
        event.add_property(ICalendarProperty::Transp, ICalendarTransparency::Opaque);

        let organizer = self.organizer.address();
        event.add_property_with_params(
            ICalendarProperty::Organizer,
            self.organizer.cn(),
            organizer.clone(),
        );
        event.add_property_with_params(
            ICalendarProperty::Attendee,
            [
                ICalendarParameter::cutype(ICalendarUserTypes::Individual),
                ICalendarParameter::role(ICalendarParticipationRole::Chair),
                ICalendarParameter::partstat(ICalendarParticipationStatus::Accepted),
            ]
            .into_iter()
            .chain(self.organizer.cn()),
            organizer,
        );
        for attendee in &self.attendees {
            if attendee
                .person
                .email
                .eq_ignore_ascii_case(self.organizer.email)
            {
                continue;
            }
            let (partstat, rsvp) = match attendee.partstat {
                PartStat::Accepted => (ICalendarParticipationStatus::Accepted, false),
                PartStat::Tentative => (ICalendarParticipationStatus::Tentative, false),
                PartStat::NeedsAction => (ICalendarParticipationStatus::NeedsAction, true),
            };
            let scheduling = if is_message {
                None
            } else if attendee.client_scheduled {
                Some(ICalendarParameter::schedule_agent(
                    ICalendarScheduleAgentValue::Client,
                ))
            } else if attendee.partstat != PartStat::NeedsAction {
                Some(ICalendarParameter::schedule_force_send(
                    ICalendarScheduleForceSendValue::Request,
                ))
            } else {
                None
            };
            event.add_property_with_params(
                ICalendarProperty::Attendee,
                [
                    ICalendarParameter::cutype(if attendee.resource {
                        ICalendarUserTypes::Resource
                    } else {
                        ICalendarUserTypes::Individual
                    }),
                    ICalendarParameter::role(if attendee.optional {
                        ICalendarParticipationRole::OptParticipant
                    } else {
                        ICalendarParticipationRole::ReqParticipant
                    }),
                    ICalendarParameter::partstat(partstat),
                    ICalendarParameter::rsvp(rsvp),
                ]
                .into_iter()
                .chain(scheduling)
                .chain(
                    attendee
                        .language
                        .map(|language| ICalendarParameter::language(language.to_string())),
                )
                .chain(attendee.person.cn()),
                attendee.person.address(),
            );
        }

        let mut ical = ICalendar {
            components: vec![calendar, event],
        };
        if has_zone {
            ical.add_missing_timezones();
        }
        ical
    }
}

impl Person<'_> {
    fn address(&self) -> Uri {
        Uri::Location(format!("mailto:{}", self.email))
    }

    fn cn(&self) -> Option<ICalendarParameter> {
        self.name.filter(|name| !name.is_empty()).map(|name| {
            ICalendarParameter::cn(name.replace(|ch: char| ch == '"' || ch.is_control(), ""))
        })
    }
}

impl Scheduler<'_> {
    pub(crate) async fn create_event(
        &self,
        account_id: u32,
        calendar_id: Option<u32>,
        ical: ICalendar,
        itip: ItipMode,
        skip: &[String],
    ) -> trc::Result<Option<WrittenEventRef>> {
        let account_info = self.account_info(account_id).await?;
        let mut resources = self
            .fetch_groupware_resources(account_id, account_id, SyncCollection::Calendar)
            .await
            .caused_by(trc::location!())?;
        let calendar_id = match calendar_id.filter(|id| resources.has_container_id(id)) {
            Some(calendar_id) => calendar_id,
            None => {
                let Some(calendar_id) = Box::pin(self.get_or_create_default_calendar(
                    account_info.account(),
                    account_info.account(),
                ))
                .await?
                else {
                    return Ok(None);
                };
                if !resources.has_container_id(&calendar_id) {
                    resources = self
                        .fetch_groupware_resources(account_id, account_id, SyncCollection::Calendar)
                        .await
                        .caused_by(trc::location!())?;
                }
                calendar_id
            }
        };
        let access_token = self.access_token(account_id).await?.build();
        let writer = EventWriter::new(WriteContext {
            server: self,
            access_token: &access_token,
            account_id,
            resources: &resources,
            account_info: &account_info,
        });
        let new = match writer.prepare_create(calendar_id, &ical).await {
            Ok(new) => new,
            Err(err) => return event_error(err),
        };
        match Box::pin(writer.create_with(
            new,
            EventCreate {
                name: DavName::new_with_rand_name(calendar_id).name,
                ical,
                size: None,
                itip,
            },
            CreateOptions {
                skip,
                attendee_limit: AttendeeLimit::Ignored,
                ..Default::default()
            },
        ))
        .await
        {
            Ok(written) => Ok(Some(WrittenEventRef {
                calendar_id,
                document_id: written.document_id,
                etag: written.etag,
            })),
            Err(err) => event_error(err),
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn update_event(
        &self,
        account_id: u32,
        calendar_id: u32,
        document_id: u32,
        mut ical: ICalendar,
        itip: ItipMode,
        skip: &[String],
        sequence: &mut u64,
    ) -> trc::Result<Option<WrittenEventRef>> {
        ical.strip_force_send();
        let account_info = self.account_info(account_id).await?;
        let access_token = self.access_token(account_id).await?.build();
        let resources = self
            .fetch_groupware_resources(account_id, account_id, SyncCollection::Calendar)
            .await
            .caused_by(trc::location!())?;
        let writer = EventWriter::new(WriteContext {
            server: self,
            access_token: &access_token,
            account_id,
            resources: &resources,
            account_info: &account_info,
        });
        let stored = match writer.prepare_update(calendar_id, document_id, &ical).await {
            Ok(stored) => stored,
            Err(err) => return event_error(err),
        };
        let previous =
            stored_sequence(&stored.content()?.inner.unfiltered().event).unwrap_or_default();
        if previous >= *sequence {
            *sequence = previous.saturating_add(1).min(MAX_SEQUENCE);
            set_sequence(&mut ical, *sequence);
        }
        match Box::pin(writer.update_with(
            stored,
            ical,
            UpdateOptions {
                attendee_limit: AttendeeLimit::Ignored,
                dispatch: ItipDispatch::Except {
                    mode: itip,
                    skip,
                    guests: GuestView::Full,
                },
                ..Default::default()
            },
        ))
        .await
        {
            Ok(EventWrite::Written(written)) => Ok(Some(WrittenEventRef {
                calendar_id,
                document_id,
                etag: written.etag,
            })),
            Ok(EventWrite::Unchanged) => Ok(None),
            Err(err) => event_error(err),
        }
    }

    pub(crate) async fn stored_event_sequence(
        &self,
        account_id: u32,
        document_id: u32,
    ) -> trc::Result<Option<u64>> {
        let Some(archive) = self
            .store()
            .get_value::<Archive<ArchiveBytes>>(ValueKey::property(
                account_id,
                Collection::CalendarEvent,
                document_id,
                CalendarEventField::Content,
            ))
            .await
            .caused_by(trc::location!())?
        else {
            return Ok(None);
        };
        Ok(stored_sequence(
            &archive
                .unarchive::<CalendarEventContent>()
                .caused_by(trc::location!())?
                .unfiltered()
                .event,
        ))
    }

    pub(crate) async fn stored_event_uid_starts_with(
        &self,
        account_id: u32,
        document_id: u32,
        prefix: &str,
    ) -> trc::Result<bool> {
        let Some(archive) = self
            .store()
            .get_value::<Archive<ArchiveBytes>>(ValueKey::property(
                account_id,
                Collection::CalendarEvent,
                document_id,
                CalendarEventField::Content,
            ))
            .await
            .caused_by(trc::location!())?
        else {
            return Ok(false);
        };
        Ok(archive
            .unarchive::<CalendarEventContent>()
            .caused_by(trc::location!())?
            .unfiltered()
            .event
            .uids()
            .next()
            .is_some_and(|uid| uid.starts_with(prefix)))
    }

    pub(crate) async fn delete_event(
        &self,
        account_id: u32,
        calendar_id: u32,
        document_id: u32,
        itip: ItipMode,
        skip: &[String],
    ) -> trc::Result<bool> {
        let account_info = self.account_info(account_id).await?;
        let access_token = self.access_token(account_id).await?.build();
        let resources = self
            .fetch_groupware_resources(account_id, account_id, SyncCollection::Calendar)
            .await
            .caused_by(trc::location!())?;
        let writer = EventWriter::new(WriteContext {
            server: self,
            access_token: &access_token,
            account_id,
            resources: &resources,
            account_info: &account_info,
        });
        let deletion = match writer.prepare_delete(calendar_id, document_id).await {
            Ok(deletion) => deletion,
            Err(EventWriteError::NotFound) => return Ok(false),
            Err(err) => return event_error::<()>(err).map(|_| false),
        };
        match Box::pin(writer.delete_with(
            deletion,
            DeleteOptions {
                itip,
                skip,
                ..Default::default()
            },
        ))
        .await
        {
            Ok(()) => Ok(true),
            Err(EventWriteError::NotFound) => Ok(false),
            Err(err) => event_error::<()>(err).map(|_| false),
        }
    }
}

fn stored_sequence(ical: &ArchivedICalendar) -> Option<u64> {
    ical.components
        .iter()
        .filter_map(|component| {
            component
                .property(&ICalendarProperty::Sequence)?
                .values
                .first()?
                .as_integer()
        })
        .max()
        .and_then(|sequence| u64::try_from(sequence).ok())
}

fn set_sequence(ical: &mut ICalendar, sequence: u64) {
    let sequence = ICalendarValue::Integer(i64::try_from(sequence).unwrap_or(i64::MAX));
    for entry in ical
        .components
        .iter_mut()
        .flat_map(|component| component.entries.iter_mut())
        .filter(|entry| entry.name == ICalendarProperty::Sequence)
    {
        entry.values = [sequence.clone()].into();
    }
}

fn event_error<T>(err: EventWriteError) -> trc::Result<Option<T>> {
    match err {
        EventWriteError::Store(err) => Err(err),
        err => {
            trc::event!(
                Scheduling(trc::SchedulingEvent::MessageFailed),
                Details = "Calendar event write failed",
                Reason = format!("{err:?}"),
            );
            Ok(None)
        }
    }
}

pub(crate) fn utc(timestamp: i64) -> String {
    Timestamp::from_second(timestamp)
        .map(|ts| ts.strftime("%Y%m%dT%H%M%SZ").to_string())
        .unwrap_or_default()
}

fn unambiguous_local(tz: Tz, timestamp: i64) -> Option<DateTime> {
    let local = tz
        .from_timestamp(Timestamp::from_second(timestamp).ok()?)
        .naive_local();
    tz.from_local(local)
        .is_some_and(|zoned| zoned.timestamp() == timestamp)
        .then_some(local)
}

fn local_date_time(local: DateTime) -> PartialDateTime {
    PartialDateTime {
        year: u16::try_from(local.year()).ok(),
        month: u8::try_from(local.month()).ok(),
        day: u8::try_from(local.day()).ok(),
        hour: u8::try_from(local.hour()).ok(),
        minute: u8::try_from(local.minute()).ok(),
        second: u8::try_from(local.second()).ok(),
        ..Default::default()
    }
}

fn clean_text(text: &str) -> String {
    text.chars()
        .filter(|ch| *ch == '\n' || !ch.is_control())
        .collect()
}

fn is_safe_uri(url: &str) -> bool {
    (url.starts_with("https://") || url.starts_with("http://"))
        && !url
            .bytes()
            .any(|ch| ch.is_ascii_control() || ch == b' ' || ch == b'"')
}

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../stalwart-tests/unit/scheduling/src/event/tests.rs"]
mod tests;
