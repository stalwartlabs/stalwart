/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::{
    page::location_key,
    plan::{secs, session_uid_prefix},
    view::location_text,
};
use crate::{
    Scheduler,
    api::{ApiError, ApiResult},
    event::{Attendee, EventSpec, EventStatus, MAX_SEQUENCE, PartStat, Person, WrittenEventRef},
    objects::{Loaded, Saved, Written},
    resolve::Site,
    schedule::resolve_tz,
    video::{RoomSchedule, RoomTeardown},
};
use calcard::icalendar::ICalendarMethod;
use common::{auth::link_token::VideoSource, i18n};
use groupware::calendar::{
    booking::{BookingLock, ResourceBookingHandler},
    write::ItipMode,
};
use registry::{
    schema::{
        enums::{
            BookingEmailVerification, BookingHistoryAction, BookingHostRole, BookingInvitationMode,
            BookingStatus, FormQuestionKind, TaskBookingTimeoutKind,
        },
        structs::{
            Booking, BookingKind, BookingLocation, BookingPage, ConferenceRoom, ConferenceSetting,
            Task, TaskBookingMessage, TaskBookingTimeout, TaskStatus,
        },
    },
    types::{EnumImpl, datetime::UTCDateTime},
};
use std::{fmt::Write, slice};
use store::{
    rand::{RngExt, rng},
    write::{BatchBuilder, now},
};
use types::id::Id;

const LINK_USE_ATTEMPTS: usize = 3;
const SEQUENCE_EPOCH: u64 = 1_767_225_600;

pub(crate) struct EmailSite {
    pub base_url: String,
    pub site: Site,
    pub calendar_id: Option<Id>,
}

pub(crate) struct Commit<'x> {
    pub page: &'x Loaded<BookingPage>,
    pub email_site: &'x EmailSite,
    pub event_account: u32,
    pub booking: Booking,
    pub existing: Option<Loaded<Booking>>,
    pub delivery: BookerDelivery<'x>,
}

#[derive(Clone, Copy)]
pub(crate) enum BookerDelivery<'x> {
    Notice,
    Departing(&'x Booking),
    Itip,
}

impl BookerDelivery<'_> {
    pub fn is_notice(self) -> bool {
        matches!(self, BookerDelivery::Notice)
    }
}

pub(crate) struct Committed {
    pub id: Id,
    pub booking: Booking,
    pub booker_ics: Option<String>,
}

pub(crate) struct BookingEvent {
    pub written: WrittenEventRef,
    pub created: bool,
    pub account_id: u32,
    pub uid: String,
    pub booker_ics: Option<String>,
    pub conference: ConferenceUpdate,
}

pub(crate) enum ConferenceUpdate {
    Keep,
    Set(ConferenceRoom),
    Created(ConferenceRoom),
    Clear,
}

impl BookingEvent {
    pub fn apply(self, booking: &mut Booking) -> Option<String> {
        booking.calendar_id = Some(Id::from(self.written.calendar_id));
        booking.event_id = Some(Id::from(self.written.document_id));
        booking.event_account_id = Some(Id::from(self.account_id));
        booking.event_etag = Some(self.written.etag);
        booking.event_uid = Some(self.uid);
        match self.conference {
            ConferenceUpdate::Keep => {}
            ConferenceUpdate::Set(room) | ConferenceUpdate::Created(room) => {
                booking.conference = Some(room)
            }
            ConferenceUpdate::Clear => booking.conference = None,
        }
        self.booker_ics
    }

    pub fn created_room(&self) -> Option<ConferenceRoom> {
        match &self.conference {
            ConferenceUpdate::Created(room) => Some(room.clone()),
            _ => None,
        }
    }
}

struct EventRef<'x> {
    account_id: u32,
    calendar_id: u32,
    document_id: u32,
    uid: &'x str,
    etag: Option<&'x str>,
}

impl<'x> EventRef<'x> {
    fn of(booking: &'x Booking) -> Option<Self> {
        Some(EventRef {
            account_id: booking.event_account_id?.document_id(),
            calendar_id: booking.calendar_id?.document_id(),
            document_id: booking.event_id?.document_id(),
            uid: booking.event_uid.as_deref()?,
            etag: booking.event_etag.as_deref(),
        })
    }
}

struct HostAttendee {
    name: String,
    email: String,
    optional: bool,
}

impl Scheduler<'_> {
    pub(crate) async fn commit_booking(
        &self,
        commit: Commit<'_>,
        now: u64,
    ) -> ApiResult<Committed> {
        let Commit {
            page,
            email_site,
            event_account,
            mut booking,
            existing,
            delivery,
        } = commit;
        let status = booking.status;
        let wants_event = match status {
            BookingStatus::Confirmed | BookingStatus::RescheduleRequested => true,
            BookingStatus::AwaitingApproval => page.object.confirmation.block_while_pending,
            _ => false,
        };
        if is_counted(status)
            && existing
                .as_ref()
                .is_none_or(|existing| !is_counted(existing.object.status))
            && let Some(name) = &booking.private_link
        {
            self.consume_private_link(page.id, name, now).await?;
        }

        let booking_id = existing.as_ref().map_or_else(
            || Id::from(self.registry().assign_id()),
            |existing| existing.id,
        );
        let is_new = existing.is_none();
        let confirms = status == BookingStatus::Confirmed
            && existing
                .as_ref()
                .is_none_or(|existing| existing.object.status != BookingStatus::Confirmed);
        let mut booker_ics = None;
        let mut created = None;
        let mut created_room = None;
        if wants_event {
            let event = self
                .write_booking_event(
                    page,
                    email_site,
                    event_account,
                    &booking,
                    booking_id,
                    delivery,
                )
                .await?;
            if event.created {
                created = Some((event.written.calendar_id, event.written.document_id));
            }
            created_room = event.created_room();
            booker_ics = event.apply(&mut booking);
        }
        booking.notify_booker = true;

        booking.purge_at = self.purge_at(&page.object, &booking);
        let result = match existing {
            Some(existing) => match self.save(existing, booking).await {
                Ok(Written {
                    saved: Saved::Done,
                    new,
                    ..
                }) => Ok(new),
                Ok(Written {
                    saved: Saved::Conflict,
                    ..
                }) => Err(ApiError::NotAvailable),
                Err(err) => Err(err.into()),
            },
            None => self
                .insert_with_id(booking_id, booking)
                .await
                .map_err(Into::into),
        };
        match result {
            Ok(booking) => {
                let account_id = booking.account_id.document_id();
                if is_new {
                    trc::event!(
                        Scheduling(trc::SchedulingEvent::BookingCreated),
                        AccountId = account_id,
                        Id = booking_id.id(),
                    );
                }
                if confirms {
                    trc::event!(
                        Scheduling(trc::SchedulingEvent::BookingConfirmed),
                        AccountId = account_id,
                        Id = booking_id.id(),
                    );
                }
                Ok(Committed {
                    id: booking_id,
                    booking,
                    booker_ics,
                })
            }
            Err(err) => {
                if let Some((calendar_id, document_id)) = created
                    && let Err(err) = self
                        .delete_event(
                            event_account,
                            calendar_id,
                            document_id,
                            ItipMode::Suppress,
                            &[],
                        )
                        .await
                {
                    trc::error!(err.caused_by(trc::location!()));
                }
                if let Some(room) = &created_room {
                    self.discard_room(room).await;
                }
                Err(err)
            }
        }
    }

    pub(crate) async fn write_booking_event(
        &self,
        page: &Loaded<BookingPage>,
        email_site: &EmailSite,
        event_account: u32,
        booking: &Booking,
        booking_id: Id,
        delivery: BookerDelivery<'_>,
    ) -> ApiResult<BookingEvent> {
        let page_id = page.id;
        let page = &page.object;
        let start = booking.start.timestamp();
        let session = matches!(page.kind, BookingKind::Group(_));
        let client_scheduled = is_client_scheduled(page);
        let tentative = booking.status == BookingStatus::AwaitingApproval;

        let (organizer_name, organizer_email) = self.organizer(event_account, email_site).await?;
        let mut hosts = Vec::with_capacity(booking.host_ids.len());
        if !matches!(page.kind, BookingKind::Resource(_)) {
            for id in booking.host_ids.iter() {
                let account_id = id.document_id();
                if account_id == event_account {
                    continue;
                }
                let Some(email) = self
                    .account_info(account_id)
                    .await?
                    .addresses()
                    .first()
                    .cloned()
                else {
                    continue;
                };
                hosts.push(HostAttendee {
                    name: self.account_display_name(account_id).await?,
                    email,
                    optional: page.hosts.values().any(|host| {
                        host.account_id == *id && host.role == BookingHostRole::Optional
                    }),
                });
            }
        }
        let locale = match booking.locale {
            Some(locale) => i18n::locale_or_default(locale.as_str()),
            None => i18n::locale_or_default(
                self.account_info(page.account_id.document_id())
                    .await?
                    .locale()
                    .as_str(),
            ),
        };
        let description = event_description(locale, page, booking);
        let location = booking.location.as_ref().and_then(|choice| {
            page.locations
                .values()
                .find(|location| location_key(location) == choice.key)
                .and_then(|location| location_text(location, choice.value.as_deref()).1)
        });

        let others = if session {
            self.session_bookings(page_id, start, Some(booking_id), now() as i64)
                .await?
        } else {
            Vec::new()
        };
        let current = EventRef::of(booking).filter(|current| current.account_id == event_account);
        let existing =
            current.or_else(|| others.iter().find_map(|other| EventRef::of(&other.object)));
        let uid = match &existing {
            Some(existing) => existing.uid.to_string(),
            None if session => format!("{}{start}", session_uid_prefix(page_id)),
            None => format!(
                "stalwart-booking-{:016x}@{}",
                rng().random::<u64>(),
                email_site.site.domain_name
            ),
        };
        let conference = match (video_setting(page, booking), &booking.conference) {
            (None, Some(_)) => ConferenceUpdate::Clear,
            (None, None) | (Some(_), Some(_)) => ConferenceUpdate::Keep,
            (Some(setting), None) => match others
                .iter()
                .find_map(|other| other.object.conference.clone())
            {
                Some(room) => ConferenceUpdate::Set(room),
                None => {
                    let source = if session {
                        VideoSource::Session {
                            page_id: page_id.id(),
                            start: u64::try_from(start).unwrap_or_default(),
                        }
                    } else {
                        VideoSource::Booking(booking_id.id())
                    };
                    match self
                        .assign_room(
                            setting,
                            event_account,
                            &email_site.base_url,
                            source,
                            &RoomSchedule {
                                title: &page.name,
                                start,
                                end: booking.end.timestamp(),
                            },
                        )
                        .await?
                    {
                        Some(room) => ConferenceUpdate::Created(room),
                        None => ConferenceUpdate::Keep,
                    }
                }
            },
        };
        let sequence = if existing.is_none() && session {
            event_sequence()
        } else {
            0
        };
        let summary = event_summary(page, booking);
        let conference_url = match &conference {
            ConferenceUpdate::Keep => booking.conference.as_ref(),
            ConferenceUpdate::Set(room) | ConferenceUpdate::Created(room) => Some(room),
            ConferenceUpdate::Clear => None,
        }
        .and_then(|conference| conference.join_url.as_deref());
        let organizer = || Person {
            name: Some(organizer_name.as_str()),
            email: organizer_email.as_str(),
        };
        let host_count = hosts.len();
        let host_attendees = hosts.iter().map(|host| Attendee {
            person: Person {
                name: Some(host.name.as_str()),
                email: host.email.as_str(),
            },
            partstat: PartStat::Accepted,
            optional: host.optional,
            resource: false,
            client_scheduled: false,
            language: None,
        });

        let mut spec = EventSpec {
            uid: uid.as_str(),
            start,
            end: booking.end.timestamp(),
            all_day: false,
            summary: summary.as_str(),
            description: (!session).then_some(description.as_str()),
            location: location.as_deref().or(conference_url),
            status: if tentative {
                EventStatus::Tentative
            } else {
                EventStatus::Confirmed
            },
            sequence,
            organizer: organizer(),
            attendees: host_attendees
                .chain(
                    others
                        .iter()
                        .filter(|other| other.object.event_id.is_some())
                        .flat_map(|other| booker_attendees(&other.object, client_scheduled)),
                )
                .chain(booker_attendees(booking, client_scheduled))
                .collect(),
            conference_url,
            time_zone: booking
                .time_zone
                .map(|time_zone| resolve_tz(Some(time_zone))),
        };
        let ical = spec.ical();

        let itip = if tentative || !booking.notify_booker {
            ItipMode::Suppress
        } else if session {
            ItipMode::SendToChanged
        } else {
            ItipMode::Send
        };
        let skip = self.booker_skip(delivery, page, booking).await;
        let result = match &existing {
            Some(existing) => self
                .update_event(
                    existing.account_id,
                    existing.calendar_id,
                    existing.document_id,
                    ical,
                    itip,
                    skip,
                    &mut spec.sequence,
                )
                .await
                .map(|written| {
                    Some((
                        written.unwrap_or_else(|| WrittenEventRef {
                            calendar_id: existing.calendar_id,
                            document_id: existing.document_id,
                            etag: existing.etag.unwrap_or_default().to_string(),
                        }),
                        false,
                    ))
                }),
            None => {
                let calendar_id = page
                    .availability
                    .target_calendar_id
                    .or(email_site.calendar_id)
                    .filter(|_| event_account == page.account_id.document_id())
                    .map(|id| id.document_id());
                self.create_event(event_account, calendar_id, ical, itip, skip)
                    .await
                    .map(|written| written.map(|written| (written, true)))
            }
        };
        let written = result.map_err(ApiError::from).and_then(|written| {
            written.ok_or_else(|| {
                ApiError::Server(
                    trc::StoreEvent::UnexpectedError
                        .into_err()
                        .details("Calendar event write failed")
                        .caused_by(trc::location!()),
                )
            })
        });
        let (written, created) = match written {
            Ok(written) => written,
            Err(err) => {
                if let ConferenceUpdate::Created(room) = &conference {
                    self.discard_room(room).await;
                }
                return Err(err);
            }
        };

        let booker_ics = (delivery.is_notice()
            && !tentative
            && (client_scheduled || !skip.is_empty()))
        .then(|| {
            if session {
                spec.attendees.truncate(host_count);
                spec.attendees
                    .extend(booker_attendees(booking, client_scheduled));
            }
            spec.description = Some(description.as_str());
            spec.render(ICalendarMethod::Request)
        });
        let account_id = existing
            .as_ref()
            .map_or(event_account, |existing| existing.account_id);
        Ok(BookingEvent {
            written,
            created,
            account_id,
            uid,
            booker_ics,
            conference,
        })
    }

    pub(crate) async fn booker_skip<'x>(
        &self,
        delivery: BookerDelivery<'x>,
        page: &BookingPage,
        booking: &'x Booking,
    ) -> &'x [String] {
        let skipped = match delivery {
            _ if is_client_scheduled(page) => return &[],
            BookerDelivery::Notice => booking,
            BookerDelivery::Departing(departing) => departing,
            BookerDelivery::Itip => return &[],
        };
        match self.rcpt_id_from_email(&skipped.booker_email).await {
            Ok(None) => slice::from_ref(&skipped.booker_email),
            Ok(Some(_)) => &[],
            Err(err) => {
                trc::error!(err.caused_by(trc::location!()));
                &[]
            }
        }
    }

    pub(crate) async fn cancel_ics(
        &self,
        page: &BookingPage,
        email_site: &EmailSite,
        previous: &Booking,
    ) -> Option<String> {
        if !matches!(
            previous.status,
            BookingStatus::Confirmed | BookingStatus::RescheduleRequested
        ) || (!is_client_scheduled(page)
            && self
                .rcpt_id_from_email(&previous.booker_email)
                .await
                .is_ok_and(|local| local.is_some()))
        {
            return None;
        }
        let uid = previous.event_uid.as_deref()?;
        let event_account = previous.event_account_id?.document_id();
        let (name, email) = match self.organizer(event_account, email_site).await {
            Ok(organizer) => organizer,
            Err(err) => {
                trc::error!(err.caused_by(trc::location!()));
                return None;
            }
        };
        let stored = match previous.event_id {
            Some(document_id) => self
                .stored_event_sequence(event_account, document_id.document_id())
                .await
                .unwrap_or_else(|err| {
                    trc::error!(err.caused_by(trc::location!()));
                    None
                }),
            None => None,
        };
        let summary = event_summary(page, previous);
        Some(
            EventSpec {
                uid,
                start: previous.start.timestamp(),
                end: previous.end.timestamp(),
                all_day: false,
                summary: summary.as_str(),
                description: None,
                location: None,
                status: EventStatus::Cancelled,
                sequence: cancel_sequence(stored),
                organizer: Person {
                    name: Some(name.as_str()),
                    email: email.as_str(),
                },
                attendees: booker_attendees(previous, true).collect(),
                conference_url: None,
                time_zone: previous
                    .time_zone
                    .map(|time_zone| resolve_tz(Some(time_zone))),
            }
            .render(ICalendarMethod::Cancel),
        )
    }

    async fn organizer(
        &self,
        event_account: u32,
        email_site: &EmailSite,
    ) -> trc::Result<(String, String)> {
        let name = self.account_display_name(event_account).await?;
        let email = match self.account_info(event_account).await?.addresses().first() {
            Some(address) => address.clone(),
            None => format!(
                "{}@{}",
                self.core.groupware.scheduling.booking.from_local_part, email_site.site.domain_name
            ),
        };
        Ok((name, email))
    }

    pub(crate) async fn event_lock(
        &self,
        page: &BookingPage,
        event_account: u32,
    ) -> trc::Result<Option<BookingLock<'_>>> {
        match page.kind {
            BookingKind::Resource(_) | BookingKind::Group(_) => {
                self.lock_resource_booking(event_account).await.map(Some)
            }
            _ => Ok(None),
        }
    }

    async fn consume_private_link(&self, page_id: Id, name: &str, now: u64) -> ApiResult<()> {
        for _ in 0..LINK_USE_ATTEMPTS {
            let page = self
                .load_fresh::<BookingPage>(page_id)
                .await?
                .ok_or(ApiError::NotAvailable)?;
            let Some(link) = page.object.private_links.get(name) else {
                return Err(ApiError::NotAvailable);
            };
            if link.max_uses == 0 {
                return Ok(());
            }
            if link.uses >= link.max_uses
                || link
                    .expires_at
                    .is_some_and(|expires| expires.timestamp() <= now as i64)
            {
                return Err(ApiError::NotAvailable);
            }
            let mut updated = page.object.clone();
            if let Some(link) = updated.private_links.get_mut(&name.to_string()) {
                link.uses += 1;
            }
            if let Saved::Done = self.save(page, updated).await?.saved {
                return Ok(());
            }
        }
        Err(ApiError::BOOKED)
    }

    pub(crate) async fn schedule_booking_tasks(
        &self,
        id: Id,
        booking: &Booking,
        page: &BookingPage,
        now: u64,
    ) {
        let config = &self.core.groupware.scheduling.booking;
        let account_id = booking.account_id;
        let task = match booking.status {
            BookingStatus::AwaitingVerification => {
                let lifetime = match page.form.verify_email {
                    BookingEmailVerification::Link => config.link_expiry,
                    _ => config.code_expiry,
                };
                Some(Task::BookingTimeout(TaskBookingTimeout {
                    timeout: TaskBookingTimeoutKind::Verification,
                    account_id,
                    document_id: id,
                    status: TaskStatus::at(booking.created_at.timestamp() + secs(lifetime)),
                }))
            }
            BookingStatus::AwaitingApproval => {
                let window = page
                    .confirmation
                    .approval_window
                    .map_or(config.approval_window, |window| window.as_secs());
                Some(Task::BookingTimeout(TaskBookingTimeout {
                    timeout: TaskBookingTimeoutKind::Approval,
                    account_id,
                    document_id: id,
                    status: TaskStatus::at(
                        entered_at(
                            booking,
                            &[
                                BookingHistoryAction::Created,
                                BookingHistoryAction::Verified,
                            ],
                            now,
                        ) + secs(window),
                    ),
                }))
            }
            BookingStatus::RescheduleRequested => Some(Task::BookingTimeout(TaskBookingTimeout {
                timeout: TaskBookingTimeoutKind::Reschedule,
                account_id,
                document_id: id,
                status: TaskStatus::at(
                    (entered_at(booking, &[BookingHistoryAction::RescheduleRequested], now)
                        + secs(config.reschedule_request_expiry))
                    .min(booking.start.timestamp()),
                ),
            })),
            BookingStatus::Confirmed => {
                let start = booking.start.timestamp();
                page.reminders
                    .values()
                    .map(|reminder| (start - secs(reminder.offset.as_secs()), reminder))
                    .filter(|(due, _)| *due > now as i64)
                    .min_by_key(|(due, _)| *due)
                    .map(|(due, reminder)| {
                        Task::BookingMessage(TaskBookingMessage {
                            reminder: reminder.key.clone(),
                            start: UTCDateTime::from_timestamp(start),
                            account_id,
                            document_id: id,
                            status: TaskStatus::at(due),
                        })
                    })
            }
            _ => None,
        };
        if let Some(task) = task {
            let mut batch = BatchBuilder::new();
            batch.schedule_task(task);
            if let Err(err) = self.commit_batch(batch).await {
                trc::error!(err.caused_by(trc::location!()));
            }
        }
    }
}

pub(crate) struct RenewedRoom {
    pub room: ConferenceRoom,
    pub replaced: RoomTeardown,
}

impl Scheduler<'_> {
    pub(crate) async fn renew_timed_room(
        &self,
        page: &BookingPage,
        booking: &mut Booking,
        booking_id: Id,
        event_account: u32,
        base_url: &str,
    ) -> trc::Result<Option<RenewedRoom>> {
        let (Some(setting), Some(room)) = (video_setting(page, booking), &booking.conference)
        else {
            return Ok(None);
        };
        let Some(replaced) = self.replaced_room(room).await? else {
            return Ok(None);
        };
        let Some(mut renewed) = self
            .assign_room(
                setting,
                event_account,
                base_url,
                VideoSource::Booking(booking_id.id()),
                &RoomSchedule {
                    title: &page.name,
                    start: booking.start.timestamp(),
                    end: booking.end.timestamp(),
                },
            )
            .await?
        else {
            return Ok(None);
        };
        if renewed.provider_id.is_some()
            && let Some(previous) = booking.conference.take()
        {
            renewed.join_url = previous.join_url;
            renewed.host_url = previous.host_url;
        }
        booking.conference = Some(renewed.clone());
        Ok(Some(RenewedRoom {
            room: renewed,
            replaced,
        }))
    }
}

fn video_setting<'x>(page: &'x BookingPage, booking: &Booking) -> Option<&'x ConferenceSetting> {
    let key = booking.location.as_ref()?.key.as_str();
    page.locations.values().find_map(|location| match location {
        BookingLocation::Video(video) if video.key == key => Some(&video.conference),
        _ => None,
    })
}

pub(crate) fn is_client_scheduled(page: &BookingPage) -> bool {
    matches!(page.kind, BookingKind::Group(_))
        || page.confirmation.invitation_mode == BookingInvitationMode::Email
}

pub(crate) fn event_sequence() -> u64 {
    now().saturating_sub(SEQUENCE_EPOCH)
}

pub(crate) fn cancel_sequence(stored: Option<u64>) -> u64 {
    stored
        .map_or_else(event_sequence, |stored| stored.saturating_add(1))
        .min(MAX_SEQUENCE)
}

fn event_summary(page: &BookingPage, booking: &Booking) -> String {
    if matches!(page.kind, BookingKind::Group(_)) {
        page.name.clone()
    } else {
        format!("{} ({})", page.name, booking.booker_name)
    }
}

fn entered_at(booking: &Booking, actions: &[BookingHistoryAction], now: u64) -> i64 {
    booking
        .history
        .0
        .inner
        .iter()
        .rev()
        .map(|entry| &entry.value)
        .find(|entry| actions.contains(&entry.action))
        .map_or(now as i64, |entry| entry.at.timestamp())
}

fn is_counted(status: BookingStatus) -> bool {
    matches!(
        status,
        BookingStatus::Confirmed
            | BookingStatus::AwaitingApproval
            | BookingStatus::RescheduleRequested
    )
}

fn booker_attendees(
    booking: &Booking,
    client_scheduled: bool,
) -> impl Iterator<Item = Attendee<'_>> {
    let language = booking.locale.map(|locale| locale.as_str());
    std::iter::once(Attendee {
        person: Person {
            name: Some(booking.booker_name.as_str()),
            email: booking.booker_email.as_str(),
        },
        partstat: PartStat::Accepted,
        optional: false,
        resource: false,
        client_scheduled,
        language,
    })
    .chain(booking.guests.iter().map(move |guest| Attendee {
        person: Person {
            name: None,
            email: guest.as_str(),
        },
        partstat: PartStat::NeedsAction,
        optional: false,
        resource: false,
        client_scheduled,
        language,
    }))
}

fn event_description(locale: &i18n::Locale, page: &BookingPage, booking: &Booking) -> String {
    let mut out = String::with_capacity(256);
    let _ = writeln!(
        out,
        "{}: {} <{}>",
        locale.scheduling_label_booked_by, booking.booker_name, booking.booker_email
    );
    if let Some(phone) = &booking.booker_phone {
        let _ = writeln!(out, "{}: {phone}", locale.scheduling_label_phone);
    }
    if !booking.guests.is_empty() {
        let _ = write!(out, "{}: ", locale.scheduling_label_guests);
        for (index, guest) in booking.guests.iter().enumerate() {
            if index > 0 {
                out.push_str(", ");
            }
            out.push_str(guest);
        }
        out.push('\n');
    }
    for answer in booking.answers.values() {
        let Some(question) = page.form.questions.values().find(|question| {
            question.key == answer.key
                && !question.hosts_only
                && (booking.guests.is_empty()
                    || matches!(
                        question.kind,
                        FormQuestionKind::SingleChoice
                            | FormQuestionKind::MultipleChoice
                            | FormQuestionKind::Dropdown
                            | FormQuestionKind::Checkbox
                            | FormQuestionKind::Number
                            | FormQuestionKind::Date
                    ))
        }) else {
            continue;
        };
        let _ = write!(out, "{}: ", question.label);
        for (index, value) in answer.values.iter().enumerate() {
            if index > 0 {
                out.push_str(", ");
            }
            out.push_str(value);
        }
        out.push('\n');
    }
    if let Some(description) = page.description.as_deref().filter(|text| !text.is_empty()) {
        out.push('\n');
        out.push_str(description);
    }
    out
}
