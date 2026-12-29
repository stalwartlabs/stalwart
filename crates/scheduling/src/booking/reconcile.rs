/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::{lease::BookingLease, push_history};
use crate::{
    Scheduler,
    objects::{Loaded, Saved},
};
use groupware::calendar::CalendarEventContent;
use registry::{
    schema::{
        enums::{BookingActor, BookingHistoryAction, BookingStatus},
        structs::{Booking, BookingCancellation, BookingHistoryEntry, BookingPage},
    },
    types::datetime::UTCDateTime,
};
use store::{
    ValueKey,
    write::{Archive, ArchiveBytes},
};
use trc::AddContext;
use types::{collection::Collection, field::CalendarEventField};

enum EventState {
    Moved { start: i64, end: i64 },
    Deleted,
}

impl Scheduler<'_> {
    pub(crate) async fn reconcile_booking(
        &self,
        booking: Loaded<Booking>,
        page: Option<&BookingPage>,
        now: u64,
        lease: BookingLease,
    ) -> trc::Result<Loaded<Booking>> {
        if !matches!(
            booking.object.status,
            BookingStatus::Confirmed
                | BookingStatus::RescheduleRequested
                | BookingStatus::AwaitingApproval
        ) {
            return Ok(booking);
        }
        let item = &booking.object;
        let (Some(account), Some(document), Some(uid)) = (
            item.event_account_id,
            item.event_id,
            item.event_uid.as_deref(),
        ) else {
            return Ok(booking);
        };
        let state = match self
            .store()
            .get_value::<Archive<ArchiveBytes>>(ValueKey::property(
                account.document_id(),
                Collection::CalendarEvent,
                document.document_id(),
                CalendarEventField::Content,
            ))
            .await
            .caused_by(trc::location!())?
        {
            Some(archive) => {
                let content = archive
                    .unarchive::<CalendarEventContent>()
                    .caused_by(trc::location!())?;
                if !content
                    .unfiltered()
                    .event
                    .uids()
                    .any(|event_uid| event_uid == uid)
                {
                    EventState::Deleted
                } else {
                    match content.unfiltered().event_range() {
                        Some((start, duration))
                            if start != item.start.timestamp()
                                || start + i64::from(duration) != item.end.timestamp() =>
                        {
                            EventState::Moved {
                                start,
                                end: start + i64::from(duration),
                            }
                        }
                        _ => return Ok(booking),
                    }
                }
            }
            None => EventState::Deleted,
        };
        Box::pin(self.adopt_event_state(booking, page, state, now, lease)).await
    }

    async fn adopt_event_state(
        &self,
        booking: Loaded<Booking>,
        page: Option<&BookingPage>,
        state: EventState,
        now: u64,
        lease: BookingLease,
    ) -> trc::Result<Loaded<Booking>> {
        let item = &booking.object;
        let loaded;
        let page = match page {
            Some(page) => page,
            None => {
                let Some(page_id) = item.page_id else {
                    return Ok(booking);
                };
                let Some(page) = self.load::<BookingPage>(page_id).await? else {
                    return Ok(booking);
                };
                loaded = page;
                &loaded.object
            }
        };
        let account_id = item.event_account_id;
        let at = UTCDateTime::from_timestamp(now as i64);
        let mut updated = item.clone();
        let moved = matches!(state, EventState::Moved { .. });
        match state {
            EventState::Moved { start, end } => {
                updated.previous_start = Some(item.start);
                updated.start = UTCDateTime::from_timestamp(start);
                updated.end = UTCDateTime::from_timestamp(end);
                push_history(
                    &mut updated.history,
                    BookingHistoryEntry {
                        at,
                        actor: BookingActor::Host,
                        action: BookingHistoryAction::Rescheduled,
                        account_id,
                        note: None,
                    },
                );
            }
            EventState::Deleted => {
                updated.status = BookingStatus::Cancelled;
                updated.cancellation = Some(BookingCancellation {
                    at,
                    by: BookingActor::Host,
                    reason: None,
                    message: None,
                });
                updated.calendar_id = None;
                updated.event_id = None;
                updated.event_account_id = None;
                updated.event_etag = None;
                push_history(
                    &mut updated.history,
                    BookingHistoryEntry {
                        at,
                        actor: BookingActor::Host,
                        action: BookingHistoryAction::Cancelled,
                        account_id,
                        note: None,
                    },
                );
            }
        }
        updated.purge_at = self.purge_at(page, &updated);
        let id = booking.id;
        let acquired = match lease {
            BookingLease::Held => None,
            BookingLease::Acquire => match self.acquire_booking_lease(id.id()).await? {
                Some(acquired) => Some(acquired),
                None => return Ok(booking),
            },
        };
        let written = self.save(booking, updated).await;
        if let Some(acquired) = acquired {
            acquired.release().await;
        }
        let written = written?;
        match written.saved {
            Saved::Done => {
                if moved {
                    self.schedule_booking_tasks(id, &written.new, page, now)
                        .await;
                }
                Ok(self.load_fresh::<Booking>(id).await?.unwrap_or(Loaded {
                    id,
                    revision: 0,
                    object: written.new,
                }))
            }
            Saved::Conflict => self.load_fresh::<Booking>(id).await?.ok_or_else(|| {
                trc::StoreEvent::NotFound
                    .into_err()
                    .caused_by(trc::location!())
            }),
        }
    }
}
