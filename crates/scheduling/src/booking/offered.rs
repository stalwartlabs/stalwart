/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::{
    book::{booking_assignee, has_offered_times},
    plan::{Computed, Probe},
};
use crate::{Scheduler, busy::Freshness};
use common::Server;
use registry::schema::{
    enums::BookingStatus,
    structs::{Booking, BookingKind, BookingPage},
};
use std::slice;
use store::write::now;
use types::id::Id;

const MINUTE: i64 = 60;
const DURATION_SHIFT: u32 = 16;
const START_SHIFT: u32 = 32;
const NO_SEATS: u16 = u16::MAX;
const MAX_SEATS: u16 = u16::MAX - 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SlotId {
    start_minute: u32,
    duration_minutes: u16,
    seats: u16,
}

impl SlotId {
    pub fn from_id(id: Id) -> Option<Self> {
        let raw = id.id();
        let slot = SlotId {
            start_minute: (raw >> START_SHIFT) as u32,
            duration_minutes: (raw >> DURATION_SHIFT) as u16,
            seats: raw as u16,
        };
        (slot.duration_minutes > 0).then_some(slot)
    }

    pub fn to_id(self) -> Id {
        Id::new(
            (u64::from(self.start_minute) << START_SHIFT)
                | (u64::from(self.duration_minutes) << DURATION_SHIFT)
                | u64::from(self.seats),
        )
    }

    pub fn start(self) -> i64 {
        i64::from(self.start_minute) * MINUTE
    }

    pub fn end(self) -> i64 {
        self.start() + i64::from(self.duration_minutes) * MINUTE
    }

    pub fn seats_left(self) -> Option<u64> {
        (self.seats != NO_SEATS).then_some(u64::from(self.seats))
    }
}

#[derive(Debug, Clone, Copy)]
pub struct SlotDuration(u16);

impl SlotDuration {
    pub fn from_secs(secs: u64) -> Option<Self> {
        secs.is_multiple_of(MINUTE as u64)
            .then(|| u16::try_from(secs / MINUTE as u64).ok())
            .flatten()
            .filter(|minutes| *minutes > 0)
            .map(SlotDuration)
    }

    fn secs(self) -> i64 {
        i64::from(self.0) * MINUTE
    }
}

pub struct SlotRequest<'x> {
    pub from: i64,
    pub to: i64,
    pub duration: SlotDuration,
    pub exclude_booking: Option<(Id, &'x Booking)>,
}

#[derive(Debug, Clone, Copy)]
pub enum SlotRefusal {
    Template,
    RangeTooLarge,
    DurationNotOffered,
    BookingOfOtherPage,
}

pub async fn offered_slots(
    server: &Server,
    page_id: Id,
    page: &BookingPage,
    request: SlotRequest<'_>,
) -> trc::Result<Result<Vec<SlotId>, SlotRefusal>> {
    if page.is_template {
        return Ok(Err(SlotRefusal::Template));
    }
    let max_range =
        i64::try_from(server.core.groupware.scheduling.booking.max_slot_range).unwrap_or(i64::MAX);
    if request.to <= request.from || request.to - request.from > max_range {
        return Ok(Err(SlotRefusal::RangeTooLarge));
    }
    let booking = request.exclude_booking;
    if booking.is_some_and(|(_, booking)| booking.page_id != Some(page_id)) {
        return Ok(Err(SlotRefusal::BookingOfOtherPage));
    }
    let duration = request.duration.secs();
    let keeps_length = booking.is_some_and(|(_, booking)| {
        booking.end.timestamp() - booking.start.timestamp() == duration
    });
    if !keeps_length
        && !page
            .durations
            .values()
            .any(|length| i64::try_from(length.length.as_secs()).ok() == Some(duration))
    {
        return Ok(Err(SlotRefusal::DurationNotOffered));
    }

    let scheduler = Scheduler(server);
    let Some(profile) = scheduler.profile_of_account(page.account_id).await? else {
        return Ok(Ok(Vec::new()));
    };
    let now = i64::try_from(now()).unwrap_or(i64::MAX);
    let plan = scheduler
        .booking_plan(page_id, &profile.object, page, now)
        .await?;
    let notice_from = match booking {
        Some((_, booking)) if booking.status == BookingStatus::AwaitingApproval => {
            booking.created_at.timestamp().min(now)
        }
        _ => now,
    };
    let Some(window) = plan.window(request.from, request.to - 1, duration, now, notice_from) else {
        return Ok(Ok(Vec::new()));
    };
    let exclude_uid = booking.and_then(|(_, booking)| booking.event_uid.as_deref());
    let probe = Probe {
        only: booking.and_then(|(_, booking)| booking_assignee(page, &plan, booking)),
        offered: &[],
        exclude_uids: exclude_uid.as_slice(),
        exclude_booking: booking.map(|(id, _)| id),
        freshness: Freshness::Cached,
        caps: true,
    };
    let computed = scheduler.compute_slots(&plan, &window, &probe, now).await?;

    let group_seats = match &page.kind {
        BookingKind::Group(group) => Some(plan.max_seats.unwrap_or(group.max_seats)),
        _ => None,
    };
    let mut slots = Vec::with_capacity(computed.starts.len() + 1);
    slots.extend(slot_ids(&computed, group_seats, request.duration));
    if let Some((_, booking)) = booking
        && has_offered_times(page, booking.private_link.as_deref())
    {
        let own = booking.start.timestamp();
        let at = slots.partition_point(|slot| slot.start() < own);
        if (request.from..request.to).contains(&own)
            && slots.get(at).is_none_or(|slot| slot.start() != own)
            && let Some(window) = plan.window(own, own, duration, now, notice_from)
        {
            let computed = scheduler
                .compute_slots(
                    &plan,
                    &window,
                    &Probe {
                        offered: slice::from_ref(&own),
                        ..probe
                    },
                    now,
                )
                .await?;
            slots.splice(at..at, slot_ids(&computed, group_seats, request.duration));
        }
    }
    Ok(Ok(slots))
}

fn slot_ids(
    computed: &Computed,
    group_seats: Option<u64>,
    duration: SlotDuration,
) -> impl Iterator<Item = SlotId> {
    let mut seats = computed.seats.iter().peekable();
    computed.starts.iter().filter_map(move |&start| {
        let start_minute = u32::try_from(start / MINUTE)
            .ok()
            .filter(|_| start % MINUTE == 0)?;
        let left = group_seats.map(|max| {
            while seats.next_if(|(session, _)| *session < start).is_some() {}
            seats
                .next_if(|(session, _)| *session == start)
                .map_or(max, |(_, left)| *left)
        });
        Some(SlotId {
            start_minute,
            duration_minutes: duration.0,
            seats: left.map_or(NO_SEATS, |left| {
                u16::try_from(left).unwrap_or(MAX_SEATS).min(MAX_SEATS)
            }),
        })
    })
}

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../../stalwart-tests/unit/scheduling/src/booking/offered/tests.rs"]
mod tests;
