/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{
    Scheduler,
    busy::{BusyFilter, Freshness},
    objects::Loaded,
    schedule::{
        OpenSchedule, date_of, days_of, intersect_intervals, local_day, local_seconds_of_day,
        local_timestamp, merge_intervals, weekday_of,
    },
    slots::SlotRules,
};
use ahash::AHashMap;
use calcard::common::timezone::Tz;
use groupware::calendar::{
    booking::SESSION_UID_PREFIX,
    working_hours::{ResolveTz, WorkingHoursHandler},
};
use registry::{
    schema::{
        enums::{
            BookingEmailVerification, BookingHostRole, BookingHostStatus, BookingStatus, TimeZone,
        },
        prelude::{ObjectType, Property},
        structs::{Booking, BookingKind, BookingPage, BookingProfile},
    },
    types::{EnumImpl, index::composite_u64},
};
use store::{registry::RegistryQuery, write::now};
use trc::AddContext;
use types::id::Id;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Mode {
    All,
    Any,
}

#[derive(Clone, Copy)]
enum ParticipantKind<'x> {
    Host(Option<&'x str>),
    Resource,
}

struct Member<'x> {
    account_id: u32,
    kind: ParticipantKind<'x>,
    check_busy: bool,
    is_resource: bool,
}

pub(crate) struct Participant {
    pub account_id: u32,
    pub schedule: OpenSchedule,
    pub check_busy: bool,
    pub is_resource: bool,
}

pub(crate) struct Plan {
    pub page_id: Id,
    pub owner_id: u32,
    pub tz: Tz,
    pub mode: Mode,
    pub participants: Vec<Participant>,
    pub buffer_before: i64,
    pub buffer_after: i64,
    pub minimum_notice: i64,
    pub horizon_end: i64,
    pub range_start: Option<i64>,
    pub range_end: Option<i64>,
    pub slot_interval: Option<i64>,
    pub book_over: Vec<String>,
    pub max_seats: Option<u64>,
    pub session_prefix: Option<String>,
    pub caps: Caps,
}

#[derive(Default)]
pub(crate) struct Caps {
    pub page_day: Option<u64>,
    pub page_week: Option<u64>,
    pub page_month: Option<u64>,
    pub profile_day: Option<u64>,
    pub profile_week: Option<u64>,
    pub profile_month: Option<u64>,
}

pub(crate) struct Window {
    pub earliest: i64,
    pub latest: i64,
    pub duration: i64,
}

pub(crate) struct Computed {
    pub starts: Vec<i64>,
    pub busy: Vec<(i64, i64)>,
    pub seats: Vec<(i64, u64)>,
    pub full_sessions: Vec<(i64, SessionFill)>,
    pub full_days: Vec<i32>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum SessionFill {
    Booked,
    Pending,
}

#[derive(Clone, Copy)]
struct BookingFacts {
    status: BookingStatus,
    start: i64,
    end: i64,
    created_at: i64,
    page_id: Option<Id>,
    has_event: bool,
    event_account_id: Option<u32>,
}

const PENDING: (BookingStatus, BookingStatus) = (
    BookingStatus::AwaitingVerification,
    BookingStatus::AwaitingApproval,
);
const DEAD: (BookingStatus, BookingStatus) = (BookingStatus::Declined, BookingStatus::Expired);
const _: () = assert!(
    PENDING.1 as u16 == PENDING.0 as u16 + 1
        && BookingStatus::Cancelled as u16 == DEAD.0 as u16 + 1
        && DEAD.1 as u16 == BookingStatus::Cancelled as u16 + 1
        && DEAD.1 as usize + 1 == <BookingStatus as EnumImpl>::COUNT
);

#[derive(Clone, Copy)]
enum SeatScope {
    Page(Id),
    Account(u32),
}

struct OwnerTz {
    account_id: u32,
    tz: Option<Option<TimeZone>>,
}

#[derive(Default)]
struct BookingMemo {
    bookings: AHashMap<Id, Option<BookingFacts>>,
    skips_unverified: AHashMap<Id, bool>,
    states: AHashMap<(Property, u64, BookingStatus), Vec<(Id, BookingStatus)>>,
}

pub(crate) struct Probe<'x> {
    pub only: Option<u32>,
    pub offered: &'x [i64],
    pub exclude_uids: &'x [&'x str],
    pub exclude_booking: Option<Id>,
    pub freshness: Freshness,
    pub caps: bool,
}

impl Plan {
    pub fn rules(&self, window: &Window) -> SlotRules {
        SlotRules {
            duration: window.duration,
            step: self.slot_interval.unwrap_or(window.duration).max(300),
            buffer_before: self.buffer_before,
            buffer_after: self.buffer_after,
            earliest: window.earliest,
            latest: window.latest,
            tz: self.tz,
        }
    }

    pub fn window(
        &self,
        from: i64,
        to: i64,
        duration: i64,
        now: i64,
        notice_from: i64,
    ) -> Option<Window> {
        let mut earliest = from.max(notice_from + self.minimum_notice).max(now + 1);
        let mut latest = to.min(self.horizon_end);
        if let Some(start) = self.range_start {
            earliest = earliest.max(start);
        }
        if let Some(end) = self.range_end {
            latest = latest.min(end - duration);
        }
        (earliest <= latest && duration > 0).then_some(Window {
            earliest,
            latest,
            duration,
        })
    }

    pub fn is_on_grid(&self, start: i64, duration: i64) -> bool {
        let step = self.slot_interval.unwrap_or(duration).max(300);
        local_seconds_of_day(self.tz, start).rem_euclid(step) == 0
    }

    pub fn has_caps(&self) -> bool {
        let caps = &self.caps;
        caps.page_day.is_some()
            || caps.page_week.is_some()
            || caps.page_month.is_some()
            || caps.profile_day.is_some()
            || caps.profile_week.is_some()
            || caps.profile_month.is_some()
    }
}

impl Scheduler<'_> {
    pub(crate) async fn booking_plan(
        &self,
        page_id: Id,
        profile: &BookingProfile,
        page: &BookingPage,
        now: i64,
    ) -> trc::Result<Plan> {
        let owner_id = page.account_id.document_id();
        let mut owner_tz = OwnerTz::new(owner_id);
        let availability = &page.availability;

        let (mode, members) = self.plan_members(page).await?;
        let mut participants = Vec::with_capacity(members.len());
        for member in members {
            participants.push(Participant {
                account_id: member.account_id,
                schedule: self
                    .participant_schedule(
                        profile,
                        page,
                        member.kind,
                        member.account_id,
                        &mut owner_tz,
                    )
                    .await?,
                check_busy: member.check_busy,
                is_resource: member.is_resource,
            });
        }

        let tz = match participants
            .iter()
            .find(|participant| participant.account_id == owner_id)
            .or(participants.first())
        {
            Some(participant) => participant.schedule.tz(),
            None => owner_tz.get(self).await?.resolve_tz(),
        };
        let max_seats = self.max_seats(page);

        Ok(Plan {
            page_id,
            owner_id,
            tz,
            mode,
            participants,
            buffer_before: availability.buffer_before.map_or(0, |d| secs(d.as_secs())),
            buffer_after: availability.buffer_after.map_or(0, |d| secs(d.as_secs())),
            minimum_notice: availability.minimum_notice.map_or(0, |d| secs(d.as_secs())),
            horizon_end: self.horizon_end(page, now),
            range_start: availability
                .start_date
                .and_then(|date| local_timestamp(tz, date.days(), 0)),
            range_end: availability
                .end_date
                .and_then(|date| local_timestamp(tz, date.days() + 1, 0)),
            slot_interval: availability
                .slot_interval
                .map(|interval| secs(interval.as_secs()))
                .filter(|interval| *interval > 0),
            book_over: availability.book_over_patterns.iter().cloned().collect(),
            max_seats,
            session_prefix: max_seats.map(|_| session_uid_prefix(page_id)),
            caps: Caps {
                page_day: availability.max_per_day,
                page_week: availability.max_per_week,
                page_month: availability.max_per_month,
                profile_day: profile.max_bookings_per_day,
                profile_week: profile.max_bookings_per_week,
                profile_month: profile.max_bookings_per_month,
            },
        })
    }

    pub(crate) fn horizon_end(&self, page: &BookingPage, now: i64) -> i64 {
        let max_horizon =
            i64::try_from(self.core.groupware.scheduling.booking.max_horizon).unwrap_or(i64::MAX);
        let horizon = page
            .availability
            .horizon
            .map(|horizon| i64::try_from(horizon.as_secs()).unwrap_or(i64::MAX))
            .unwrap_or(max_horizon)
            .min(max_horizon);
        now.saturating_add(horizon)
    }

    pub(crate) fn max_seats(&self, page: &BookingPage) -> Option<u64> {
        match &page.kind {
            BookingKind::Group(group) => Some(
                group
                    .max_seats
                    .clamp(1, self.core.groupware.scheduling.booking.max_seats.max(1)),
            ),
            _ => None,
        }
    }

    pub(crate) async fn page_tz(
        &self,
        profile: &BookingProfile,
        page: &BookingPage,
    ) -> trc::Result<Tz> {
        let owner_id = page.account_id.document_id();
        let mut owner_tz = OwnerTz::new(owner_id);
        let (_, members) = self.plan_members(page).await?;
        match members
            .iter()
            .find(|member| member.account_id == owner_id)
            .or(members.first())
        {
            Some(member) => self
                .participant_schedule(profile, page, member.kind, member.account_id, &mut owner_tz)
                .await
                .map(|schedule| schedule.tz()),
            None => owner_tz.get(self).await.map(ResolveTz::resolve_tz),
        }
    }

    async fn plan_members<'x>(
        &self,
        page: &'x BookingPage,
    ) -> trc::Result<(Mode, Vec<Member<'x>>)> {
        let (mode, mut members) = match &page.kind {
            BookingKind::Resource(_) => (
                Mode::Any,
                page.resource_ids
                    .iter()
                    .map(|id| Member {
                        account_id: id.document_id(),
                        kind: ParticipantKind::Resource,
                        check_busy: true,
                        is_resource: true,
                    })
                    .collect::<Vec<_>>(),
            ),
            kind => {
                let mode = if matches!(kind, BookingKind::RoundRobin(_)) {
                    Mode::Any
                } else {
                    Mode::All
                };
                let mut members = Vec::with_capacity(page.hosts.len().max(1));
                for host in page.hosts.values() {
                    if host.status != BookingHostStatus::Accepted
                        || (mode == Mode::Any && host.role != BookingHostRole::Required)
                        || (mode == Mode::All
                            && host.role != BookingHostRole::Required
                            && !host.check_availability)
                    {
                        continue;
                    }
                    members.push(Member {
                        account_id: host.account_id.document_id(),
                        kind: ParticipantKind::Host(host.schedule.as_deref()),
                        check_busy: host.check_availability,
                        is_resource: false,
                    });
                }
                let owner_id = page.account_id.document_id();
                if members.is_empty()
                    && page.hosts.is_empty()
                    && self.account(owner_id).await?.is_user_account()
                {
                    members.push(Member {
                        account_id: owner_id,
                        kind: ParticipantKind::Host(None),
                        check_busy: true,
                        is_resource: false,
                    });
                }
                (mode, members)
            }
        };
        members.sort_by_key(|member| member.account_id);
        members.dedup_by_key(|member| member.account_id);
        Ok((mode, members))
    }

    async fn participant_schedule(
        &self,
        profile: &BookingProfile,
        page: &BookingPage,
        kind: ParticipantKind<'_>,
        account_id: u32,
        owner_tz: &mut OwnerTz,
    ) -> trc::Result<OpenSchedule> {
        let host_schedule = match kind {
            ParticipantKind::Host(name) => name,
            ParticipantKind::Resource => None,
        };
        let mut named = host_schedule.is_some();
        if account_id == page.account_id.document_id() {
            named |= page.availability.schedule.is_some() || profile.default_schedule.is_some();
            if let Some(schedule) = [
                host_schedule,
                page.availability.schedule.as_deref(),
                profile.default_schedule.as_deref(),
            ]
            .into_iter()
            .flatten()
            .find_map(|name| profile.schedules.get(name))
            {
                let fallback_tz = match schedule.time_zone {
                    Some(_) => None,
                    None => owner_tz.get(self).await?,
                };
                return Ok(OpenSchedule::from_booking(schedule, fallback_tz));
            }
        } else if let ParticipantKind::Host(host_schedule) = kind
            && let Some(own) = self.profile_of_account(Id::from(account_id)).await?
        {
            let own = &own.object;
            named |= own.default_schedule.is_some();
            if let Some(schedule) = [host_schedule, own.default_schedule.as_deref()]
                .into_iter()
                .flatten()
                .find_map(|name| own.schedules.get(name))
            {
                let fallback_tz = match schedule.time_zone {
                    Some(_) => None,
                    None => self.host_time_zone(account_id, owner_tz).await?,
                };
                return Ok(OpenSchedule::from_booking(schedule, fallback_tz));
            }
        }
        let account = self.account(account_id).await?;
        match self
            .working_hours(&account)
            .await
            .caused_by(trc::location!())?
        {
            Some((hours, tz)) => {
                let fallback_tz = match (hours.time_zone, tz) {
                    (None, None) => owner_tz.get(self).await?,
                    (_, tz) => tz,
                };
                Ok(OpenSchedule::from_working_hours(&hours, fallback_tz))
            }
            None => {
                let tz = if account_id == page.account_id.document_id() {
                    owner_tz.get(self).await?
                } else {
                    self.host_time_zone(account_id, owner_tz).await?
                };
                let tz = tz.resolve_tz();
                Ok(if named {
                    OpenSchedule::closed(tz)
                } else {
                    OpenSchedule::always(tz)
                })
            }
        }
    }

    async fn host_time_zone(
        &self,
        account_id: u32,
        owner_tz: &mut OwnerTz,
    ) -> trc::Result<Option<TimeZone>> {
        match self
            .account_time_zone(account_id)
            .await
            .caused_by(trc::location!())?
        {
            Some(tz) => Ok(Some(tz)),
            None => owner_tz.get(self).await,
        }
    }

    pub(crate) async fn compute_slots(
        &self,
        plan: &Plan,
        window: &Window,
        probe: &Probe<'_>,
        now: i64,
    ) -> trc::Result<Computed> {
        let rules = plan.rules(window);
        let span_start = window.earliest - plan.buffer_before - window.duration;
        let span_end = window.latest + window.duration + plan.buffer_after;
        let filter = BusyFilter {
            start: span_start,
            end: span_end,
            exclude_uids: probe.exclude_uids,
            book_over: &plan.book_over,
            session_prefix: plan.session_prefix.as_deref(),
            freshness: probe.freshness,
        };

        let mut computed = Computed {
            starts: Vec::new(),
            busy: Vec::new(),
            seats: Vec::new(),
            full_sessions: Vec::new(),
            full_days: Vec::new(),
        };
        let mut memo = BookingMemo::default();
        let mut sessions = Vec::new();
        let mut open = Vec::new();
        let mut scratch = Vec::new();
        let mut participant_busy = Vec::new();
        let mut pending = Vec::new();
        let mut merged = Vec::new();

        match plan.mode {
            Mode::All => {
                let mut first = true;
                for participant in &plan.participants {
                    scratch.clear();
                    participant
                        .schedule
                        .open_intervals(span_start, span_end, &mut scratch);
                    if first {
                        std::mem::swap(&mut open, &mut scratch);
                        first = false;
                    } else {
                        merged.clear();
                        intersect_intervals(&open, &scratch, &mut merged);
                        std::mem::swap(&mut open, &mut merged);
                    }
                    if participant.check_busy {
                        self.participant_busy(
                            plan,
                            participant,
                            &filter,
                            probe,
                            now,
                            &mut memo,
                            &mut pending,
                            &mut computed.busy,
                            &mut sessions,
                        )
                        .await?;
                    }
                }
                if first {
                    return Ok(computed);
                }
                merge_intervals(&mut computed.busy, 0);
                if probe.offered.is_empty() {
                    rules.starts(&open, &computed.busy, &mut computed.starts);
                } else {
                    rules.offered_starts(probe.offered, &computed.busy, &mut computed.starts);
                }
            }
            Mode::Any => {
                for participant in &plan.participants {
                    if probe
                        .only
                        .is_some_and(|only| only != participant.account_id)
                    {
                        continue;
                    }
                    open.clear();
                    participant
                        .schedule
                        .open_intervals(span_start, span_end, &mut open);
                    participant_busy.clear();
                    if participant.check_busy {
                        self.participant_busy(
                            plan,
                            participant,
                            &filter,
                            probe,
                            now,
                            &mut memo,
                            &mut pending,
                            &mut participant_busy,
                            &mut sessions,
                        )
                        .await?;
                        merge_intervals(&mut participant_busy, 0);
                        computed.busy.extend_from_slice(&participant_busy);
                    }
                    if probe.offered.is_empty() {
                        rules.starts(&open, &participant_busy, &mut computed.starts);
                    } else {
                        rules.offered_starts(
                            probe.offered,
                            &participant_busy,
                            &mut computed.starts,
                        );
                    }
                }
                computed.starts.sort_unstable();
                computed.starts.dedup();
                merge_intervals(&mut computed.busy, 0);
            }
        }

        if let Some(max_seats) = plan.max_seats {
            self.pending_sessions(plan, &filter, now, &mut memo, &mut sessions)
                .await?;
            sessions.retain(|start| *start >= window.earliest && *start <= window.latest);
            sessions.sort_unstable();
            sessions.dedup();
            if let (Some(&first), Some(&last)) = (sessions.first(), sessions.last()) {
                let taken = self
                    .seats_held(
                        &mut memo,
                        SeatScope::Page(plan.page_id),
                        (first, last),
                        probe.exclude_booking,
                        now,
                    )
                    .await?;
                let mut taken = taken.iter().peekable();
                for start in sessions {
                    while taken.next_if(|(taken, _)| *taken < start).is_some() {}
                    let mut count = 0;
                    let mut settled = 0;
                    while let Some((_, is_settled)) = taken.next_if(|(taken, _)| *taken == start) {
                        count += 1;
                        settled += u64::from(*is_settled);
                    }
                    if count < max_seats {
                        computed.seats.push((start, max_seats - count));
                    } else if settled >= max_seats {
                        computed.full_sessions.push((start, SessionFill::Booked));
                    } else {
                        computed.full_sessions.push((start, SessionFill::Pending));
                    }
                }
            }
            if !computed.seats.is_empty() {
                computed
                    .starts
                    .extend(computed.seats.iter().map(|(start, _)| *start));
                computed.starts.sort_unstable();
                computed.starts.dedup();
            }
            if !computed.full_sessions.is_empty() {
                let mut full = computed.full_sessions.iter().peekable();
                computed.starts.retain(|start| {
                    while full.next_if(|(session, _)| session < start).is_some() {}
                    full.peek().is_none_or(|(session, _)| session != start)
                });
            }
        }

        if probe.caps && plan.has_caps() && !computed.starts.is_empty() {
            self.apply_caps(
                plan,
                window,
                probe.exclude_booking,
                &mut memo,
                &mut computed,
            )
            .await?;
        }

        Ok(computed)
    }

    #[allow(clippy::too_many_arguments)]
    async fn participant_busy(
        &self,
        plan: &Plan,
        participant: &Participant,
        filter: &BusyFilter<'_>,
        probe: &Probe<'_>,
        now: i64,
        memo: &mut BookingMemo,
        pending: &mut Vec<(Id, BookingStatus)>,
        busy: &mut Vec<(i64, i64)>,
        sessions: &mut Vec<i64>,
    ) -> trc::Result<()> {
        filter
            .account_busy(self, participant.account_id, busy, sessions)
            .await?;
        let property = if participant.is_resource {
            Property::BookingStatusByResource
        } else {
            Property::BookingStatusByHost
        };
        let code_expiry = secs(self.core.groupware.scheduling.booking.code_expiry);
        pending.clear();
        self.status_entries(
            memo,
            property,
            u64::from(participant.account_id),
            PENDING,
            pending,
        )
        .await?;
        for &(id, status) in pending.iter() {
            if Some(id) == probe.exclude_booking {
                continue;
            }
            let Some(booking) = self.booking_facts(memo, id).await? else {
                continue;
            };
            if booking.status != status
                || booking.end <= filter.start
                || booking.start >= filter.end
                || (plan.max_seats.is_some() && booking.page_id == Some(plan.page_id))
            {
                continue;
            }
            match status {
                BookingStatus::AwaitingVerification => {
                    if booking.created_at + code_expiry <= now {
                        continue;
                    }
                    if let Some(page_id) = booking.page_id
                        && page_id != plan.page_id
                        && self.skips_unverified(memo, page_id).await?
                    {
                        continue;
                    }
                }
                _ => {
                    if !booking.has_event
                        || booking.event_account_id == Some(participant.account_id)
                    {
                        continue;
                    }
                }
            }
            busy.push((booking.start, booking.end));
        }
        Ok(())
    }

    async fn pending_sessions(
        &self,
        plan: &Plan,
        filter: &BusyFilter<'_>,
        now: i64,
        memo: &mut BookingMemo,
        sessions: &mut Vec<i64>,
    ) -> trc::Result<()> {
        let code_expiry = secs(self.core.groupware.scheduling.booking.code_expiry);
        let mut pending = Vec::new();
        self.status_entries(
            memo,
            Property::BookingStatusByPage,
            plan.page_id.id(),
            PENDING,
            &mut pending,
        )
        .await?;
        for (id, status) in pending {
            if let Some(booking) = self.booking_facts(memo, id).await?
                && booking.status == status
                && booking.blocks(code_expiry, now)
                && booking.start >= filter.start
                && booking.start < filter.end
            {
                sessions.push(booking.start);
            }
        }
        Ok(())
    }

    async fn status_entries(
        &self,
        memo: &mut BookingMemo,
        property: Property,
        prefix: u64,
        (first, last): (BookingStatus, BookingStatus),
        entries: &mut Vec<(Id, BookingStatus)>,
    ) -> trc::Result<()> {
        let key = (property, prefix, first);
        if let Some(cached) = memo.states.get(&key) {
            entries.extend_from_slice(cached);
            return Ok(());
        }
        let mut read = Vec::new();
        self.registry()
            .index_entries(
                ObjectType::Booking,
                property,
                &composite_u64(prefix, u64::from(first.to_id())),
                &composite_u64(prefix, u64::from(last.to_id())),
                |value, id| {
                    if let Some(status) = composite_value(value)
                        .and_then(|status| u16::try_from(status).ok())
                        .and_then(BookingStatus::from_id)
                    {
                        read.push((id, status));
                    }
                },
            )
            .await
            .caused_by(trc::location!())?;
        entries.extend_from_slice(&read);
        memo.states.insert(key, read);
        Ok(())
    }

    async fn seats_held(
        &self,
        memo: &mut BookingMemo,
        scope: SeatScope,
        (first, last): (i64, i64),
        exclude: Option<Id>,
        now: i64,
    ) -> trc::Result<Vec<(i64, bool)>> {
        let (start_property, status_property, prefix) = scope.properties();
        let mut held = Vec::new();
        self.registry()
            .index_entries(
                ObjectType::Booking,
                start_property,
                &composite_u64(prefix, u64::try_from(first).unwrap_or_default()),
                &composite_u64(prefix, u64::try_from(last).unwrap_or_default()),
                |value, id| {
                    if Some(id) != exclude
                        && let Some(start) =
                            composite_value(value).and_then(|start| i64::try_from(start).ok())
                    {
                        held.push((start, id));
                    }
                },
            )
            .await
            .caused_by(trc::location!())?;
        if held.is_empty() {
            return Ok(Vec::new());
        }

        let mut states = Vec::new();
        self.status_entries(memo, status_property, prefix, PENDING, &mut states)
            .await?;
        self.status_entries(memo, status_property, prefix, DEAD, &mut states)
            .await?;
        states.sort_unstable_by_key(|(id, _)| *id);

        let code_expiry = secs(self.core.groupware.scheduling.booking.code_expiry);
        let mut taken = Vec::with_capacity(held.len());
        for (start, id) in held {
            let status = states
                .binary_search_by_key(&id, |(id, _)| *id)
                .ok()
                .and_then(|index| states.get(index))
                .map(|(_, status)| *status);
            match status {
                None => taken.push((start, true)),
                Some(BookingStatus::AwaitingApproval) => taken.push((start, false)),
                Some(BookingStatus::AwaitingVerification) => {
                    if let Some(booking) = self.booking_facts(memo, id).await?
                        && booking.blocks(code_expiry, now)
                    {
                        taken.push((booking.start, is_settled(booking.status)));
                    }
                }
                Some(_) => {}
            }
        }
        taken.sort_unstable();
        Ok(taken)
    }

    async fn booking_facts(
        &self,
        memo: &mut BookingMemo,
        id: Id,
    ) -> trc::Result<Option<BookingFacts>> {
        if let Some(facts) = memo.bookings.get(&id) {
            return Ok(*facts);
        }
        let facts = self
            .load::<Booking>(id)
            .await?
            .map(|booking| BookingFacts::new(&booking.object));
        memo.bookings.insert(id, facts);
        Ok(facts)
    }

    async fn skips_unverified(&self, memo: &mut BookingMemo, page_id: Id) -> trc::Result<bool> {
        if let Some(skips) = memo.skips_unverified.get(&page_id) {
            return Ok(*skips);
        }
        let skips = self
            .load::<BookingPage>(page_id)
            .await?
            .is_some_and(|page| page.object.form.verify_email != BookingEmailVerification::Code);
        memo.skips_unverified.insert(page_id, skips);
        Ok(skips)
    }

    async fn session_booking_ids(&self, page_id: Id, start: i64) -> trc::Result<Vec<Id>> {
        self.registry()
            .query::<Vec<Id>>(RegistryQuery::new(ObjectType::Booking).equal(
                Property::BookingPageStart,
                composite_u64(page_id.id(), u64::try_from(start).unwrap_or_default()).to_vec(),
            ))
            .await
            .caused_by(trc::location!())
    }

    pub(crate) async fn find_session_booking(
        &self,
        page_id: Id,
        start: i64,
        exclude: Option<Id>,
        now: i64,
        mut matches: impl FnMut(&Booking) -> bool,
    ) -> trc::Result<Option<Loaded<Booking>>> {
        let code_expiry = secs(self.core.groupware.scheduling.booking.code_expiry);
        for id in self.session_booking_ids(page_id, start).await? {
            if Some(id) != exclude
                && let Some(booking) = self.load::<Booking>(id).await?
                && booking_blocks(&booking.object, code_expiry, now)
                && matches(&booking.object)
            {
                return Ok(Some(booking));
            }
        }
        Ok(None)
    }

    pub(crate) async fn session_seats(
        &self,
        page_id: Id,
        start: i64,
        now: i64,
    ) -> trc::Result<u64> {
        self.seats_held(
            &mut BookingMemo::default(),
            SeatScope::Page(page_id),
            (start, start),
            None,
            now,
        )
        .await
        .map(|taken| taken.len() as u64)
    }

    pub(crate) async fn session_bookings(
        &self,
        page_id: Id,
        start: i64,
        exclude: Option<Id>,
        now: i64,
    ) -> trc::Result<Vec<Loaded<Booking>>> {
        let ids = self.session_booking_ids(page_id, start).await?;
        let code_expiry = secs(self.core.groupware.scheduling.booking.code_expiry);
        let mut bookings = Vec::with_capacity(ids.len());
        for id in ids {
            if Some(id) == exclude {
                continue;
            }
            if let Some(booking) = self.load::<Booking>(id).await?
                && booking_blocks(&booking.object, code_expiry, now)
            {
                bookings.push(booking);
            }
        }
        Ok(bookings)
    }

    pub(crate) async fn within_caps(
        &self,
        plan: &Plan,
        window: &Window,
        exclude: Option<Id>,
        start: i64,
    ) -> trc::Result<bool> {
        if !plan.has_caps() {
            return Ok(true);
        }
        let mut computed = Computed {
            starts: vec![start],
            busy: Vec::new(),
            seats: Vec::new(),
            full_sessions: Vec::new(),
            full_days: Vec::new(),
        };
        self.apply_caps(
            plan,
            window,
            exclude,
            &mut BookingMemo::default(),
            &mut computed,
        )
        .await?;
        Ok(!computed.starts.is_empty())
    }

    async fn apply_caps(
        &self,
        plan: &Plan,
        window: &Window,
        exclude: Option<Id>,
        memo: &mut BookingMemo,
        computed: &mut Computed,
    ) -> trc::Result<()> {
        let caps = &plan.caps;
        let first_day = local_day(plan.tz, window.earliest);
        let last_day = local_day(plan.tz, window.latest);
        let (mut range_start_day, mut range_end_day) = (first_day, last_day + 1);
        if caps.page_week.is_some() || caps.profile_week.is_some() {
            range_start_day = range_start_day.min(week_start(first_day));
            range_end_day = range_end_day.max(week_start(last_day) + 7);
        }
        if caps.page_month.is_some() || caps.profile_month.is_some() {
            range_start_day = range_start_day.min(month_start(first_day));
            range_end_day = range_end_day.max(month_end(last_day));
        }
        let range_start = local_timestamp(plan.tz, range_start_day, 0).unwrap_or(window.earliest);
        let range_end = local_timestamp(plan.tz, range_end_day, 0).unwrap_or(window.latest);
        let range = (range_start, range_end.saturating_sub(1));
        let now = now() as i64;

        let mut page_days = Vec::new();
        let mut profile_days = Vec::new();
        for (scope, wanted, days) in [
            (
                SeatScope::Page(plan.page_id),
                caps.page_day.is_some() || caps.page_week.is_some() || caps.page_month.is_some(),
                &mut page_days,
            ),
            (
                SeatScope::Account(plan.owner_id),
                caps.profile_day.is_some()
                    || caps.profile_week.is_some()
                    || caps.profile_month.is_some(),
                &mut profile_days,
            ),
        ] {
            if wanted {
                days.extend(
                    self.seats_held(memo, scope, range, exclude, now)
                        .await?
                        .into_iter()
                        .map(|(start, _)| local_day(plan.tz, start)),
                );
                days.sort_unstable();
            }
        }

        let is_full = |day: i32| {
            exceeds(&page_days, day, day + 1, caps.page_day)
                || exceeds(
                    &page_days,
                    week_start(day),
                    week_start(day) + 7,
                    caps.page_week,
                )
                || exceeds(
                    &page_days,
                    month_start(day),
                    month_end(day),
                    caps.page_month,
                )
                || exceeds(&profile_days, day, day + 1, caps.profile_day)
                || exceeds(
                    &profile_days,
                    week_start(day),
                    week_start(day) + 7,
                    caps.profile_week,
                )
                || exceeds(
                    &profile_days,
                    month_start(day),
                    month_end(day),
                    caps.profile_month,
                )
        };
        let tz = plan.tz;
        let mut full_days = Vec::new();
        computed.starts.retain(|start| {
            let day = local_day(tz, *start);
            if full_days.last() == Some(&day) {
                return false;
            }
            if is_full(day) {
                full_days.push(day);
                false
            } else {
                true
            }
        });
        computed.full_days = full_days;
        Ok(())
    }

    pub(crate) async fn round_robin_order(
        &self,
        page_id: Id,
        candidates: &mut [u32],
    ) -> trc::Result<()> {
        let confirmed = self
            .confirmed_ids(Property::BookingStatusByPage, page_id.id())
            .await?;
        let mut counts = Vec::with_capacity(candidates.len());
        for account_id in candidates.iter() {
            let count = if confirmed.is_empty() {
                0
            } else {
                common_ids(
                    &self
                        .confirmed_ids(Property::BookingStatusByHost, u64::from(*account_id))
                        .await?,
                    &confirmed,
                )
            };
            counts.push((count, *account_id));
        }
        counts.sort_unstable();
        for (slot, (_, account_id)) in candidates.iter_mut().zip(counts) {
            *slot = account_id;
        }
        Ok(())
    }

    async fn confirmed_ids(&self, property: Property, prefix: u64) -> trc::Result<Vec<Id>> {
        self.registry()
            .query::<Vec<Id>>(RegistryQuery::new(ObjectType::Booking).equal(
                property,
                composite_u64(prefix, u64::from(BookingStatus::Confirmed.to_id())).to_vec(),
            ))
            .await
            .caused_by(trc::location!())
    }
}

impl SeatScope {
    fn properties(self) -> (Property, Property, u64) {
        match self {
            SeatScope::Page(page_id) => (
                Property::BookingPageStart,
                Property::BookingStatusByPage,
                page_id.id(),
            ),
            SeatScope::Account(account_id) => (
                Property::BookingAccountStart,
                Property::BookingStatusByAccount,
                u64::from(account_id),
            ),
        }
    }
}

fn common_ids(sorted: &[Id], other_sorted: &[Id]) -> usize {
    let mut other = other_sorted.iter().peekable();
    sorted
        .iter()
        .filter(|id| {
            while other.next_if(|other| other < id).is_some() {}
            other.next_if_eq(id).is_some()
        })
        .count()
}

fn composite_value(value: &[u8]) -> Option<u64> {
    <[u8; 16]>::try_from(value)
        .ok()
        .and_then(|key| key.last_chunk::<8>().copied())
        .map(u64::from_be_bytes)
}

fn is_settled(status: BookingStatus) -> bool {
    matches!(
        status,
        BookingStatus::Confirmed | BookingStatus::RescheduleRequested
    )
}

impl OwnerTz {
    fn new(account_id: u32) -> Self {
        OwnerTz {
            account_id,
            tz: None,
        }
    }

    async fn get(&mut self, scheduler: &Scheduler<'_>) -> trc::Result<Option<TimeZone>> {
        if let Some(tz) = self.tz {
            return Ok(tz);
        }
        let tz = scheduler
            .account_time_zone(self.account_id)
            .await
            .caused_by(trc::location!())?;
        self.tz = Some(tz);
        Ok(tz)
    }
}

impl BookingFacts {
    fn new(booking: &Booking) -> Self {
        BookingFacts {
            status: booking.status,
            start: booking.start.timestamp(),
            end: booking.end.timestamp(),
            created_at: booking.created_at.timestamp(),
            page_id: booking.page_id,
            has_event: booking.event_id.is_some(),
            event_account_id: booking.event_account_id.map(|id| id.document_id()),
        }
    }

    fn blocks(&self, code_expiry: i64, now: i64) -> bool {
        status_blocks(self.status, self.created_at, code_expiry, now)
    }
}

pub(crate) fn booking_blocks(booking: &Booking, code_expiry: i64, now: i64) -> bool {
    status_blocks(
        booking.status,
        booking.created_at.timestamp(),
        code_expiry,
        now,
    )
}

fn status_blocks(status: BookingStatus, created_at: i64, code_expiry: i64, now: i64) -> bool {
    match status {
        BookingStatus::Confirmed
        | BookingStatus::AwaitingApproval
        | BookingStatus::RescheduleRequested => true,
        BookingStatus::AwaitingVerification => created_at + code_expiry > now,
        BookingStatus::Declined | BookingStatus::Cancelled | BookingStatus::Expired => false,
    }
}

pub(crate) fn session_uid_prefix(page_id: Id) -> String {
    format!("{SESSION_UID_PREFIX}{}-", page_id.id())
}

fn exceeds(days: &[i32], from: i32, to: i32, cap: Option<u64>) -> bool {
    cap.is_some_and(|cap| {
        let count = days.partition_point(|day| *day < to) - days.partition_point(|day| *day < from);
        count as u64 >= cap
    })
}

fn week_start(day: i32) -> i32 {
    day - i32::from(weekday_of(day))
}

fn month_start(day: i32) -> i32 {
    date_of(day)
        .map(|date| days_of(date.first_of_month()))
        .unwrap_or(day)
}

fn month_end(day: i32) -> i32 {
    date_of(day)
        .map(|date| days_of(date.last_of_month()) + 1)
        .unwrap_or(day + 1)
}

pub(crate) fn secs(value: u64) -> i64 {
    i64::try_from(value).unwrap_or(i64::MAX / 4)
}

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../../stalwart-tests/unit/scheduling/src/booking/plan/tests.rs"]
mod tests;
