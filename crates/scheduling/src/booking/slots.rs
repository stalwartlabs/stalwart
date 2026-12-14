/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::{is_paused, plan::Probe};
use crate::Scheduler;
use crate::{
    api::{ApiError, ApiResult, Ctx},
    busy::Freshness,
    objects::Loaded,
    resolve::{ResolvedBooking, ResolvedPage},
    schedule::local_date_string,
};
use common::auth::link_token::{LinkToken, PrivateLinkClaim};
use registry::schema::{
    enums::BookingStatus,
    structs::{Booking, BookingKind, BookingPage, BookingProfile},
};
use serde::{Deserialize, Serialize};
use types::id::Id;

#[derive(Debug, Deserialize)]
pub(crate) struct SlotsRequest {
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub link: Option<String>,
    #[serde(default)]
    pub manage: Option<String>,
    pub from: i64,
    pub to: i64,
    pub duration: u64,
    #[serde(default)]
    pub resource: Option<usize>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct SlotsResponse {
    from: i64,
    to: i64,
    slots: Vec<SlotView>,
    full_days: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    full_sessions: Vec<i64>,
}

#[derive(Serialize)]
struct SlotView {
    start: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    seats: Option<u64>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    preferred: bool,
}

pub(crate) struct Target {
    pub profile: Loaded<BookingProfile>,
    pub page: Loaded<BookingPage>,
    pub link: Option<PrivateLinkClaim>,
    pub booking: Option<Loaded<Booking>>,
}

impl Target {
    pub fn offered_times(&self) -> Vec<i64> {
        self.link
            .as_ref()
            .and_then(|claim| self.page.object.private_links.get(claim.name.as_str()))
            .map(|link| {
                let mut times = link
                    .offered_times
                    .values()
                    .map(|time| time.start.timestamp())
                    .collect::<Vec<_>>();
                times.sort_unstable();
                times
            })
            .unwrap_or_default()
    }

    pub fn allows_duration(&self, duration: u64) -> bool {
        if let Some(link_duration) = self
            .link
            .as_ref()
            .and_then(|claim| self.page.object.private_links.get(claim.name.as_str()))
            .and_then(|link| link.duration)
        {
            return link_duration.as_secs() == duration;
        }
        if let Some(booking) = &self.booking
            && u64::try_from(booking.object.end.timestamp() - booking.object.start.timestamp())
                .is_ok_and(|current| current == duration)
        {
            return true;
        }
        self.page
            .object
            .durations
            .values()
            .any(|d| d.length.as_secs() == duration)
    }

    pub fn resource_account(&self, resource: Option<usize>) -> ApiResult<Option<u32>> {
        match (&self.page.object.kind, resource) {
            (BookingKind::Resource(kind), Some(index)) if kind.allow_resource_choice => self
                .page
                .object
                .resource_ids
                .as_slice()
                .get(index)
                .map(|id| Some(id.document_id()))
                .ok_or_else(|| ApiError::invalid("resource", "unknown")),
            (_, Some(_)) => Err(ApiError::invalid("resource", "notAllowed")),
            (_, None) => Ok(None),
        }
    }

    pub fn kept_assignee(&self) -> Option<u32> {
        match (&self.page.object.kind, &self.booking) {
            (BookingKind::RoundRobin(kind), Some(booking)) if kind.reschedule_same_host => booking
                .object
                .host_ids
                .iter()
                .next()
                .map(|id| id.document_id()),
            _ => None,
        }
    }

    pub fn exclude_uid(&self) -> Option<&str> {
        self.booking
            .as_ref()
            .and_then(|booking| booking.object.event_uid.as_deref())
    }
}

impl Scheduler<'_> {
    pub(crate) async fn booking_target(
        &self,
        ctx: &Ctx<'_>,
        path: Option<&str>,
        link: Option<&str>,
        manage: Option<&str>,
    ) -> ApiResult<Target> {
        if let Some(token) = manage.filter(|token| !token.is_empty()) {
            let booking = self.booking_from_manage(token).await?;
            let page_id = booking.object.page_id.ok_or(ApiError::NotAvailable)?;
            let page = self
                .load::<BookingPage>(page_id)
                .await?
                .ok_or(ApiError::NotAvailable)?;
            let profile = self
                .profile_of_account(page.object.account_id)
                .await?
                .ok_or(ApiError::NotAvailable)?;
            return Ok(Target {
                profile,
                page,
                link: None,
                booking: Some(booking),
            });
        }

        let path = path.ok_or(ApiError::NotAvailable)?;
        let ResolvedBooking::Page(resolved) = self.resolve_booking_path(ctx, path).await? else {
            return Err(ApiError::NotAvailable);
        };
        let ResolvedPage { profile, page } = *resolved;
        let profile = profile.profile;
        if !self
            .owner_may_publish(page.object.account_id.document_id())
            .await?
        {
            return Err(ApiError::NotAvailable);
        }
        let link = match link.filter(|link| !link.is_empty()) {
            Some(token) => Some(self.private_link(page.id, &page.object, token, ctx.now)?.0),
            None if page.object.enable => None,
            None => return Err(ApiError::NotAvailable),
        };
        self.check_audience(ctx, &page.object).await?;
        Ok(Target {
            profile,
            page,
            link,
            booking: None,
        })
    }

    pub(crate) async fn booking_from_manage(&self, token: &str) -> ApiResult<Loaded<Booking>> {
        let cipher = self
            .core
            .groupware
            .scheduling
            .link_cipher
            .as_ref()
            .ok_or(ApiError::NotAvailable)?;
        let Some(LinkToken::Manage {
            booking_id,
            generation,
        }) = LinkToken::decode(cipher, token)
        else {
            return Err(ApiError::NotAvailable);
        };
        self.load::<Booking>(Id::new(booking_id))
            .await?
            .filter(|booking| booking.object.generation == generation)
            .ok_or(ApiError::NotAvailable)
    }

    pub(crate) async fn profile_of_account(
        &self,
        account_id: Id,
    ) -> trc::Result<Option<Loaded<BookingProfile>>> {
        self.load::<BookingProfile>(account_id).await
    }

    pub(crate) async fn slots_response(
        &self,
        ctx: &Ctx<'_>,
        request: SlotsRequest,
    ) -> ApiResult<SlotsResponse> {
        let target = self
            .booking_target(
                ctx,
                request.path.as_deref(),
                request.link.as_deref(),
                request.manage.as_deref(),
            )
            .await?;
        if let Some(booking) = &target.booking
            && !matches!(
                booking.object.status,
                BookingStatus::Confirmed | BookingStatus::RescheduleRequested
            )
        {
            return Err(ApiError::Closed {
                reason: Some("status"),
                status: None,
            });
        }
        if !target.allows_duration(request.duration) {
            return Err(ApiError::invalid("duration", "unknown"));
        }
        let only = target
            .resource_account(request.resource)?
            .or_else(|| target.kept_assignee());
        let config = &self.core.groupware.scheduling.booking;
        let max_range = i64::try_from(config.max_slot_range).unwrap_or(i64::MAX);
        let from = request.from;
        let to = request.to.min(from.saturating_add(max_range));
        if to <= from {
            return Err(ApiError::invalid("to", "format"));
        }
        let mut response = SlotsResponse {
            from,
            to,
            slots: Vec::new(),
            full_days: Vec::new(),
            full_sessions: Vec::new(),
        };
        if target.booking.is_none() && is_paused(&target.profile.object, ctx.now) {
            return Ok(response);
        }
        let now = ctx.now as i64;
        let plan = self
            .booking_plan(
                target.page.id,
                &target.profile.object,
                &target.page.object,
                now,
            )
            .await?;
        let duration = i64::try_from(request.duration).unwrap_or(i64::MAX);
        let Some(window) = plan.window(from, to, duration, now, now) else {
            return Ok(response);
        };
        let exclude_uid = target.exclude_uid();
        let exclude_uids = exclude_uid.as_slice();
        let offered = target.offered_times();
        let computed = self
            .compute_slots(
                &plan,
                &window,
                &Probe {
                    only,
                    offered: &offered,
                    exclude_uids,
                    exclude_booking: target.booking.as_ref().map(|booking| booking.id),
                    freshness: Freshness::Cached,
                    caps: true,
                },
                now,
            )
            .await?;
        let rules = plan.rules(&window);
        let group = match &target.page.object.kind {
            BookingKind::Group(group) if group.show_remaining_seats => Some(group),
            _ => None,
        };
        let show_preferred = target.page.object.availability.show_preferred_times;
        let mut sessions = computed.seats.iter().peekable();
        response.slots.reserve_exact(computed.starts.len());
        for start in computed.starts {
            let seats = group.and_then(|group| {
                while sessions.next_if(|(session, _)| *session < start).is_some() {}
                let seats = sessions
                    .next_if(|(session, _)| *session == start)
                    .map(|(_, seats)| *seats)
                    .unwrap_or_else(|| plan.max_seats.unwrap_or(group.max_seats));
                group
                    .last_seats_threshold
                    .is_none_or(|threshold| seats <= threshold)
                    .then_some(seats)
            });
            response.slots.push(SlotView {
                start,
                seats,
                preferred: show_preferred && rules.is_preferred(&computed.busy, start),
            });
        }
        response.full_sessions = computed
            .full_sessions
            .into_iter()
            .map(|(start, _)| start)
            .collect();
        response.full_days = computed
            .full_days
            .into_iter()
            .map(local_date_string)
            .collect();
        Ok(response)
    }
}
