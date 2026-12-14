/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::{
    is_paused,
    lease::{LeaseAcquire, LeaseGuard, LeaseSpec, Leases},
    plan::{Mode, Plan, Probe, SessionFill},
};
use crate::{
    Scheduler,
    api::{ApiError, ApiResult, Ctx, PowSolution, TakenReason},
    busy::Freshness,
};
use common::auth::link_token::{HoldClaim, HoldOrigin, LinkToken, PowAction};
use registry::schema::{
    enums::{BookingActor, BookingHistoryAction, BookingStatus},
    structs::{Booking, BookingKind, BookingPage},
};
use serde::{Deserialize, Serialize};
use store::rand::{RngExt, rng};
use types::id::Id;

const MAX_BOOKER_RESCHEDULES: usize = 10;

#[derive(Debug, Deserialize)]
pub(crate) struct HoldRequest {
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub link: Option<String>,
    #[serde(default)]
    pub manage: Option<String>,
    pub start: i64,
    pub duration: u64,
    #[serde(default)]
    pub resource: Option<usize>,
    #[serde(default)]
    pub pow: Option<PowSolution>,
    #[serde(default)]
    pub previous: Option<String>,
    #[serde(default)]
    pub replaces: Option<String>,
}

#[derive(Serialize)]
pub(crate) struct HoldResponse {
    hold: String,
    expires: u64,
    start: i64,
    end: i64,
    host: Option<HostName>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct HostName {
    display_name: String,
}

#[derive(Clone, Copy)]
pub(crate) struct ReserveRequest<'x> {
    pub start: i64,
    pub duration: i64,
    pub only: Option<u32>,
    pub exclude_uid: Option<&'x str>,
    pub exclude_booking: Option<Id>,
    pub offered: bool,
    pub round_robin: bool,
    pub nonce: u64,
    pub ttl: u64,
    pub notice_from: i64,
}

pub(crate) struct Reservation<'x> {
    pub assignee: Option<u32>,
    pub seat: Option<u32>,
    pub leases: LeaseGuard<'x>,
}

impl Scheduler<'_> {
    pub(crate) async fn hold_response(
        &self,
        ctx: &Ctx<'_>,
        request: HoldRequest,
    ) -> ApiResult<HoldResponse> {
        let ip_count = self.guard_write_ip(ctx).await?;
        let target = self
            .booking_target(
                ctx,
                request.path.as_deref(),
                request.link.as_deref(),
                request.manage.as_deref(),
            )
            .await?;
        if target.booking.is_none() && is_paused(&target.profile.object, ctx.now) {
            return Err(ApiError::NotAvailable);
        }
        self.guard_write_target(
            ctx,
            PowAction::Hold,
            target.page.id.id(),
            request.pow.as_ref(),
            ip_count,
        )
        .await?;
        if let Some(booking) = &target.booking {
            self.assert_changeable(&target.page.object, &booking.object, ctx.now, true)?;
        }
        if !target.allows_duration(request.duration) {
            return Err(ApiError::invalid("duration", "unknown"));
        }
        let offered = target.offered_times();
        if !offered.is_empty() && offered.binary_search(&request.start).is_err() {
            return Err(ApiError::BOOKED);
        }
        let only = target.resource_account(request.resource)?;
        let now = ctx.now as i64;
        let duration = i64::try_from(request.duration).unwrap_or(i64::MAX);
        let plan = self
            .booking_plan(
                target.page.id,
                &target.profile.object,
                &target.page.object,
                now,
            )
            .await?;
        if offered.is_empty() && !plan.is_on_grid(request.start, duration) {
            return Err(ApiError::invalid("start", "notAllowed"));
        }
        let origin = match (&target.booking, &target.link) {
            (Some(booking), _) => HoldOrigin::Reschedule {
                booking_id: booking.id.id(),
                generation: booking.object.generation,
            },
            (None, Some(link)) => HoldOrigin::PrivateLink(link.clone()),
            (None, None) => HoldOrigin::Page,
        };
        let cipher = self.link_cipher()?;
        if let Some(previous) = request.previous.as_deref()
            && let Some(LinkToken::Hold(claim)) = LinkToken::decode(cipher, previous)
            && claim.page_id == target.page.id.id()
            && claim.origin == origin
            && claim.expires > ctx.now
        {
            self.release_hold(&plan, &claim, ctx.now).await;
        }
        let exclude_booking = match &target.booking {
            Some(booking) => Some(booking.id),
            None => self
                .replaced_request(
                    self.pending_request(request.replaces.as_deref(), ctx.now)?,
                    target.page.id,
                    request.start,
                    Freshness::Cached,
                )
                .await?
                .map(|booking| booking.id),
        };
        let nonce = rng().random::<u64>();
        let hold_duration = self.core.groupware.scheduling.booking.hold_duration;
        let reservation = self
            .reserve(
                &plan,
                &ReserveRequest {
                    start: request.start,
                    duration,
                    only: only.or_else(|| target.kept_assignee()),
                    exclude_uid: target.exclude_uid(),
                    exclude_booking,
                    offered: !offered.is_empty(),
                    round_robin: matches!(target.page.object.kind, BookingKind::RoundRobin(_)),
                    nonce,
                    ttl: hold_duration,
                    notice_from: now,
                },
                now,
            )
            .await?;

        let expires = ctx.now + hold_duration;
        let hold = LinkToken::Hold(HoldClaim {
            page_id: target.page.id.id(),
            start: u64::try_from(request.start).unwrap_or_default(),
            duration: request.duration,
            assignee: reservation.assignee,
            seat: reservation.seat,
            nonce,
            expires,
            origin,
        })
        .encode(cipher)
        .ok_or(ApiError::NotAvailable)?;
        let host = match (&target.page.object.kind, reservation.assignee) {
            (BookingKind::RoundRobin(_) | BookingKind::Resource(_), Some(account_id)) => {
                Some(HostName {
                    display_name: self.account_display_name(account_id).await?,
                })
            }
            _ => None,
        };

        reservation.leases.keep();
        Ok(HoldResponse {
            hold,
            expires,
            start: request.start,
            end: request.start + duration,
            host,
        })
    }

    pub(crate) async fn reserve(
        &self,
        plan: &Plan,
        request: &ReserveRequest<'_>,
        now: i64,
    ) -> ApiResult<Reservation<'_>> {
        let ReserveRequest {
            start,
            duration,
            only,
            exclude_uid,
            exclude_booking,
            offered,
            round_robin,
            nonce,
            ttl,
            notice_from,
        } = *request;
        let offered = if offered {
            std::slice::from_ref(&start)
        } else {
            &[]
        };
        let Some(window) = plan.window(start, start, duration, now, notice_from) else {
            return Err(ApiError::BOOKED);
        };

        match plan.mode {
            Mode::All => {
                let computed = self
                    .compute_slots(
                        plan,
                        &window,
                        &Probe {
                            only: None,
                            offered,
                            exclude_uids: exclude_uid.as_slice(),
                            exclude_booking,
                            freshness: Freshness::Current,
                            caps: true,
                        },
                        now,
                    )
                    .await?;
                if computed.starts.binary_search(&start).is_err() {
                    let fill = computed
                        .full_sessions
                        .binary_search_by_key(&start, |(session, _)| *session)
                        .ok()
                        .and_then(|index| computed.full_sessions.get(index))
                        .map(|(_, fill)| *fill);
                    return Err(match fill {
                        Some(SessionFill::Booked) => ApiError::Full,
                        Some(SessionFill::Pending) => ApiError::Taken(Some(TakenReason::Held)),
                        None => ApiError::BOOKED,
                    });
                }
                let Some(max_seats) = plan.max_seats else {
                    let leases = self
                        .lease_or_none(
                            plan,
                            &LeaseSpec {
                                start,
                                duration,
                                assignee: None,
                                seat: None,
                            },
                            nonce,
                            ttl,
                        )
                        .await?;
                    return leases
                        .map(|leases| Reservation {
                            assignee: None,
                            seat: None,
                            leases,
                        })
                        .ok_or(ApiError::HELD);
                };
                let first = computed
                    .seats
                    .iter()
                    .find(|(session, _)| *session == start)
                    .map_or(0, |(_, left)| max_seats - left + 1);
                let Ok(first) = u32::try_from(first) else {
                    return Err(ApiError::BOOKED);
                };
                let seats = if first == 0 {
                    0..=0
                } else {
                    first..=u32::try_from(max_seats).unwrap_or(u32::MAX)
                };
                let mut reason = TakenReason::Booked;
                for seat in seats {
                    reason = TakenReason::Held;
                    if let Some(leases) = self
                        .lease_or_none(
                            plan,
                            &LeaseSpec {
                                start,
                                duration,
                                assignee: None,
                                seat: Some(seat),
                            },
                            nonce,
                            ttl,
                        )
                        .await?
                    {
                        return Ok(Reservation {
                            assignee: None,
                            seat: Some(seat),
                            leases,
                        });
                    }
                }
                Err(ApiError::Taken(Some(reason)))
            }
            Mode::Any => {
                if !self
                    .within_caps(plan, &window, exclude_booking, start)
                    .await?
                {
                    return Err(ApiError::BOOKED);
                }
                let mut candidates = plan
                    .participants
                    .iter()
                    .map(|participant| participant.account_id)
                    .filter(|account_id| only.is_none_or(|only| only == *account_id))
                    .collect::<Vec<_>>();
                if round_robin {
                    self.round_robin_order(plan.page_id, &mut candidates)
                        .await?;
                }
                let mut reason = TakenReason::Booked;
                for account_id in candidates {
                    let computed = self
                        .compute_slots(
                            plan,
                            &window,
                            &Probe {
                                only: Some(account_id),
                                offered,
                                exclude_uids: exclude_uid.as_slice(),
                                exclude_booking,
                                freshness: Freshness::Current,
                                caps: false,
                            },
                            now,
                        )
                        .await?;
                    if computed.starts.binary_search(&start).is_err() {
                        continue;
                    }
                    reason = TakenReason::Held;
                    if let Some(leases) = self
                        .lease_or_none(
                            plan,
                            &LeaseSpec {
                                start,
                                duration,
                                assignee: Some(account_id),
                                seat: None,
                            },
                            nonce,
                            ttl,
                        )
                        .await?
                    {
                        return Ok(Reservation {
                            assignee: Some(account_id),
                            seat: None,
                            leases,
                        });
                    }
                }
                Err(ApiError::Taken(Some(reason)))
            }
        }
    }

    async fn release_hold(&self, plan: &Plan, claim: &HoldClaim, now: u64) {
        let (Ok(start), Ok(duration)) = (i64::try_from(claim.start), i64::try_from(claim.duration))
        else {
            return;
        };
        let Some(leases) = Leases::for_hold(
            plan,
            &LeaseSpec {
                start,
                duration,
                assignee: claim.assignee,
                seat: claim.seat,
            },
            claim.nonce,
        ) else {
            return;
        };
        match self.claim_hold(claim, now).await {
            Ok(()) => self.release_leases(leases).await,
            Err(ApiError::Server(err)) => {
                trc::error!(err.caused_by(trc::location!()));
            }
            Err(_) => {}
        }
    }

    async fn lease_or_none(
        &self,
        plan: &Plan,
        spec: &LeaseSpec,
        nonce: u64,
        ttl: u64,
    ) -> ApiResult<Option<LeaseGuard<'_>>> {
        let Some(leases) = Leases::for_hold(plan, spec, nonce) else {
            return Err(ApiError::invalid("duration", "format"));
        };
        Ok(self.acquire_leases(leases, ttl, LeaseAcquire::Try).await?)
    }

    pub(crate) fn assert_changeable(
        &self,
        page: &BookingPage,
        booking: &Booking,
        now: u64,
        reschedule: bool,
    ) -> ApiResult<()> {
        if !matches!(
            booking.status,
            BookingStatus::Confirmed
                | BookingStatus::RescheduleRequested
                | BookingStatus::AwaitingApproval
        ) || (reschedule && booking.status == BookingStatus::AwaitingApproval)
        {
            return Err(ApiError::Closed {
                reason: Some("status"),
                status: None,
            });
        }
        let allowed = if reschedule {
            page.changes.allow_reschedule || booking.status == BookingStatus::RescheduleRequested
        } else {
            page.changes.allow_cancel
        };
        if !allowed {
            return Err(ApiError::Closed {
                reason: Some("notAllowed"),
                status: None,
            });
        }
        if reschedule
            && booking
                .history
                .values()
                .filter(|entry| {
                    entry.action == BookingHistoryAction::Rescheduled
                        && entry.actor == BookingActor::Booker
                })
                .count()
                >= MAX_BOOKER_RESCHEDULES
        {
            return Err(ApiError::Closed {
                reason: Some("limit"),
                status: None,
            });
        }
        if let Some(cutoff) = page.changes.change_cutoff
            && booking.status != BookingStatus::RescheduleRequested
            && booking.start.timestamp() - i64::try_from(cutoff.as_secs()).unwrap_or(i64::MAX)
                <= now as i64
        {
            return Err(ApiError::Closed {
                reason: Some("cutoff"),
                status: None,
            });
        }
        Ok(())
    }
}
