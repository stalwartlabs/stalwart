/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::push_history;
use super::{
    book::{booking_accounts, event_account},
    commit::{BookerDelivery, EmailSite, RenewedRoom, is_client_scheduled},
    lease::{BookingLease, LeaseAcquire, LeaseGuard, LeaseSpec, Leases},
    notify::{Change, ChangeActor, NoticeContext},
    page::LIMIT_CANCEL_MESSAGE,
    plan::{self, Plan},
    view::{BookingView, ManageResponse},
};
use crate::{
    Scheduler,
    api::{ApiError, ApiResult, Ctx, PowSolution, SignIn},
    busy::{BusyFilter, Freshness},
    objects::{Loaded, Saved, Written},
    video::RoomTeardown,
};
use common::auth::link_token::{HoldClaim, HoldOrigin, LinkToken, PowAction};
use groupware::calendar::event::writer::ItipMode;
use registry::{
    schema::{
        enums::{
            BookingActor, BookingCancelReason, BookingHistoryAction, BookingReasonMode,
            BookingStatus,
        },
        prelude::{Object, ObjectType, Property},
        structs::{
            Booking, BookingCancellation, BookingHistoryEntry, BookingKind, BookingPage,
            BookingProfile, PublicOptOut,
        },
    },
    types::{EnumImpl, datetime::UTCDateTime, id::ObjectId, list::List, map::Map},
};
use serde::{Deserialize, Serialize};
use store::{
    registry::write::{RegistryWrite, RegistryWriteResult},
    write::now,
};
use types::id::Id;

const DEAD_RECORD_FALLBACK_RETENTION: i64 = 30 * 86_400;

#[derive(Debug, Deserialize)]
pub(crate) struct ManageRequest {
    pub token: String,
    #[serde(default)]
    pub lang: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ExportResponse {
    booking: BookingView,
    created_at: i64,
    verified_at: Option<i64>,
    consent_at: Option<i64>,
    history: Vec<HistoryView>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct HistoryView {
    at: i64,
    actor: &'static str,
    action: &'static str,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct EraseResponse {
    deleted: bool,
}

#[derive(Debug, Deserialize)]
pub(crate) struct RescheduleRequest {
    pub token: String,
    pub hold: String,
    #[serde(default)]
    pub reason: Option<String>,
    #[serde(default)]
    pub pow: Option<PowSolution>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct CancelRequest {
    pub token: String,
    #[serde(default)]
    pub reason: Option<String>,
    #[serde(default)]
    pub message: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct PrefsRequest {
    pub token: String,
    #[serde(default)]
    pub email_reminders: Option<bool>,
    #[serde(default)]
    pub opt_out: Option<bool>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct BusyRequest {
    pub from: i64,
    pub to: i64,
}

#[derive(Serialize)]
pub(crate) struct BusyResponse {
    busy: Vec<BusyView>,
}

#[derive(Serialize)]
struct BusyView {
    start: i64,
    end: i64,
    tentative: bool,
}

struct Managed {
    booking: Loaded<Booking>,
    page: Loaded<BookingPage>,
    profile: Loaded<BookingProfile>,
}

struct Rescheduled {
    previous: Booking,
    updated: Booking,
    moved: bool,
    booker_ics: Option<String>,
    replaced: Option<RoomTeardown>,
}

impl Scheduler<'_> {
    pub(crate) async fn manage_view(
        &self,
        ctx: &Ctx<'_>,
        request: ManageRequest,
    ) -> ApiResult<ManageResponse> {
        self.guard_read(ctx).await?;
        let managed = self
            .load_managed(&request.token, BookingLease::Acquire)
            .await?;
        let mut response = self
            .manage_response(
                ctx,
                &managed.booking,
                &managed.page,
                &managed.profile.object,
            )
            .await?;
        response.brand = self
            .account_brand(managed.page.object.account_id.document_id(), request.lang)
            .await?;
        Ok(response)
    }

    pub(crate) async fn reschedule_response(
        &self,
        ctx: &Ctx<'_>,
        request: RescheduleRequest,
        ip_count: u64,
    ) -> ApiResult<ManageResponse> {
        let Managed {
            booking,
            page,
            profile,
        } = self
            .load_managed(&request.token, BookingLease::Held)
            .await?;
        self.guard_write_target(
            ctx,
            PowAction::Book,
            page.id.id(),
            request.pow.as_ref(),
            ip_count,
        )
        .await?;
        self.assert_changeable(&page.object, &booking.object, ctx.now, true)?;
        let Some(LinkToken::Hold(claim)) = LinkToken::decode(self.link_cipher()?, &request.hold)
        else {
            return Err(ApiError::NotAvailable);
        };
        match claim.origin {
            HoldOrigin::Reschedule {
                booking_id,
                generation,
            } if booking_id == booking.id.id()
                && generation == booking.object.generation
                && claim.page_id == page.id.id() => {}
            _ => return Err(ApiError::NotAvailable),
        }
        if claim.expires <= ctx.now {
            return Err(ApiError::Expired);
        }
        let reason = trimmed(request.reason);
        if reason
            .as_ref()
            .is_some_and(|reason| reason.len() > LIMIT_CANCEL_MESSAGE)
        {
            return Err(ApiError::invalid("reason", "tooLong"));
        }
        self.guard_address(&booking.object.booker_email).await?;
        for guest in booking.object.guests.iter() {
            self.guard_address(guest).await?;
        }
        self.claim_hold(&claim, ctx.now).await?;
        let email_site = self.email_site_of(&profile.object).await?;

        let now = ctx.now as i64;
        let start = i64::try_from(claim.start).map_err(|_| ApiError::NotAvailable)?;
        let duration = i64::try_from(claim.duration).map_err(|_| ApiError::NotAvailable)?;
        let plan = self
            .booking_plan(page.id, &profile.object, &page.object, now)
            .await?;
        let leases = Leases::for_hold(
            &plan,
            &LeaseSpec {
                start,
                duration,
                assignee: claim.assignee,
                seat: claim.seat,
            },
            claim.nonce,
        )
        .ok_or(ApiError::BOOKED)?;
        let leases = self
            .acquire_leases(
                leases,
                self.core.groupware.scheduling.booking.hold_duration,
                LeaseAcquire::Renew,
            )
            .await?
            .ok_or(ApiError::HELD)?;

        let accounts = booking_accounts(&page.object, &plan, claim.assignee);
        let new_account = event_account(&page.object, &accounts.0, &accounts.1);
        let booking_id = booking.id;
        let result = match self.event_lock(&page.object, new_account).await {
            Ok(lock) => {
                let result = self
                    .reschedule_locked(
                        ctx,
                        &page,
                        &plan,
                        &email_site,
                        &claim,
                        booking,
                        reason,
                        accounts,
                        new_account,
                    )
                    .await;
                if let Some(lock) = lock {
                    lock.release().await;
                }
                result
            }
            Err(err) => Err(err.into()),
        };
        leases.release().await;
        let Rescheduled {
            previous,
            updated,
            moved,
            booker_ics,
            replaced,
        } = result?;
        let mut ics = Vec::with_capacity(2);
        let cancel_ics = if moved {
            let cancel_ics = if is_client_scheduled(&page.object) {
                self.cancel_ics(&page.object, &email_site, &previous).await
            } else {
                None
            };
            self.detach_event(
                &page,
                &email_site,
                &previous,
                booking_id,
                BookerDelivery::Itip,
            )
            .await;
            cancel_ics
        } else {
            None
        };
        match replaced {
            Some(replaced) => replaced.spawn(self.0),
            None if updated.conference != previous.conference => {
                self.end_room(page.id, &previous, booking_id, now).await;
            }
            None => {}
        }
        if let Some(request) = booker_ics.as_deref() {
            ics.push(("REQUEST", request));
        }
        if let Some(cancel) = cancel_ics.as_deref() {
            ics.push(("CANCEL", cancel));
        }
        self.schedule_booking_tasks(booking_id, &updated, &page.object, ctx.now)
            .await;
        let manage = LinkToken::Manage {
            booking_id: booking_id.id(),
            generation: updated.generation,
        }
        .encode(self.link_cipher()?);
        let config = &self.core.groupware.scheduling.booking;
        self.notify_change(
            &NoticeContext {
                page: &page.object,
                profile: &profile.object,
                email_site: &email_site,
                booking: &updated,
                tz: plan.tz,
                from_local_part: &config.from_local_part,
                from_name: config.from_name.as_deref(),
            },
            Change::Rescheduled {
                previous_start: previous.start.timestamp(),
            },
            ChangeActor::Booker,
            manage.as_deref(),
            &ics,
        )
        .await;
        let updated = Loaded {
            id: booking_id,
            revision: 0,
            object: updated,
        };
        self.manage_response(ctx, &updated, &page, &profile.object)
            .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn reschedule_locked(
        &self,
        ctx: &Ctx<'_>,
        page: &Loaded<BookingPage>,
        plan: &Plan,
        email_site: &EmailSite,
        claim: &HoldClaim,
        booking: Loaded<Booking>,
        reason: Option<String>,
        (host_ids, resource_ids): (Map<Id>, Map<Id>),
        new_account: u32,
    ) -> ApiResult<Rescheduled> {
        let now = ctx.now as i64;
        let start = claim.start as i64;
        let duration = claim.duration as i64;
        let exclude_uid = booking.object.event_uid.as_deref();
        if !self
            .slot_still_free(
                plan,
                start,
                duration,
                claim.assignee,
                exclude_uid.as_slice(),
                Some(booking.id),
                false,
                self.hold_issued_at(claim, now),
                now,
            )
            .await?
        {
            return Err(ApiError::BOOKED);
        }

        let at = UTCDateTime::from_timestamp(now);
        let mut updated = booking.object.clone();
        updated.previous_start = Some(booking.object.start);
        updated.start = UTCDateTime::from_timestamp(start);
        updated.end = UTCDateTime::from_timestamp(start + duration);
        updated.status = BookingStatus::Confirmed;
        updated.reschedule_reason = reason;
        updated.suggested_times = List::default();
        updated.host_ids = host_ids;
        updated.resource_ids = resource_ids;
        updated.purge_at = self.purge_at(&page.object, &updated);
        push_history(
            &mut updated.history,
            BookingHistoryEntry {
                at,
                actor: BookingActor::Booker,
                action: BookingHistoryAction::Rescheduled,
                account_id: None,
                note: None,
            },
        );
        let moved = booking.object.event_id.is_some()
            && (matches!(page.object.kind, BookingKind::Group(_))
                || booking
                    .object
                    .event_account_id
                    .is_none_or(|account| account.document_id() != new_account));
        if moved {
            updated.calendar_id = None;
            updated.event_id = None;
            updated.event_account_id = None;
            updated.event_etag = None;
            updated.event_uid = None;
            if matches!(page.object.kind, BookingKind::Group(_)) {
                updated.conference = None;
            }
        }
        let rescheduled =
            updated.start != booking.object.start || updated.end != booking.object.end;
        let renewal = if rescheduled && !matches!(page.object.kind, BookingKind::Group(_)) {
            self.renew_timed_room(
                &page.object,
                &mut updated,
                booking.id,
                new_account,
                &email_site.base_url,
            )
            .await?
        } else {
            None
        };
        let (renewed, replaced) = match renewal {
            Some(RenewedRoom { room, replaced }) => (Some(room), Some(replaced)),
            None => (None, None),
        };
        let event = match self
            .write_booking_event(
                page,
                email_site,
                new_account,
                &updated,
                booking.id,
                BookerDelivery::Notice,
            )
            .await
        {
            Ok(event) => event,
            Err(err) => {
                if let Some(room) = &renewed {
                    self.discard_room(room).await;
                }
                return Err(err);
            }
        };
        let created_room = event.created_room().or(renewed);
        let created = event.created.then_some((
            event.account_id,
            event.written.calendar_id,
            event.written.document_id,
        ));
        let booker_ics = event.apply(&mut updated);
        let booking_id = booking.id;
        let failure = match self.save(booking, updated).await {
            Ok(Written {
                saved: Saved::Done,
                old,
                new,
            }) => {
                trc::event!(
                    Scheduling(trc::SchedulingEvent::BookingChanged),
                    AccountId = new.account_id.document_id(),
                    Id = booking_id.id(),
                );
                return Ok(Rescheduled {
                    previous: old,
                    updated: new,
                    moved,
                    booker_ics,
                    replaced,
                });
            }
            Ok(_) => ApiError::NotAvailable,
            Err(err) => err.into(),
        };
        match created {
            Some((account_id, calendar_id, document_id)) => {
                if let Err(err) = self
                    .delete_event(
                        account_id,
                        calendar_id,
                        document_id,
                        ItipMode::Suppress,
                        &[],
                    )
                    .await
                {
                    trc::error!(err.caused_by(trc::location!()));
                }
            }
            None => {
                self.restore_event(page, email_site, booking_id).await;
            }
        }
        if let Some(room) = &created_room {
            self.discard_room(room).await;
        }
        Err(failure)
    }

    async fn restore_event(
        &self,
        page: &Loaded<BookingPage>,
        email_site: &EmailSite,
        booking_id: Id,
    ) {
        let fresh = match self.load_fresh::<Booking>(booking_id).await {
            Ok(Some(fresh)) => fresh,
            Ok(None) => return,
            Err(err) => {
                trc::error!(err.caused_by(trc::location!()));
                return;
            }
        };
        let (Some(account), Some(_)) = (fresh.object.event_account_id, fresh.object.event_id)
        else {
            return;
        };
        if let Err(err) = self
            .write_booking_event(
                page,
                email_site,
                account.document_id(),
                &fresh.object,
                booking_id,
                BookerDelivery::Notice,
            )
            .await
        {
            trc::event!(
                Scheduling(trc::SchedulingEvent::MessageFailed),
                Id = booking_id.id(),
                Details = "Failed to restore booking event after a conflict",
                Reason = format!("{err:?}"),
            );
        }
    }

    pub(crate) async fn cancel_response(
        &self,
        ctx: &Ctx<'_>,
        request: CancelRequest,
    ) -> ApiResult<ManageResponse> {
        let Managed {
            booking,
            page,
            profile,
        } = self
            .load_managed(&request.token, BookingLease::Held)
            .await?;
        self.assert_changeable(&page.object, &booking.object, ctx.now, false)?;
        let mode = page.object.changes.cancel_reason;
        let reason = match trimmed(request.reason) {
            Some(_) if mode == BookingReasonMode::Hidden => None,
            Some(reason) => Some(
                BookingCancelReason::parse(&reason)
                    .ok_or_else(|| ApiError::invalid("reason", "unknown"))?,
            ),
            None if mode == BookingReasonMode::Required => {
                return Err(ApiError::invalid("reason", "required"));
            }
            None => None,
        };
        let message = trimmed(request.message);
        if message
            .as_ref()
            .is_some_and(|message| message.len() > LIMIT_CANCEL_MESSAGE)
        {
            return Err(ApiError::invalid("message", "tooLong"));
        }
        let email_site = self.email_site_of(&profile.object).await?;

        let at = UTCDateTime::from_timestamp(ctx.now as i64);
        let booking_id = booking.id;
        let mut updated = booking.object.clone();
        updated.status = BookingStatus::Cancelled;
        updated.cancellation = Some(BookingCancellation {
            at,
            by: BookingActor::Booker,
            reason,
            message,
        });
        push_history(
            &mut updated.history,
            BookingHistoryEntry {
                at,
                actor: BookingActor::Booker,
                action: BookingHistoryAction::Cancelled,
                account_id: None,
                note: None,
            },
        );
        let Written {
            saved: Saved::Done,
            old: previous,
            new: updated,
        } = self
            .retire_booking(&page, booking, updated, ctx.now as i64)
            .await?
        else {
            return Err(ApiError::NotAvailable);
        };
        trc::event!(
            Scheduling(trc::SchedulingEvent::BookingChanged),
            AccountId = updated.account_id.document_id(),
            Id = booking_id.id(),
        );
        let cancel_ics = self.cancel_ics(&page.object, &email_site, &previous).await;
        self.detach_event(
            &page,
            &email_site,
            &previous,
            booking_id,
            BookerDelivery::Notice,
        )
        .await;
        self.end_room(page.id, &previous, booking_id, ctx.now as i64)
            .await;

        let config = &self.core.groupware.scheduling.booking;
        let tz = self.page_tz(&profile.object, &page.object).await?;
        self.notify_change(
            &NoticeContext {
                page: &page.object,
                profile: &profile.object,
                email_site: &email_site,
                booking: &updated,
                tz,
                from_local_part: &config.from_local_part,
                from_name: config.from_name.as_deref(),
            },
            Change::Cancelled,
            ChangeActor::Booker,
            None,
            cancel_ics.as_deref().map(|ics| ("CANCEL", ics)).as_slice(),
        )
        .await;
        let updated = Loaded {
            id: booking_id,
            revision: 0,
            object: updated,
        };
        self.manage_response(ctx, &updated, &page, &profile.object)
            .await
    }

    pub(crate) async fn prefs_response(
        &self,
        ctx: &Ctx<'_>,
        request: PrefsRequest,
    ) -> ApiResult<ManageResponse> {
        let Managed {
            mut booking,
            page,
            profile,
        } = self
            .load_managed(&request.token, BookingLease::Held)
            .await?;
        if request.opt_out == Some(true) && booking.object.verified_at.is_none() {
            return Err(ApiError::Forbidden);
        }
        if let Some(email_reminders) = request
            .email_reminders
            .filter(|value| *value != booking.object.email_reminders)
        {
            let mut updated = booking.object.clone();
            updated.email_reminders = email_reminders;
            let id = booking.id;
            let Written {
                saved: Saved::Done,
                new,
                ..
            } = self.save(booking, updated).await?
            else {
                return Err(ApiError::NotAvailable);
            };
            booking = Loaded {
                id,
                revision: 0,
                object: new,
            };
        }
        if request.opt_out == Some(true) {
            self.opt_out_bookings(&booking.object.booker_email, ctx.now)
                .await?;
        }
        self.manage_response(ctx, &booking, &page, &profile.object)
            .await
    }

    pub(crate) async fn export_response(
        &self,
        ctx: &Ctx<'_>,
        request: ManageRequest,
    ) -> ApiResult<ExportResponse> {
        self.guard_read(ctx).await?;
        let Managed {
            booking,
            page,
            profile,
        } = self
            .load_managed(&request.token, BookingLease::Acquire)
            .await?;
        let item = &booking.object;
        Ok(ExportResponse {
            created_at: item.created_at.timestamp(),
            verified_at: item.verified_at.map(|at| at.timestamp()),
            consent_at: item.consent_at.map(|at| at.timestamp()),
            history: item
                .history
                .iter()
                .map(|entry| HistoryView {
                    at: entry.at.timestamp(),
                    actor: entry.actor.as_str(),
                    action: entry.action.as_str(),
                })
                .collect(),
            booking: self
                .booking_view(ctx, &booking, &page, &profile.object)
                .await?,
        })
    }

    pub(crate) async fn erase_response(
        &self,
        ctx: &Ctx<'_>,
        request: ManageRequest,
    ) -> ApiResult<EraseResponse> {
        let Managed {
            booking,
            page,
            profile,
        } = self
            .load_managed(&request.token, BookingLease::Held)
            .await?;
        let closed = matches!(
            booking.object.status,
            BookingStatus::Declined | BookingStatus::Cancelled | BookingStatus::Expired
        ) || booking.object.end.timestamp() <= ctx.now as i64;
        if closed {
            if booking.object.status == BookingStatus::AwaitingApproval
                && booking.object.event_id.is_some()
            {
                let email_site = self.email_site_of(&profile.object).await?;
                self.detach_event(
                    &page,
                    &email_site,
                    &booking.object,
                    booking.id,
                    BookerDelivery::Itip,
                )
                .await;
            }
            let object_id = ObjectId::new(ObjectType::Booking, booking.id);
            let object = Object::with_revision(booking.object.into(), booking.revision);
            return match self
                .registry()
                .write(RegistryWrite::delete_object(object_id, &object))
                .await
                .map_err(|err| err.caused_by(trc::location!()))?
            {
                RegistryWriteResult::Success(_) => Ok(EraseResponse { deleted: true }),
                _ => Err(ApiError::NotAvailable),
            };
        }
        let mut updated = booking.object.clone();
        updated.answers = List::default();
        updated.note = None;
        updated.booker_phone = None;
        if updated == booking.object {
            return Ok(EraseResponse { deleted: false });
        }
        if let Some(account) = updated.event_account_id
            && updated.event_id.is_some()
        {
            let email_site = self.email_site_of(&profile.object).await?;
            self.write_booking_event(
                &page,
                &email_site,
                account.document_id(),
                &updated,
                booking.id,
                BookerDelivery::Itip,
            )
            .await?
            .apply(&mut updated);
        }
        if let Saved::Conflict = self.save(booking, updated).await?.saved {
            return Err(ApiError::NotAvailable);
        }
        Ok(EraseResponse { deleted: false })
    }

    pub(crate) async fn busy_response(
        &self,
        ctx: &Ctx<'_>,
        request: BusyRequest,
    ) -> ApiResult<BusyResponse> {
        self.guard_read(ctx).await?;
        let account_id = self.signed_in_account(ctx, SignIn::Required).await?.ok_or(
            ApiError::SignInRequired {
                audience: "signedIn",
            },
        )?;
        let max_range = i64::try_from(self.core.groupware.scheduling.booking.max_slot_range)
            .unwrap_or(i64::MAX);
        let to = request.to.min(request.from.saturating_add(max_range));
        if to <= request.from {
            return Err(ApiError::invalid("to", "format"));
        }
        let mut busy = Vec::new();
        BusyFilter {
            start: request.from,
            end: to,
            exclude_uids: &[],
            book_over: &[],
            session_prefix: None,
            freshness: Freshness::Cached,
        }
        .collect(self, account_id, |interval| {
            busy.push(BusyView {
                start: interval.start,
                end: interval.end,
                tentative: interval.tentative,
            })
        })
        .await?;
        busy.sort_unstable_by_key(|interval| (interval.start, interval.end));
        Ok(BusyResponse { busy })
    }

    pub(crate) async fn booking_lease(&self, token: &str) -> ApiResult<LeaseGuard<'_>> {
        let Some(LinkToken::Manage { booking_id, .. }) =
            LinkToken::decode(self.link_cipher()?, token)
        else {
            return Err(ApiError::NotAvailable);
        };
        self.acquire_booking_lease(booking_id)
            .await?
            .ok_or(ApiError::RateLimited { retry_after: 1 })
    }

    async fn load_managed(&self, token: &str, lease: BookingLease) -> ApiResult<Managed> {
        let booking = self.booking_from_manage(token).await?;
        let page = self
            .load::<BookingPage>(booking.object.page_id.ok_or(ApiError::NotAvailable)?)
            .await?
            .ok_or(ApiError::NotAvailable)?;
        let booking = self
            .reconcile_booking(booking, Some(&page.object), now(), lease)
            .await?;
        let profile = self
            .profile_of_account(page.object.account_id)
            .await?
            .ok_or(ApiError::NotAvailable)?;
        Ok(Managed {
            booking,
            page,
            profile,
        })
    }

    pub(crate) async fn detach_event(
        &self,
        page: &Loaded<BookingPage>,
        email_site: &EmailSite,
        previous: &Booking,
        booking_id: Id,
        delivery: BookerDelivery<'_>,
    ) {
        if let Err(err) = self
            .detach_event_inner(page, email_site, previous, booking_id, delivery)
            .await
        {
            match err {
                ApiError::Server(err) => {
                    trc::error!(err.caused_by(trc::location!()));
                }
                err => {
                    trc::event!(
                        Scheduling(trc::SchedulingEvent::MessageFailed),
                        Details = "Failed to detach booking event",
                        Reason = format!("{err:?}"),
                    );
                }
            }
        }
    }

    async fn detach_event_inner(
        &self,
        page: &Loaded<BookingPage>,
        email_site: &EmailSite,
        previous: &Booking,
        booking_id: Id,
        delivery: BookerDelivery<'_>,
    ) -> ApiResult<()> {
        let (Some(account), Some(calendar), Some(document)) = (
            previous.event_account_id,
            previous.calendar_id,
            previous.event_id,
        ) else {
            return Ok(());
        };
        let account_id = account.document_id();
        let skip = self.booker_skip(delivery, &page.object, previous).await;
        let lock = self.event_lock(&page.object, account_id).await?;
        let remaining = if matches!(page.object.kind, BookingKind::Group(_)) {
            self.find_session_booking(
                page.id,
                previous.start.timestamp(),
                Some(booking_id),
                now() as i64,
                |other| other.event_id == previous.event_id,
            )
            .await?
        } else {
            None
        };
        let result = match remaining {
            Some(other) => self
                .write_booking_event(
                    page,
                    email_site,
                    account_id,
                    &other.object,
                    other.id,
                    match delivery {
                        BookerDelivery::Itip => BookerDelivery::Itip,
                        BookerDelivery::Notice | BookerDelivery::Departing(_) => {
                            BookerDelivery::Departing(previous)
                        }
                    },
                )
                .await
                .map(|_| ()),
            None => self
                .delete_event(
                    account_id,
                    calendar.document_id(),
                    document.document_id(),
                    if previous.status == BookingStatus::AwaitingApproval {
                        ItipMode::Suppress
                    } else {
                        ItipMode::Send
                    },
                    skip,
                )
                .await
                .map(|_| ())
                .map_err(Into::into),
        };
        if let Some(lock) = lock {
            lock.release().await;
        }
        result
    }

    pub(crate) fn purge_at(&self, page: &BookingPage, booking: &Booking) -> Option<UTCDateTime> {
        self.purge_from(page, booking.end.timestamp())
    }

    pub(crate) async fn retire_booking(
        &self,
        page: &Loaded<BookingPage>,
        booking: Loaded<Booking>,
        mut updated: Booking,
        now: i64,
    ) -> trc::Result<Written<Booking>> {
        let page_id = page.id.id();
        if self.keeps_dead_record(page_id).await {
            updated.purge_at = Some(self.purge_from(&page.object, now).unwrap_or_else(|| {
                UTCDateTime::from_timestamp(now.saturating_add(DEAD_RECORD_FALLBACK_RETENTION))
            }));
            let written = self.save(booking, updated).await;
            if !matches!(
                written,
                Ok(Written {
                    saved: Saved::Done,
                    ..
                })
            ) {
                self.release_dead_record(page_id).await;
            }
            written
        } else {
            updated.purge_at = Some(UTCDateTime::from_timestamp(now));
            let (saved, old) = self.remove(booking).await?;
            Ok(Written {
                saved,
                old,
                new: updated,
            })
        }
    }

    fn purge_from(&self, page: &BookingPage, from: i64) -> Option<UTCDateTime> {
        let retention = match (
            page.retention.map(|retention| retention.as_secs()),
            self.core.groupware.scheduling.hold_bookings_for,
        ) {
            (Some(own), Some(server)) => own.min(server),
            (Some(own), None) => own,
            (None, Some(server)) => server,
            (None, None) => return None,
        };
        Some(UTCDateTime::from_timestamp(
            from.saturating_add(plan::secs(retention)),
        ))
    }

    async fn opt_out_bookings(&self, email: &str, now: u64) -> ApiResult<()> {
        let email = email.to_ascii_lowercase();
        let existing = self
            .registry()
            .primary_key(
                ObjectType::PublicOptOut.into(),
                Property::Email,
                email.as_bytes().to_vec(),
            )
            .await?;
        match existing {
            Some(id) => {
                if let Some(current) = self.load::<PublicOptOut>(id.id()).await?
                    && !current.object.bookings
                {
                    let mut updated = current.object.clone();
                    updated.bookings = true;
                    self.save(current, updated).await?;
                }
            }
            None => {
                self.insert(PublicOptOut {
                    email,
                    polls: false,
                    bookings: true,
                    created_at: UTCDateTime::from_timestamp(now as i64),
                })
                .await?;
            }
        }
        Ok(())
    }
}

fn trimmed(value: Option<String>) -> Option<String> {
    value
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
}
