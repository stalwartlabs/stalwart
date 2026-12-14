/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::push_history;
use super::{
    commit::{BookerDelivery, Commit, Committed, EmailSite},
    hold::ReserveRequest,
    is_paused,
    lease::{LeaseAcquire, LeaseSpec, Leases},
    notify::NoticeContext,
    page::{
        LIMIT_ANSWER, LIMIT_EMAIL, LIMIT_LOCATION, LIMIT_NAME, LIMIT_NOTE, LIMIT_PHONE,
        location_key, question_max_length, validate_private_link,
    },
    plan::{Mode, Plan, Probe},
    view::BookingView,
};
use crate::{
    Scheduler,
    api::{ApiError, ApiResult, Ctx, FieldError, PowSolution},
    busy::Freshness,
    codes::{CodeTarget, tagged_key},
    objects::{Loaded, Saved},
};
use common::{
    KV_SCHEDULING,
    auth::link_token::{HoldClaim, HoldOrigin, LinkToken, PowAction, PrivateLinkClaim},
    brand::public::LocalizedBrand,
    i18n,
};
use registry::{
    schema::{
        enums::{
            BookingActor, BookingEmailVerification, BookingHistoryAction, BookingHostStatus,
            BookingStatus, FormQuestionKind, Locale as BookingLocale, TimeZone,
        },
        structs::{
            Booking, BookingHistoryEntry, BookingKind, BookingLocation, BookingLocationChoice,
            BookingPage, BookingProfile, FormAnswer,
        },
    },
    types::{EnumImpl, datetime::UTCDateTime, list::List, map::Map},
};
use serde::{Deserialize, Serialize};
use store::{
    dispatch::lookup::KeyValue,
    rand::{RngExt, rng},
};
use trc::AddContext;
use types::id::Id;
use utils::{sanitize_envelope_address, text::substring};

#[cfg(stalwart_tests)]
use std::{
    sync::atomic::{AtomicBool, Ordering},
    time::Duration,
};

const TAG_HOLD_USED: u8 = b'x';
const MAX_KEY_LEN: usize = 64;
const MAX_ANSWER_VALUES: usize = 64;
const REPLACE_ATTEMPTS: usize = 3;
#[cfg(stalwart_tests)]
pub static PAUSE_NEXT_BOOK: AtomicBool = AtomicBool::new(false);
#[cfg(stalwart_tests)]
pub static BOOK_PAUSED: AtomicBool = AtomicBool::new(false);

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct BookRequest {
    pub hold: String,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub email: Option<String>,
    #[serde(default)]
    pub phone: Option<String>,
    #[serde(default)]
    pub guests: Option<Vec<String>>,
    #[serde(default)]
    pub answers: Option<Vec<AnswerInput>>,
    #[serde(default)]
    pub note: Option<String>,
    #[serde(default)]
    pub location: Option<LocationInput>,
    #[serde(default)]
    pub time_zone: Option<String>,
    #[serde(default)]
    pub locale: Option<String>,
    #[serde(default)]
    pub consent: Option<bool>,
    #[serde(default)]
    pub email_reminders: Option<bool>,
    #[serde(default)]
    pub pow: Option<PowSolution>,
    #[serde(default)]
    pub replaces: Option<String>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct AnswerInput {
    pub key: String,
    #[serde(default)]
    pub values: Option<Vec<String>>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct LocationInput {
    pub key: String,
    #[serde(default)]
    pub value: Option<String>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct VerifyRequest {
    pub token: String,
    #[serde(default)]
    pub code: Option<String>,
    #[serde(default)]
    pub lang: Option<String>,
    #[serde(default)]
    pub peek: bool,
}

#[derive(Debug, Deserialize)]
pub(crate) struct ResendRequest {
    pub token: String,
    #[serde(default)]
    pub pow: Option<PowSolution>,
    #[serde(default)]
    pub check: bool,
}

#[derive(Serialize)]
pub(crate) struct ResendResponse {
    #[serde(skip_serializing_if = "Option::is_none")]
    status: Option<&'static str>,
}

#[derive(Serialize)]
pub(crate) struct BookResponse {
    status: &'static str,
    manage: Option<String>,
    verify: Option<VerifyView>,
    booking: Option<BookingView>,
}

#[derive(Serialize)]
pub(crate) struct VerifyResponse {
    #[serde(flatten)]
    reply: Option<BookResponse>,
    #[serde(skip_serializing_if = "Option::is_none")]
    brand: Option<LocalizedBrand>,
}

#[derive(Serialize)]
struct VerifyView {
    mode: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    token: Option<String>,
    expires: u64,
}

struct BookerInput {
    name: String,
    email: String,
    phone: Option<String>,
    guests: Vec<String>,
    answers: List<FormAnswer>,
    note: Option<String>,
    location: Option<BookingLocationChoice>,
    time_zone: Option<TimeZone>,
    locale: Option<BookingLocale>,
    consent: bool,
    email_reminders: bool,
}

impl Scheduler<'_> {
    pub(crate) async fn book_response(
        &self,
        ctx: &Ctx<'_>,
        request: BookRequest,
    ) -> ApiResult<BookResponse> {
        let Some(LinkToken::Hold(claim)) = LinkToken::decode(self.link_cipher()?, &request.hold)
        else {
            return Err(ApiError::NotAvailable);
        };
        let ip_count = self.guard_write_ip(ctx).await?;
        if claim.expires <= ctx.now {
            return Err(ApiError::Expired);
        }
        let link = match &claim.origin {
            HoldOrigin::Page => None,
            HoldOrigin::PrivateLink(link) => Some(link),
            HoldOrigin::Reschedule { .. } => return Err(ApiError::NotAvailable),
        };
        let page = self
            .load::<BookingPage>(Id::new(claim.page_id))
            .await?
            .ok_or(ApiError::NotAvailable)?;
        let profile = self
            .profile_of_account(page.object.account_id)
            .await?
            .ok_or(ApiError::NotAvailable)?;
        self.assert_bookable(ctx, &profile.object, &page, link)
            .await?;
        self.guard_write_target(
            ctx,
            PowAction::Book,
            page.id.id(),
            request.pow.as_ref(),
            ip_count,
        )
        .await?;
        let replaces = self.pending_request(request.replaces.as_deref(), ctx.now)?;
        let input = validate_booking(
            &page.object,
            self.core.groupware.scheduling.booking.max_guests,
            request,
        )?;
        self.guard_address(&input.email).await?;
        for guest in &input.guests {
            self.guard_address(guest).await?;
        }
        let email_site = self.email_site_of(&profile.object).await?;
        self.claim_hold(&claim, ctx.now).await?;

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
        let hold_duration = self.core.groupware.scheduling.booking.hold_duration;
        let leases = self
            .acquire_leases(leases, hold_duration, LeaseAcquire::Renew)
            .await?
            .ok_or(ApiError::HELD)?;

        let accounts = booking_accounts(&page.object, &plan, claim.assignee);
        let event_account = event_account(&page.object, &accounts.0, &accounts.1);
        #[cfg(stalwart_tests)]
        if PAUSE_NEXT_BOOK.swap(false, Ordering::Relaxed) {
            BOOK_PAUSED.store(true, Ordering::Relaxed);
            while BOOK_PAUSED.load(Ordering::Relaxed) {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        }
        let result = match self.event_lock(&page.object, event_account).await {
            Ok(lock) => {
                let result = self
                    .book_locked(
                        ctx,
                        &page,
                        &plan,
                        &email_site,
                        &claim,
                        input,
                        accounts,
                        event_account,
                        replaces,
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
        let committed = result?;
        self.after_commit(ctx, &page, &profile.object, &plan, &email_site, committed)
            .await
    }

    pub(crate) fn pending_request(&self, token: Option<&str>, now: u64) -> ApiResult<Option<Id>> {
        let Some(token) = token.filter(|token| !token.is_empty()) else {
            return Ok(None);
        };
        Ok(match LinkToken::decode(self.link_cipher()?, token) {
            Some(
                LinkToken::VerifyCode {
                    booking_id,
                    expires,
                }
                | LinkToken::VerifyResend {
                    booking_id,
                    expires,
                },
            ) if expires > now => Some(Id::new(booking_id)),
            _ => None,
        })
    }

    pub(crate) async fn replaced_request(
        &self,
        booking_id: Option<Id>,
        page_id: Id,
        start: i64,
        freshness: Freshness,
    ) -> trc::Result<Option<Loaded<Booking>>> {
        let Some(booking_id) = booking_id else {
            return Ok(None);
        };
        let booking = match freshness {
            Freshness::Current => self.load_fresh::<Booking>(booking_id).await?,
            Freshness::Cached => self.load::<Booking>(booking_id).await?,
        };
        Ok(booking.filter(|booking| {
            booking.object.status == BookingStatus::AwaitingVerification
                && booking.object.page_id == Some(page_id)
                && booking.object.start.timestamp() == start
        }))
    }

    async fn drop_replaced(&self, mut replaced: Loaded<Booking>, page_id: Id) -> trc::Result<()> {
        let booking_id = replaced.id;
        let start = replaced.object.start.timestamp();
        for _ in 0..REPLACE_ATTEMPTS {
            match self.remove(replaced).await? {
                (Saved::Done, _) => {
                    self.clear_code(CodeTarget::Booking(booking_id)).await;
                    return Ok(());
                }
                (Saved::Conflict, _) => {
                    match self
                        .replaced_request(Some(booking_id), page_id, start, Freshness::Current)
                        .await?
                    {
                        Some(fresh) => replaced = fresh,
                        None => return Ok(()),
                    }
                }
            }
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    async fn book_locked(
        &self,
        ctx: &Ctx<'_>,
        page: &Loaded<BookingPage>,
        plan: &Plan,
        email_site: &EmailSite,
        claim: &HoldClaim,
        input: BookerInput,
        (host_ids, resource_ids): (Map<Id>, Map<Id>),
        event_account: u32,
        replaces: Option<Id>,
    ) -> ApiResult<Committed> {
        let now = ctx.now as i64;
        let start = claim.start as i64;
        let duration = claim.duration as i64;
        let replaced = self
            .replaced_request(replaces, page.id, start, Freshness::Current)
            .await?;
        if !self
            .slot_still_free(
                plan,
                start,
                duration,
                claim.assignee,
                &[],
                replaced.as_ref().map(|booking| booking.id),
                has_offered_times(
                    &page.object,
                    match &claim.origin {
                        HoldOrigin::PrivateLink(link) => Some(link.name.as_str()),
                        _ => None,
                    },
                ),
                self.hold_issued_at(claim, now),
                now,
            )
            .await?
        {
            return Err(ApiError::BOOKED);
        }
        let config = &page.object.confirmation;
        let status = if page.object.form.verify_email != BookingEmailVerification::Off {
            BookingStatus::AwaitingVerification
        } else if config.require_approval {
            BookingStatus::AwaitingApproval
        } else {
            BookingStatus::Confirmed
        };
        let at = UTCDateTime::from_timestamp(now);
        let mut history = List::default();
        history.push(BookingHistoryEntry {
            at,
            actor: BookingActor::Booker,
            action: BookingHistoryAction::Created,
            account_id: None,
            note: None,
        });
        let booking = Booking {
            status,
            start: UTCDateTime::from_timestamp(start),
            end: UTCDateTime::from_timestamp(start + duration),
            host_ids,
            resource_ids,
            private_link: match &claim.origin {
                HoldOrigin::PrivateLink(link) => Some(link.name.clone()),
                _ => None,
            },
            guests: Map::new(input.guests),
            location: input.location,
            answers: input.answers,
            note: input.note,
            email_reminders: input.email_reminders,
            account_id: page.object.account_id,
            page_id: Some(page.id),
            booker_name: input.name,
            booker_email: input.email,
            booker_phone: input.phone,
            locale: input.locale,
            time_zone: input.time_zone,
            source: BookingActor::Booker,
            consent_at: input.consent.then_some(at),
            history,
            generation: rng().random::<u64>() >> 1,
            created_at: at,
            ..Default::default()
        };
        let committed = self
            .commit_booking(
                Commit {
                    page,
                    email_site,
                    event_account,
                    booking,
                    existing: None,
                    delivery: BookerDelivery::Notice,
                },
                ctx.now,
            )
            .await?;
        if let Some(replaced) = replaced {
            let booking_id = replaced.id;
            if let Err(err) = self.drop_replaced(replaced, page.id).await {
                trc::error!(err.id(booking_id.id()).caused_by(trc::location!()));
            }
        }
        Ok(committed)
    }

    pub(crate) async fn verify_response(
        &self,
        ctx: &Ctx<'_>,
        request: VerifyRequest,
    ) -> ApiResult<VerifyResponse> {
        let (booking_id, expires, code_mode) =
            match LinkToken::decode(self.link_cipher()?, &request.token) {
                Some(LinkToken::VerifyCode {
                    booking_id,
                    expires,
                }) => (Id::new(booking_id), expires, true),
                Some(LinkToken::VerifyLink {
                    booking_id,
                    expires,
                }) => (Id::new(booking_id), expires, false),
                _ => return Err(ApiError::NotAvailable),
            };
        if expires <= ctx.now {
            return Err(ApiError::Expired);
        }
        if request.peek {
            let brand = match request.lang {
                Some(lang) => {
                    self.guard_read(ctx).await?;
                    let booking = self
                        .load::<Booking>(booking_id)
                        .await?
                        .ok_or(ApiError::NotAvailable)?;
                    self.account_brand(booking.object.account_id.document_id(), Some(lang))
                        .await?
                }
                None => None,
            };
            return Ok(VerifyResponse { reply: None, brand });
        }
        self.guard_write_ip(ctx).await?;
        let lease = self
            .acquire_booking_lease(booking_id.id())
            .await?
            .ok_or(ApiError::RateLimited { retry_after: 1 })?;
        let result =
            Box::pin(self.verify_locked(ctx, booking_id, code_mode, request.code.as_deref())).await;
        lease.release().await;
        let (reply, owner_id) = result?;
        Ok(VerifyResponse {
            reply: Some(reply),
            brand: self.account_brand(owner_id, request.lang).await?,
        })
    }

    async fn verify_locked(
        &self,
        ctx: &Ctx<'_>,
        booking_id: Id,
        code_mode: bool,
        code: Option<&str>,
    ) -> ApiResult<(BookResponse, u32)> {
        let booking = self
            .load::<Booking>(booking_id)
            .await?
            .ok_or(ApiError::NotAvailable)?;
        let page = self
            .load::<BookingPage>(booking.object.page_id.ok_or(ApiError::NotAvailable)?)
            .await?
            .ok_or(ApiError::NotAvailable)?;
        let profile = self
            .profile_of_account(page.object.account_id)
            .await?
            .ok_or(ApiError::NotAvailable)?;
        let owner_id = page.object.account_id.document_id();
        match booking.object.status {
            BookingStatus::AwaitingVerification => {}
            BookingStatus::Confirmed | BookingStatus::AwaitingApproval
                if booking.object.verified_at.is_some() =>
            {
                return self
                    .book_reply(ctx, &booking, &page, &profile.object)
                    .await
                    .map(|reply| (reply, owner_id));
            }
            _ => return Err(ApiError::NotAvailable),
        }
        if code_mode {
            self.check_code(CodeTarget::Booking(booking_id), code.unwrap_or_default())
                .await?;
        }

        let email_site = self.email_site_of(&profile.object).await?;
        let now = ctx.now as i64;
        let start = booking.object.start.timestamp();
        let duration = booking.object.end.timestamp() - start;
        let plan = self
            .booking_plan(page.id, &profile.object, &page.object, now)
            .await?;
        let assignee = booking_assignee(&page.object, &plan, &booking.object);
        let event_account = event_account(
            &page.object,
            &booking.object.host_ids,
            &booking.object.resource_ids,
        );
        let nonce = rng().random::<u64>();
        let offered = has_offered_times(&page.object, booking.object.private_link.as_deref());
        let notice_from = booking.object.created_at.timestamp().min(now);
        let lock = self.event_lock(&page.object, event_account).await?;
        let reservation = self
            .reserve(
                &plan,
                &ReserveRequest {
                    start,
                    duration,
                    only: assignee,
                    exclude_uid: None,
                    exclude_booking: Some(booking_id),
                    offered,
                    round_robin: false,
                    nonce,
                    ttl: self.core.groupware.scheduling.booking.hold_duration,
                    notice_from,
                },
                now,
            )
            .await;
        let reservation = match reservation {
            Ok(reservation) => reservation,
            Err(ApiError::Taken(_) | ApiError::Full) => {
                if let Some(lock) = lock {
                    lock.release().await;
                }
                let leases = Leases::for_hold(
                    &plan,
                    &LeaseSpec {
                        start,
                        duration,
                        assignee,
                        seat: None,
                    },
                    rng().random::<u64>(),
                )
                .ok_or(ApiError::BOOKED)?;
                let leases = self
                    .acquire_leases(
                        leases,
                        self.core.groupware.scheduling.booking.hold_duration,
                        LeaseAcquire::Try,
                    )
                    .await?
                    .ok_or(ApiError::RateLimited { retry_after: 1 })?;
                let result = self
                    .verify_lost(
                        ctx,
                        &page,
                        &profile.object,
                        &plan,
                        booking_id,
                        offered,
                        notice_from,
                    )
                    .await;
                leases.release().await;
                return result.map(|reply| (reply, owner_id));
            }
            Err(err) => {
                if let Some(lock) = lock {
                    lock.release().await;
                }
                return Err(err);
            }
        };

        let mut updated = booking.object.clone();
        let at = UTCDateTime::from_timestamp(now);
        updated.status = if page.object.confirmation.require_approval {
            BookingStatus::AwaitingApproval
        } else {
            BookingStatus::Confirmed
        };
        updated.verified_at = Some(at);
        push_history(
            &mut updated.history,
            BookingHistoryEntry {
                at,
                actor: BookingActor::Booker,
                action: BookingHistoryAction::Verified,
                account_id: None,
                note: None,
            },
        );
        let result = self
            .commit_booking(
                Commit {
                    page: &page,
                    email_site: &email_site,
                    event_account,
                    booking: updated,
                    existing: Some(booking),
                    delivery: BookerDelivery::Notice,
                },
                ctx.now,
            )
            .await;
        if let Some(lock) = lock {
            lock.release().await;
        }
        reservation.leases.release().await;
        let committed = result?;
        self.clear_code(CodeTarget::Booking(booking_id)).await;
        self.after_commit(ctx, &page, &profile.object, &plan, &email_site, committed)
            .await
            .map(|reply| (reply, owner_id))
    }

    pub(crate) async fn resend_response(
        &self,
        ctx: &Ctx<'_>,
        request: ResendRequest,
    ) -> ApiResult<ResendResponse> {
        let (booking_id, expires, link_mode) =
            match LinkToken::decode(self.link_cipher()?, &request.token) {
                Some(LinkToken::VerifyCode {
                    booking_id,
                    expires,
                }) => (booking_id, expires, false),
                Some(LinkToken::VerifyResend {
                    booking_id,
                    expires,
                }) => (booking_id, expires, true),
                _ => return Err(ApiError::NotAvailable),
            };
        if expires <= ctx.now {
            return Err(ApiError::NotAvailable);
        }
        let booking_id = Id::new(booking_id);
        if request.check {
            self.guard_read(ctx).await?;
            return self
                .load::<Booking>(booking_id)
                .await?
                .map(|booking| ResendResponse {
                    status: Some(booking.object.status.as_str()),
                })
                .ok_or(ApiError::NotAvailable);
        }
        let booking = self
            .load::<Booking>(booking_id)
            .await?
            .filter(|booking| booking.object.status == BookingStatus::AwaitingVerification)
            .ok_or(ApiError::NotAvailable)?;
        let page = self
            .load::<BookingPage>(booking.object.page_id.ok_or(ApiError::NotAvailable)?)
            .await?
            .ok_or(ApiError::NotAvailable)?;
        let profile = self
            .profile_of_account(page.object.account_id)
            .await?
            .ok_or(ApiError::NotAvailable)?;
        self.guard_write(ctx, PowAction::Resend, page.id.id(), request.pow.as_ref())
            .await?;
        self.guard_address(&booking.object.booker_email).await?;
        let target = CodeTarget::Booking(booking_id);
        if !link_mode {
            self.ensure_code_unlocked(target)
                .await
                .map_err(|err| match err {
                    ApiError::RateLimited { .. } => ApiError::Expired,
                    err => err,
                })?;
        }
        self.guard_booking_resend(booking_id.id()).await?;
        let email_site = self.email_site_of(&profile.object).await?;
        let (code, link) = if link_mode {
            let link = LinkToken::VerifyLink {
                booking_id: booking_id.id(),
                expires,
            }
            .encode(self.link_cipher()?)
            .ok_or(ApiError::NotAvailable)?;
            (None, Some(link))
        } else {
            (
                Some(self.store_code(target, expires - ctx.now).await?),
                None,
            )
        };
        let plan_tz = self.page_tz(&profile.object, &page.object).await?;
        let config = &self.core.groupware.scheduling.booking;
        self.send_verification(
            &NoticeContext {
                page: &page.object,
                profile: &profile.object,
                email_site: &email_site,
                booking: &booking.object,
                tz: plan_tz,
                from_local_part: &config.from_local_part,
                from_name: config.from_name.as_deref(),
            },
            code.as_deref(),
            link.as_deref(),
        )
        .await;
        Ok(ResendResponse { status: None })
    }

    async fn after_commit(
        &self,
        ctx: &Ctx<'_>,
        page: &Loaded<BookingPage>,
        profile: &BookingProfile,
        plan: &Plan,
        email_site: &EmailSite,
        committed: Committed,
    ) -> ApiResult<BookResponse> {
        let Committed {
            id,
            booking,
            booker_ics,
            ..
        } = committed;
        self.schedule_booking_tasks(id, &booking, &page.object, ctx.now)
            .await;
        let config = &self.core.groupware.scheduling.booking;
        let notice = NoticeContext {
            page: &page.object,
            profile,
            email_site,
            booking: &booking,
            tz: plan.tz,
            from_local_part: &config.from_local_part,
            from_name: config.from_name.as_deref(),
        };
        let cipher = self.link_cipher()?;
        if booking.status == BookingStatus::AwaitingVerification {
            let (mode, token, expires) = match page.object.form.verify_email {
                BookingEmailVerification::Link => {
                    let expires = ctx.now + config.link_expiry;
                    let token = LinkToken::VerifyLink {
                        booking_id: id.id(),
                        expires,
                    }
                    .encode(cipher)
                    .ok_or(ApiError::NotAvailable)?;
                    self.send_verification(&notice, None, Some(&token)).await;
                    let resend = LinkToken::VerifyResend {
                        booking_id: id.id(),
                        expires,
                    }
                    .encode(cipher)
                    .ok_or(ApiError::NotAvailable)?;
                    ("link", Some(resend), expires)
                }
                _ => {
                    let expires = ctx.now + config.code_expiry;
                    let token = LinkToken::VerifyCode {
                        booking_id: id.id(),
                        expires,
                    }
                    .encode(cipher)
                    .ok_or(ApiError::NotAvailable)?;
                    let code = self
                        .issue_code(CodeTarget::Booking(id), config.code_expiry)
                        .await?;
                    self.send_verification(&notice, Some(&code), None).await;
                    ("code", Some(token), expires)
                }
            };
            return Ok(BookResponse {
                status: booking.status.as_str(),
                manage: None,
                verify: Some(VerifyView {
                    mode,
                    token,
                    expires,
                }),
                booking: None,
            });
        }

        let manage = LinkToken::Manage {
            booking_id: id.id(),
            generation: booking.generation,
        }
        .encode(cipher)
        .ok_or(ApiError::NotAvailable)?;
        self.notify_booked(&notice, id, Some(&manage), booker_ics)
            .await;
        let loaded = Loaded {
            id,
            revision: 0,
            object: booking,
        };
        Ok(BookResponse {
            status: loaded.object.status.as_str(),
            booking: Some(self.booking_view(ctx, &loaded, page, profile).await?),
            manage: Some(manage),
            verify: None,
        })
    }

    async fn book_reply(
        &self,
        ctx: &Ctx<'_>,
        booking: &Loaded<Booking>,
        page: &Loaded<BookingPage>,
        profile: &BookingProfile,
    ) -> ApiResult<BookResponse> {
        let manage = LinkToken::Manage {
            booking_id: booking.id.id(),
            generation: booking.object.generation,
        }
        .encode(self.link_cipher()?)
        .ok_or(ApiError::NotAvailable)?;
        Ok(BookResponse {
            status: booking.object.status.as_str(),
            manage: Some(manage),
            verify: None,
            booking: Some(self.booking_view(ctx, booking, page, profile).await?),
        })
    }

    async fn assert_bookable(
        &self,
        ctx: &Ctx<'_>,
        profile: &BookingProfile,
        page: &Loaded<BookingPage>,
        link: Option<&PrivateLinkClaim>,
    ) -> ApiResult<()> {
        if !self.core.groupware.scheduling.booking.enable {
            return Err(ApiError::Disabled);
        }
        if page.object.is_template || !profile.enable || is_paused(profile, ctx.now) {
            return Err(ApiError::NotAvailable);
        }
        match link {
            Some(claim) => {
                validate_private_link(page.id, &page.object, claim, ctx.now)?;
            }
            None if page.object.enable => {}
            None => return Err(ApiError::NotAvailable),
        }
        if !self
            .owner_may_publish(page.object.account_id.document_id())
            .await?
        {
            return Err(ApiError::NotAvailable);
        }
        self.check_audience(ctx, &page.object).await.map(|_| ())
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn slot_still_free(
        &self,
        plan: &Plan,
        start: i64,
        duration: i64,
        assignee: Option<u32>,
        exclude_uids: &[&str],
        exclude_booking: Option<Id>,
        offered: bool,
        notice_from: i64,
        now: i64,
    ) -> ApiResult<bool> {
        let Some(window) = plan.window(start, start, duration, now, notice_from) else {
            return Ok(false);
        };
        let computed = self
            .compute_slots(
                plan,
                &window,
                &Probe {
                    only: assignee.filter(|_| plan.mode == Mode::Any),
                    offered: if offered {
                        std::slice::from_ref(&start)
                    } else {
                        &[]
                    },
                    exclude_uids,
                    exclude_booking,
                    freshness: Freshness::Current,
                    caps: true,
                },
                now,
            )
            .await?;
        Ok(computed.starts.binary_search(&start).is_ok())
    }

    pub(crate) async fn email_site_of(&self, profile: &BookingProfile) -> ApiResult<EmailSite> {
        self.email_site(profile.domain_id.document_id())
            .await?
            .map(|(base_url, site)| EmailSite {
                base_url,
                site,
                calendar_id: profile.calendar_id,
            })
            .ok_or(ApiError::NotAvailable)
    }

    #[allow(clippy::too_many_arguments)]
    async fn verify_lost(
        &self,
        ctx: &Ctx<'_>,
        page: &Loaded<BookingPage>,
        profile: &BookingProfile,
        plan: &Plan,
        booking_id: Id,
        offered: bool,
        notice_from: i64,
    ) -> ApiResult<BookResponse> {
        let booking = self
            .load_fresh::<Booking>(booking_id)
            .await?
            .ok_or(ApiError::NotAvailable)?;
        match booking.object.status {
            BookingStatus::AwaitingVerification => {
                let start = booking.object.start.timestamp();
                let duration = booking.object.end.timestamp() - start;
                let assignee = booking_assignee(&page.object, plan, &booking.object);
                if self
                    .slot_still_free(
                        plan,
                        start,
                        duration,
                        assignee,
                        &[],
                        Some(booking_id),
                        offered,
                        notice_from,
                        ctx.now as i64,
                    )
                    .await?
                {
                    return Err(ApiError::RateLimited { retry_after: 1 });
                }
                match self.expire_unverified(page, booking, ctx.now).await? {
                    Saved::Done => Err(ApiError::BOOKED),
                    Saved::Conflict => {
                        let booking = self
                            .load_fresh::<Booking>(booking_id)
                            .await?
                            .ok_or(ApiError::NotAvailable)?;
                        if booking.object.verified_at.is_some()
                            && matches!(
                                booking.object.status,
                                BookingStatus::Confirmed | BookingStatus::AwaitingApproval
                            )
                        {
                            self.book_reply(ctx, &booking, page, profile).await
                        } else {
                            Err(ApiError::NotAvailable)
                        }
                    }
                }
            }
            BookingStatus::Confirmed | BookingStatus::AwaitingApproval
                if booking.object.verified_at.is_some() =>
            {
                self.book_reply(ctx, &booking, page, profile).await
            }
            _ => Err(ApiError::NotAvailable),
        }
    }

    async fn expire_unverified(
        &self,
        page: &Loaded<BookingPage>,
        booking: Loaded<Booking>,
        now: u64,
    ) -> ApiResult<Saved> {
        let booking_id = booking.id;
        let mut updated = booking.object.clone();
        let at = UTCDateTime::from_timestamp(now as i64);
        updated.status = BookingStatus::Expired;
        push_history(
            &mut updated.history,
            BookingHistoryEntry {
                at,
                actor: BookingActor::System,
                action: BookingHistoryAction::Expired,
                account_id: None,
                note: None,
            },
        );
        let written = self
            .retire_booking(page, booking, updated, at.timestamp())
            .await?;
        if let Saved::Done = written.saved {
            trc::event!(
                Scheduling(trc::SchedulingEvent::BookingExpired),
                AccountId = written.new.account_id.document_id(),
                Id = booking_id.id(),
            );
            self.clear_code(CodeTarget::Booking(booking_id)).await;
        }
        Ok(written.saved)
    }

    pub(crate) fn hold_issued_at(&self, claim: &HoldClaim, now: i64) -> i64 {
        let issued = claim
            .expires
            .saturating_sub(self.core.groupware.scheduling.booking.hold_duration);
        i64::try_from(issued).unwrap_or(i64::MAX).min(now)
    }

    pub(crate) async fn claim_hold(&self, claim: &HoldClaim, now: u64) -> ApiResult<()> {
        let uses = self
            .in_memory_store()
            .key_incr(
                KeyValue::with_prefix(
                    KV_SCHEDULING,
                    tagged_key(TAG_HOLD_USED, Id::new(claim.nonce)),
                    1,
                )
                .expires(claim.expires.saturating_sub(now).max(1)),
            )
            .await
            .caused_by(trc::location!())?;
        if uses == 1 {
            Ok(())
        } else {
            Err(ApiError::NotAvailable)
        }
    }
}

pub(crate) fn has_offered_times(page: &BookingPage, link: Option<&str>) -> bool {
    link.and_then(|name| page.private_links.get(name))
        .is_some_and(|link| !link.offered_times.is_empty())
}

pub(crate) fn booking_assignee(page: &BookingPage, plan: &Plan, booking: &Booking) -> Option<u32> {
    match (&page.kind, plan.mode) {
        (BookingKind::Resource(_), _) => booking.resource_ids.iter().next(),
        (_, Mode::Any) => booking.host_ids.iter().next(),
        _ => None,
    }
    .map(|id| id.document_id())
}

pub(crate) fn event_account(page: &BookingPage, host_ids: &Map<Id>, resource_ids: &Map<Id>) -> u32 {
    let owner = page.account_id;
    match page.kind {
        BookingKind::Resource(_) => resource_ids.iter().next(),
        _ if host_ids.contains(&owner) => None,
        _ => host_ids.iter().min(),
    }
    .unwrap_or(&owner)
    .document_id()
}

pub(crate) fn booking_accounts(
    page: &BookingPage,
    plan: &Plan,
    assignee: Option<u32>,
) -> (Map<Id>, Map<Id>) {
    let owner = page.account_id;
    match (&page.kind, assignee) {
        (BookingKind::Resource(_), Some(resource)) => {
            (Map::new(vec![owner]), Map::new(vec![Id::from(resource)]))
        }
        (_, Some(host)) if plan.mode == Mode::Any => {
            (Map::new(vec![Id::from(host)]), Map::default())
        }
        _ => {
            let mut hosts = page
                .hosts
                .values()
                .filter(|host| host.status == BookingHostStatus::Accepted)
                .map(|host| host.account_id)
                .collect::<Vec<_>>();
            hosts.sort_unstable();
            hosts.dedup();
            if hosts.is_empty() {
                hosts.push(owner);
            }
            (Map::new(hosts), Map::default())
        }
    }
}

fn validate_booking(
    page: &BookingPage,
    max_guests: usize,
    request: BookRequest,
) -> ApiResult<BookerInput> {
    let form = &page.form;
    let mut fields = Vec::new();

    let name = request.name.unwrap_or_default().trim().to_string();
    if name.is_empty() {
        invalid(&mut fields, "name", "required");
    } else if name.len() > LIMIT_NAME {
        invalid(&mut fields, "name", "tooLong");
    } else if name.chars().any(char::is_control) {
        invalid(&mut fields, "name", "format");
    }

    let raw_email = request.email.unwrap_or_default();
    let email =
        match raw_email.trim() {
            "" => {
                invalid(&mut fields, "email", "required");
                String::new()
            }
            raw if raw.len() > LIMIT_EMAIL => {
                invalid(&mut fields, "email", "tooLong");
                String::new()
            }
            raw => match sanitize_envelope_address(raw) {
                Some(email) => {
                    if !form.allowed_domains.is_empty() {
                        let domain = email.rsplit_once('@').map_or("", |(_, domain)| domain);
                        if !form.allowed_domains.iter().any(|allowed| {
                            allowed.trim_start_matches('@').eq_ignore_ascii_case(domain)
                        }) {
                            invalid(&mut fields, "email", "notAllowed");
                        }
                    }
                    email
                }
                None => {
                    invalid(&mut fields, "email", "format");
                    String::new()
                }
            },
        };

    let mut phone = request
        .phone
        .map(|phone| phone.trim().to_string())
        .filter(|phone| !phone.is_empty());
    if let Some(value) = &phone
        && !is_valid_phone(value)
    {
        invalid(
            &mut fields,
            "phone",
            if value.len() > LIMIT_PHONE {
                "tooLong"
            } else {
                "format"
            },
        );
    }

    let mut guests = Vec::new();
    let requested_guests = request.guests.unwrap_or_default();
    if !requested_guests.is_empty() {
        if !form.allow_guests {
            invalid(&mut fields, "guests", "notAllowed");
        } else if requested_guests.len() > max_guests.min(form.max_guests as usize) {
            invalid(&mut fields, "guests", "tooMany");
        } else {
            for (index, guest) in requested_guests.iter().enumerate() {
                match sanitize_envelope_address(guest.trim()) {
                    Some(guest) if guest.len() > LIMIT_EMAIL => {
                        invalid(&mut fields, &format!("guests.{index}"), "tooLong");
                    }
                    Some(guest) => {
                        if guest != email && !guests.contains(&guest) {
                            guests.push(guest);
                        }
                    }
                    None => invalid(&mut fields, &format!("guests.{index}"), "format"),
                }
            }
        }
    }

    let note = request
        .note
        .map(|note| note.trim().to_string())
        .filter(|note| !note.is_empty());
    if let Some(note) = &note {
        if !form.allow_note {
            invalid(&mut fields, "note", "notAllowed");
        } else if note.len() > LIMIT_NOTE {
            invalid(&mut fields, "note", "tooLong");
        }
    }

    let mut answers = List::default();
    let mut provided = request.answers.unwrap_or_default();
    if provided.len() > form.questions.len() {
        invalid(&mut fields, "answers", "tooMany");
        provided.clear();
    }
    for answer in &provided {
        if !form
            .questions
            .values()
            .any(|question| question.key == answer.key)
        {
            let key = substring(&answer.key, 0, MAX_KEY_LEN);
            invalid(&mut fields, &format!("answers.{key}"), "unknown");
        }
    }
    for question in form.questions.values() {
        let field = || format!("answers.{}", question.key);
        let values = provided
            .iter_mut()
            .find(|answer| answer.key == question.key)
            .and_then(|answer| answer.values.take())
            .unwrap_or_default()
            .into_iter()
            .map(|value| value.trim().to_string())
            .filter(|value| !value.is_empty())
            .collect::<Vec<_>>();
        let values = match question.kind {
            FormQuestionKind::Checkbox => match values.as_slice() {
                [] => Vec::new(),
                [value] if value == "true" => values,
                [value] if value == "false" => Vec::new(),
                _ => {
                    invalid(&mut fields, &field(), "format");
                    continue;
                }
            },
            _ => values,
        };
        if values.is_empty() {
            if question.required {
                invalid(&mut fields, &field(), "required");
            }
            continue;
        }
        let reason = match question.kind {
            FormQuestionKind::SingleChoice
            | FormQuestionKind::Dropdown
            | FormQuestionKind::MultipleChoice => {
                if values.len() > 1 && question.kind != FormQuestionKind::MultipleChoice
                    || values.len() > question.options.len()
                {
                    Some("tooMany")
                } else if values
                    .iter()
                    .any(|value| !question.options.iter().any(|option| option == value))
                {
                    Some("unknown")
                } else {
                    None
                }
            }
            FormQuestionKind::Checkbox => None,
            kind => {
                let max_length = question_max_length(kind).unwrap_or(LIMIT_ANSWER);
                match values.as_slice() {
                    [value] if value.len() > max_length => Some("tooLong"),
                    [value] if !is_valid_answer(kind, value) => Some("format"),
                    [_] => None,
                    _ => Some("tooMany"),
                }
            }
        };
        if let Some(reason) = reason {
            invalid(&mut fields, &field(), reason);
            continue;
        }
        answers.push(FormAnswer {
            key: question.key.clone(),
            values: Map::new(values.into_iter().take(MAX_ANSWER_VALUES).collect()),
        });
    }

    let location = match (page.locations.len(), request.location) {
        (0, _) => None,
        (_, Some(choice)) => page
            .locations
            .values()
            .find(|location| location_key(location) == choice.key)
            .map(|location| (location, choice.value)),
        (1, None) => page
            .locations
            .values()
            .next()
            .map(|location| (location, None)),
        (_, None) => {
            invalid(&mut fields, "location", "required");
            None
        }
    };
    let location = match location {
        Some((location, value)) => {
            let value = value
                .map(|value| value.trim().to_string())
                .filter(|value| !value.is_empty());
            let (needs_value, limit) = match location {
                BookingLocation::AttendeeAddress(_) => (true, LIMIT_LOCATION),
                BookingLocation::PhoneHostCalls(_) => (true, LIMIT_PHONE),
                _ => (false, 0),
            };
            match value {
                Some(value) if needs_value => {
                    if value.len() > limit {
                        invalid(&mut fields, "location.value", "tooLong");
                    } else if matches!(location, BookingLocation::PhoneHostCalls(_))
                        && !is_valid_phone(&value)
                    {
                        invalid(&mut fields, "location.value", "format");
                    } else if matches!(location, BookingLocation::PhoneHostCalls(_))
                        && phone.is_none()
                    {
                        phone = Some(value.clone());
                    }
                    Some(BookingLocationChoice {
                        key: location_key(location).to_string(),
                        value: Some(value),
                    })
                }
                None if needs_value => {
                    invalid(&mut fields, "location.value", "required");
                    None
                }
                _ => Some(BookingLocationChoice {
                    key: location_key(location).to_string(),
                    value: None,
                }),
            }
        }
        None => None,
    };
    if location.is_none()
        && !page.locations.is_empty()
        && !fields
            .iter()
            .any(|field| field.field.starts_with("location"))
    {
        invalid(&mut fields, "location", "unknown");
    }

    let consent = request.consent.unwrap_or(false);
    if (form.consent_text.is_some() || form.require_terms) && !consent {
        invalid(&mut fields, "consent", "required");
    }

    if !fields.is_empty() {
        return Err(ApiError::Invalid { fields });
    }
    Ok(BookerInput {
        name,
        email,
        phone,
        guests,
        answers,
        note,
        location,
        time_zone: request.time_zone.as_deref().and_then(TimeZone::parse),
        locale: request.locale.as_deref().and_then(|tag| {
            BookingLocale::parse(tag)
                .or_else(|| BookingLocale::parse(i18n::locale_or_default(tag).name))
        }),
        consent,
        email_reminders: request.email_reminders.unwrap_or(true),
    })
}

pub(crate) fn invalid(fields: &mut Vec<FieldError>, field: &str, reason: &'static str) {
    fields.push(FieldError {
        field: field.to_string(),
        reason,
    });
}

fn is_valid_phone(value: &str) -> bool {
    value.len() <= LIMIT_PHONE
        && value.bytes().any(|ch| ch.is_ascii_digit())
        && value
            .bytes()
            .all(|ch| ch.is_ascii_digit() || b" +-()./".contains(&ch))
}

fn is_valid_answer(kind: FormQuestionKind, value: &str) -> bool {
    match kind {
        FormQuestionKind::Email => sanitize_envelope_address(value).is_some(),
        FormQuestionKind::Phone => is_valid_phone(value),
        FormQuestionKind::Number => value.parse::<f64>().is_ok_and(f64::is_finite),
        FormQuestionKind::Date => {
            let bytes = value.as_bytes();
            bytes.len() == 10
                && bytes[4] == b'-'
                && bytes[7] == b'-'
                && bytes
                    .iter()
                    .enumerate()
                    .all(|(index, ch)| index == 4 || index == 7 || ch.is_ascii_digit())
        }
        FormQuestionKind::Url => {
            (value.starts_with("https://") || value.starts_with("http://"))
                && !value.bytes().any(|ch| ch.is_ascii_control() || ch == b' ')
        }
        _ => !value
            .chars()
            .any(|ch| ch.is_control() && ch != '\n' && ch != '\t'),
    }
}
