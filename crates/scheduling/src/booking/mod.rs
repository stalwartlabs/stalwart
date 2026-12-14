/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::Scheduler;
pub mod background;
pub mod book;
pub mod change;
pub mod commit;
pub mod hold;
pub mod host;
pub mod lease;
pub mod notify;
pub mod offered;
pub mod page;
pub mod plan;
pub mod profile;
pub mod reconcile;
pub mod slots;
pub mod template;
pub mod view;

use crate::api::{ApiError, ApiResult, Ctx, SignIn};
use common::auth::{AccountCache, BuildAccessToken};
use registry::schema::{
    enums::{BookingAudience, Permission},
    structs::{BookingHistoryEntry, BookingKind, BookingPage, BookingProfile},
};
use registry::types::list::List;
use serde::Serialize;
use trc::AddContext;
use types::id::Id;

pub(crate) use book::{
    BookRequest, BookResponse, ResendRequest, ResendResponse, VerifyRequest, VerifyResponse,
};
pub(crate) use change::{
    BusyRequest, BusyResponse, CancelRequest, EraseResponse, ExportResponse, ManageRequest,
    PrefsRequest, RescheduleRequest,
};
pub(crate) use hold::{HoldRequest, HoldResponse};
pub(crate) use page::{PageRequest, PageResponse};
pub(crate) use slots::{SlotsRequest, SlotsResponse};
pub(crate) use view::ManageResponse;

const MAX_HISTORY: usize = 100;

pub(crate) fn push_history(history: &mut List<BookingHistoryEntry>, entry: BookingHistoryEntry) {
    let entries = &mut history.inner_mut().inner;
    if entries.len() >= MAX_HISTORY {
        entries.drain(..=entries.len() - MAX_HISTORY);
    }
    history.push(entry);
}

#[derive(Serialize)]
pub(crate) struct Empty {}

impl Scheduler<'_> {
    pub(crate) async fn booking_page(
        &self,
        ctx: &Ctx<'_>,
        request: PageRequest,
    ) -> ApiResult<PageResponse> {
        self.guard_read(ctx).await?;
        self.page_response(ctx, request).await
    }

    pub(crate) async fn booking_slots(
        &self,
        ctx: &Ctx<'_>,
        request: SlotsRequest,
    ) -> ApiResult<SlotsResponse> {
        self.guard_read(ctx).await?;
        self.slots_response(ctx, request).await
    }

    pub(crate) async fn booking_hold(
        &self,
        ctx: &Ctx<'_>,
        request: HoldRequest,
    ) -> ApiResult<HoldResponse> {
        self.hold_response(ctx, request).await
    }

    pub(crate) async fn booking_book(
        &self,
        ctx: &Ctx<'_>,
        request: BookRequest,
    ) -> ApiResult<BookResponse> {
        self.book_response(ctx, request).await
    }

    pub(crate) async fn booking_verify(
        &self,
        ctx: &Ctx<'_>,
        request: VerifyRequest,
    ) -> ApiResult<VerifyResponse> {
        Box::pin(self.verify_response(ctx, request)).await
    }

    pub(crate) async fn booking_resend(
        &self,
        ctx: &Ctx<'_>,
        request: ResendRequest,
    ) -> ApiResult<ResendResponse> {
        self.resend_response(ctx, request).await
    }

    pub(crate) async fn booking_manage(
        &self,
        ctx: &Ctx<'_>,
        request: ManageRequest,
    ) -> ApiResult<ManageResponse> {
        self.manage_view(ctx, request).await
    }

    pub(crate) async fn booking_reschedule(
        &self,
        ctx: &Ctx<'_>,
        request: RescheduleRequest,
    ) -> ApiResult<ManageResponse> {
        let ip_count = self.guard_write_ip(ctx).await?;
        let lease = self.booking_lease(&request.token).await?;
        let result = Box::pin(self.reschedule_response(ctx, request, ip_count)).await;
        lease.release().await;
        result
    }

    pub(crate) async fn booking_cancel(
        &self,
        ctx: &Ctx<'_>,
        request: CancelRequest,
    ) -> ApiResult<ManageResponse> {
        self.guard_write_ip(ctx).await?;
        let lease = self.booking_lease(&request.token).await?;
        let result = self.cancel_response(ctx, request).await;
        lease.release().await;
        result
    }

    pub(crate) async fn booking_prefs(
        &self,
        ctx: &Ctx<'_>,
        request: PrefsRequest,
    ) -> ApiResult<ManageResponse> {
        self.guard_write_ip(ctx).await?;
        let lease = self.booking_lease(&request.token).await?;
        let result = self.prefs_response(ctx, request).await;
        lease.release().await;
        result
    }

    pub(crate) async fn booking_export(
        &self,
        ctx: &Ctx<'_>,
        request: ManageRequest,
    ) -> ApiResult<ExportResponse> {
        self.export_response(ctx, request).await
    }

    pub(crate) async fn booking_erase(
        &self,
        ctx: &Ctx<'_>,
        request: ManageRequest,
    ) -> ApiResult<EraseResponse> {
        self.guard_write_ip(ctx).await?;
        let lease = self.booking_lease(&request.token).await?;
        let result = self.erase_response(ctx, request).await;
        lease.release().await;
        result
    }

    pub(crate) async fn booking_busy(
        &self,
        ctx: &Ctx<'_>,
        request: BusyRequest,
    ) -> ApiResult<BusyResponse> {
        self.busy_response(ctx, request).await
    }
}

impl Scheduler<'_> {
    pub(crate) async fn owner_may_publish(&self, account_id: u32) -> trc::Result<bool> {
        self.access_token(account_id)
            .await
            .caused_by(trc::location!())
            .map(|token| {
                token
                    .build()
                    .has_permission(Permission::CalendarBookingPublish)
            })
    }

    pub(crate) async fn check_audience(
        &self,
        ctx: &Ctx<'_>,
        page: &BookingPage,
    ) -> ApiResult<Option<u32>> {
        let sign_in = match page.audience {
            BookingAudience::Anyone => SignIn::Optional,
            BookingAudience::SignedIn | BookingAudience::Organization => SignIn::Required,
        };
        let signed_in = self.signed_in_account(ctx, sign_in).await?;
        match page.audience {
            BookingAudience::Anyone => Ok(signed_in),
            BookingAudience::SignedIn => signed_in.map(Some).ok_or(ApiError::SignInRequired {
                audience: "signedIn",
            }),
            BookingAudience::Organization => {
                let account_id = signed_in.ok_or(ApiError::SignInRequired {
                    audience: "organization",
                })?;
                if self
                    .same_organization(account_id, page.account_id.document_id())
                    .await?
                {
                    Ok(Some(account_id))
                } else {
                    Err(ApiError::Forbidden)
                }
            }
        }
    }

    pub(crate) async fn same_organization(&self, a: u32, b: u32) -> trc::Result<bool> {
        // SPDX-SnippetBegin
        // SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
        // SPDX-License-Identifier: LicenseRef-SEL
        #[cfg(feature = "enterprise")]
        {
            let a = self.account(a).await?;
            let b = self.account(b).await?;
            Ok(a.tenant_id() == b.tenant_id())
        }
        // SPDX-SnippetEnd
        #[cfg(not(feature = "enterprise"))]
        {
            let _ = (a, b);
            Ok(true)
        }
    }

    pub(crate) async fn account_display_name(&self, account_id: u32) -> trc::Result<String> {
        self.account(account_id)
            .await
            .map(|account| account_label(&account))
    }

    pub(crate) async fn profile_display_name(
        &self,
        profile: &BookingProfile,
        owner: Id,
    ) -> trc::Result<String> {
        match profile
            .display_name
            .as_deref()
            .filter(|name| !name.is_empty())
        {
            Some(name) => Ok(name.to_string()),
            None => self.account_display_name(owner.document_id()).await,
        }
    }
}

pub(crate) fn account_label(account: &AccountCache) -> String {
    account
        .description()
        .filter(|name| !name.is_empty())
        .unwrap_or(account.name())
        .to_string()
}

pub(crate) fn kind_name(kind: &BookingKind) -> &'static str {
    match kind {
        BookingKind::OneOnOne => "oneOnOne",
        BookingKind::Group(_) => "group",
        BookingKind::Collective => "collective",
        BookingKind::RoundRobin(_) => "roundRobin",
        BookingKind::Resource(_) => "resource",
    }
}

pub(crate) fn is_paused(profile: &BookingProfile, now: u64) -> bool {
    profile.paused
        && profile
            .paused_until
            .is_none_or(|until| until.timestamp() > now as i64)
}
