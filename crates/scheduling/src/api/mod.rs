/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::Scheduler;
pub mod guard;
pub mod rsvp;
pub mod signin;

use common::{
    Server,
    auth::oauth::{client::RequestOrigin, crypto::SymmetricEncrypt},
};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::net::IpAddr;
use store::write::now;

pub struct ApiRequest<'x> {
    pub endpoint: &'x str,
    pub body: &'x [u8],
    pub remote_ip: IpAddr,
    pub host: &'x str,
    pub is_tls: bool,
    pub bearer: Option<&'x str>,
}

pub struct ApiReply {
    pub status: u16,
    pub body: String,
}

pub(crate) struct Ctx<'x> {
    pub remote_ip: IpAddr,
    pub host: &'x str,
    pub is_tls: bool,
    pub bearer: Option<&'x str>,
    pub now: u64,
}

#[derive(Debug, Serialize)]
pub(crate) struct SignedIn {
    name: String,
    email: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SignIn {
    Optional,
    Required,
}

#[derive(Debug)]
pub(crate) enum ApiError {
    NotAvailable,
    Disabled,
    SignInRequired {
        audience: &'static str,
    },
    Forbidden,
    RateLimited {
        retry_after: u64,
    },
    CaptchaRequired {
        challenge: Challenge,
    },
    Invalid {
        fields: Vec<FieldError>,
    },
    Taken(Option<TakenReason>),
    Expired,
    WrongCode {
        attempts_left: u32,
    },
    Closed {
        reason: Option<&'static str>,
        status: Option<&'static str>,
    },
    Full,
    Server(trc::Error),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TakenReason {
    Held,
    Booked,
}

impl TakenReason {
    fn as_str(self) -> &'static str {
        match self {
            TakenReason::Held => "held",
            TakenReason::Booked => "booked",
        }
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Challenge {
    pub challenge: String,
    pub difficulty: u8,
    pub expires: u64,
}

#[derive(Debug, Serialize)]
pub(crate) struct FieldError {
    pub field: String,
    pub reason: &'static str,
}

#[derive(Debug, Deserialize)]
pub(crate) struct PowSolution {
    pub challenge: String,
    pub nonce: u64,
}

#[derive(Clone, Copy)]
enum Endpoint {
    BookingPage,
    BookingSlots,
    BookingHold,
    BookingBook,
    BookingVerify,
    BookingResend,
    BookingManage,
    BookingReschedule,
    BookingCancel,
    BookingPrefs,
    BookingExport,
    BookingErase,
    BookingBusy,
    PollGet,
    PollVote,
    PollVerify,
    PollResend,
    PollComment,
    PollRecover,
    PollPrefs,
    PollOrganizer,
    Pow,
    Rsvp,
    SigninDiscover,
    SigninToken,
}

impl Endpoint {
    fn parse(value: &str) -> Option<Self> {
        hashify::map!(
            value.as_bytes(),
            Endpoint,
            "booking/page" => Endpoint::BookingPage,
            "booking/slots" => Endpoint::BookingSlots,
            "booking/hold" => Endpoint::BookingHold,
            "booking/book" => Endpoint::BookingBook,
            "booking/verify" => Endpoint::BookingVerify,
            "booking/resend" => Endpoint::BookingResend,
            "booking/manage" => Endpoint::BookingManage,
            "booking/reschedule" => Endpoint::BookingReschedule,
            "booking/cancel" => Endpoint::BookingCancel,
            "booking/prefs" => Endpoint::BookingPrefs,
            "booking/export" => Endpoint::BookingExport,
            "booking/erase" => Endpoint::BookingErase,
            "booking/busy" => Endpoint::BookingBusy,
            "poll/get" => Endpoint::PollGet,
            "poll/vote" => Endpoint::PollVote,
            "poll/verify" => Endpoint::PollVerify,
            "poll/resend" => Endpoint::PollResend,
            "poll/comment" => Endpoint::PollComment,
            "poll/recover" => Endpoint::PollRecover,
            "poll/prefs" => Endpoint::PollPrefs,
            "poll/organizer" => Endpoint::PollOrganizer,
            "pow" => Endpoint::Pow,
            "rsvp" => Endpoint::Rsvp,
            "signin/discover" => Endpoint::SigninDiscover,
            "signin/token" => Endpoint::SigninToken,
        )
        .copied()
    }
}

pub(crate) type ApiResult<T> = Result<T, ApiError>;

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ErrorBody<'x> {
    error: &'static str,
    now: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    audience: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    retry_after: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    challenge: Option<&'x Challenge>,
    #[serde(skip_serializing_if = "Option::is_none")]
    fields: Option<&'x [FieldError]>,
    #[serde(skip_serializing_if = "Option::is_none")]
    attempts_left: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    reason: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    status: Option<&'static str>,
}

#[derive(Serialize)]
struct WithNow<T: Serialize> {
    now: u64,
    #[serde(flatten)]
    body: T,
}

pub trait SchedulingApi: Sync + Send {
    fn handle_scheduling_api(
        &self,
        request: ApiRequest<'_>,
    ) -> impl Future<Output = ApiReply> + Send;

    fn video_redirect(
        &self,
        remote_ip: IpAddr,
        token: &str,
    ) -> impl Future<Output = Option<String>> + Send;
}

impl SchedulingApi for Server {
    async fn handle_scheduling_api(&self, request: ApiRequest<'_>) -> ApiReply {
        let ctx = Ctx {
            remote_ip: request.remote_ip,
            host: request.host,
            is_tls: request.is_tls,
            bearer: request.bearer,
            now: now(),
        };
        match Box::pin(Scheduler(self).dispatch(&ctx, request.endpoint, request.body)).await {
            Ok(reply) => reply,
            Err(err) => error_reply(&ctx, err),
        }
    }

    async fn video_redirect(&self, remote_ip: IpAddr, token: &str) -> Option<String> {
        let ctx = Ctx {
            remote_ip,
            host: "",
            is_tls: false,
            bearer: None,
            now: now(),
        };
        let scheduler = Scheduler(self);
        scheduler.guard_read(&ctx).await.ok()?;
        scheduler
            .video_redirect(token, ctx.now as i64)
            .await
            .unwrap_or_else(|err| {
                trc::error!(err.caused_by(trc::location!()));
                None
            })
    }
}

impl<'x> Ctx<'x> {
    pub(crate) fn origin(&self) -> RequestOrigin<'x> {
        RequestOrigin {
            is_tls: self.is_tls,
            authority: self.host,
        }
    }
}

impl Scheduler<'_> {
    pub(crate) fn link_cipher(&self) -> ApiResult<&SymmetricEncrypt> {
        self.core
            .groupware
            .scheduling
            .link_cipher
            .as_ref()
            .ok_or(ApiError::NotAvailable)
    }

    async fn dispatch(&self, ctx: &Ctx<'_>, endpoint: &str, body: &[u8]) -> ApiResult<ApiReply> {
        let Some(endpoint) = Endpoint::parse(endpoint) else {
            return Err(ApiError::NotAvailable);
        };
        match endpoint {
            Endpoint::BookingPage => reply(ctx, self.booking_page(ctx, parse(body)?).await),
            Endpoint::BookingSlots => reply(ctx, self.booking_slots(ctx, parse(body)?).await),
            Endpoint::BookingHold => reply(ctx, self.booking_hold(ctx, parse(body)?).await),
            Endpoint::BookingBook => {
                reply(ctx, Box::pin(self.booking_book(ctx, parse(body)?)).await)
            }
            Endpoint::BookingVerify => reply(ctx, self.booking_verify(ctx, parse(body)?).await),
            Endpoint::BookingResend => reply(ctx, self.booking_resend(ctx, parse(body)?).await),
            Endpoint::BookingManage => reply(ctx, self.booking_manage(ctx, parse(body)?).await),
            Endpoint::BookingReschedule => reply(
                ctx,
                Box::pin(self.booking_reschedule(ctx, parse(body)?)).await,
            ),
            Endpoint::BookingCancel => reply(ctx, self.booking_cancel(ctx, parse(body)?).await),
            Endpoint::BookingPrefs => reply(ctx, self.booking_prefs(ctx, parse(body)?).await),
            Endpoint::BookingExport => reply(ctx, self.booking_export(ctx, parse(body)?).await),
            Endpoint::BookingErase => reply(ctx, self.booking_erase(ctx, parse(body)?).await),
            Endpoint::BookingBusy => reply(ctx, self.booking_busy(ctx, parse(body)?).await),
            Endpoint::PollGet => reply(ctx, self.poll_get(ctx, parse(body)?).await),
            Endpoint::PollVote => reply(ctx, self.poll_vote(ctx, parse(body)?).await),
            Endpoint::PollVerify => reply(ctx, self.poll_verify(ctx, parse(body)?).await),
            Endpoint::PollResend => reply(ctx, self.poll_resend(ctx, parse(body)?).await),
            Endpoint::PollComment => reply(ctx, self.poll_comment(ctx, parse(body)?).await),
            Endpoint::PollRecover => reply(ctx, self.poll_recover(ctx, parse(body)?).await),
            Endpoint::PollPrefs => reply(ctx, self.poll_prefs(ctx, parse(body)?).await),
            Endpoint::PollOrganizer => reply(ctx, self.poll_organizer(ctx, parse(body)?).await),
            Endpoint::Pow => reply(ctx, self.pow_challenge(ctx, parse(body)?).await),
            Endpoint::Rsvp => reply(ctx, self.rsvp(ctx, parse(body)?).await),
            Endpoint::SigninDiscover => reply(ctx, self.signin_discover(ctx, parse(body)?).await),
            Endpoint::SigninToken => reply(ctx, self.signin_token(ctx, parse(body)?).await),
        }
    }
    pub(crate) async fn signed_in_view(&self, account_id: u32) -> trc::Result<SignedIn> {
        let account = self.account(account_id).await?;
        let mut email = None;
        for address in account.addresses.iter() {
            if let Some(domain) = self.domain_by_id(address.domain_id).await?
                && let Some(name) = domain.names.first()
            {
                email = Some(format!("{}@{name}", address.local_part));
                break;
            }
        }
        Ok(SignedIn {
            name: account
                .description()
                .filter(|name| !name.is_empty())
                .unwrap_or(account.name())
                .to_string(),
            email,
        })
    }

    pub(crate) async fn signed_in_account(
        &self,
        ctx: &Ctx<'_>,
        sign_in: SignIn,
    ) -> ApiResult<Option<u32>> {
        let Some(token) = ctx.bearer.filter(|token| !token.is_empty()) else {
            return Ok(None);
        };
        match self.authenticate_visitor(token, ctx.remote_ip).await {
            Ok(account_id) => Ok(account_id),
            Err(err) => {
                let err = err.caused_by(trc::location!());
                match sign_in {
                    SignIn::Optional => {
                        trc::error!(err);
                        Ok(None)
                    }
                    SignIn::Required => Err(ApiError::Server(err)),
                }
            }
        }
    }
}

fn parse<T: DeserializeOwned>(body: &[u8]) -> ApiResult<T> {
    serde_json::from_slice(body).map_err(|_| ApiError::Invalid {
        fields: vec![FieldError {
            field: "body".to_string(),
            reason: "format",
        }],
    })
}

fn reply<T: Serialize>(ctx: &Ctx<'_>, result: ApiResult<T>) -> ApiResult<ApiReply> {
    let body = result?;
    serde_json::to_string(&WithNow { now: ctx.now, body })
        .map(|body| ApiReply { status: 200, body })
        .map_err(|err| {
            ApiError::Server(
                trc::EventType::Resource(trc::ResourceEvent::Error)
                    .into_err()
                    .reason(err),
            )
        })
}

pub fn rate_limited_reply(retry_after: u64) -> ApiReply {
    error_reply_at(now(), ApiError::RateLimited { retry_after })
}

pub(crate) fn error_reply(ctx: &Ctx<'_>, err: ApiError) -> ApiReply {
    error_reply_at(ctx.now, err)
}

fn error_reply_at(now: u64, err: ApiError) -> ApiReply {
    let mut body = ErrorBody {
        error: "serverError",
        now,
        audience: None,
        retry_after: None,
        challenge: None,
        fields: None,
        attempts_left: None,
        reason: None,
        status: None,
    };
    let status = match &err {
        ApiError::NotAvailable => {
            body.error = "notAvailable";
            404
        }
        ApiError::Disabled => {
            body.error = "disabled";
            404
        }
        ApiError::SignInRequired { audience } => {
            body.error = "signInRequired";
            body.audience = Some(audience);
            401
        }
        ApiError::Forbidden => {
            body.error = "forbidden";
            403
        }
        ApiError::RateLimited { retry_after } => {
            body.error = "rateLimited";
            body.retry_after = Some(*retry_after);
            429
        }
        ApiError::CaptchaRequired { challenge } => {
            body.error = "captchaRequired";
            body.challenge = Some(challenge);
            403
        }
        ApiError::Invalid { fields } => {
            body.error = "invalid";
            body.fields = Some(fields);
            400
        }
        ApiError::Taken(reason) => {
            body.error = "taken";
            body.reason = reason.map(TakenReason::as_str);
            409
        }
        ApiError::Expired => {
            body.error = "expired";
            410
        }
        ApiError::WrongCode { attempts_left } => {
            body.error = "wrongCode";
            body.attempts_left = Some(*attempts_left);
            400
        }
        ApiError::Closed { reason, status } => {
            body.error = "closed";
            body.reason = *reason;
            body.status = *status;
            409
        }
        ApiError::Full => {
            body.error = "full";
            409
        }
        ApiError::Server(err) => {
            trc::error!(err.clone().caused_by(trc::location!()));
            500
        }
    };
    ApiReply {
        status,
        body: serde_json::to_string(&body).unwrap_or_default(),
    }
}

impl From<trc::Error> for ApiError {
    fn from(err: trc::Error) -> Self {
        ApiError::Server(err)
    }
}

impl ApiError {
    pub(crate) const HELD: Self = ApiError::Taken(Some(TakenReason::Held));
    pub(crate) const BOOKED: Self = ApiError::Taken(Some(TakenReason::Booked));

    pub fn invalid(field: impl Into<String>, reason: &'static str) -> Self {
        ApiError::Invalid {
            fields: vec![FieldError {
                field: field.into(),
                reason,
            }],
        }
    }
}
