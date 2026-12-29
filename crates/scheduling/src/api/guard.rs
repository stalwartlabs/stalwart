/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::{ApiError, ApiResult, Challenge, Ctx, PowSolution};
use crate::Scheduler;
use crate::{
    pow::{CHALLENGE_TTL, is_solution},
    resolve::ResolvedBooking,
};
use common::{
    KV_RATE_LIMIT_SCHEDULING, KV_SCHEDULING, Server,
    auth::link_token::{LinkToken, PowAction, PowClaim},
};
use registry::{
    schema::{enums::CaptchaMode, structs::Rate},
    types::duration::Duration,
};
use serde::Deserialize;
use std::net::IpAddr;
use store::{
    dispatch::lookup::{KeyValue, RateWindow},
    rand::{RngExt, rng},
    write::now,
};
use trc::AddContext;

pub(crate) const TAG_READ: u8 = b'r';
pub(crate) const TAG_WRITE: u8 = b'w';
pub(crate) const TAG_TARGET: u8 = b'p';
pub(crate) const TAG_ADDRESS: u8 = b'e';
pub(crate) const TAG_POW_USED: u8 = b'u';
pub(crate) const TAG_INVITE: u8 = b'i';
pub(crate) const TAG_CODE_SEND: u8 = b'v';
pub(crate) const TAG_FEED: u8 = b'f';
const TAG_DEAD_RECORD: u8 = b'd';
const TAG_RESEND_WAIT: u8 = b'k';
const TAG_RESEND: u8 = b'y';
const DAY: u64 = 86_400;
const POLL_CODES_PER_DAY: u64 = 5;
const BOOKING_RESEND_WAIT: u64 = 60;
const BOOKING_RESENDS_PER_DAY: u64 = 5;
const DEAD_RECORDS_PER_DAY: u64 = 50;

#[derive(Debug, Deserialize)]
pub(crate) struct PowRequest {
    pub path: String,
    pub action: String,
    #[serde(default)]
    pub link: Option<String>,
}

#[derive(Debug, serde::Serialize)]
pub(crate) struct PowResponse {
    #[serde(flatten)]
    pub challenge: Challenge,
}

impl Scheduler<'_> {
    pub(crate) async fn pow_challenge(
        &self,
        ctx: &Ctx<'_>,
        request: PowRequest,
    ) -> ApiResult<PowResponse> {
        self.guard_read(ctx).await?;
        let action = PowAction::parse(&request.action)
            .ok_or_else(|| ApiError::invalid("action", "unknown"))?;
        let target = match action {
            PowAction::Hold | PowAction::Book | PowAction::Resend => {
                match self.resolve_booking_path(ctx, &request.path).await? {
                    ResolvedBooking::Page(page) => {
                        let page = &page.page;
                        if !page.object.enable {
                            let link = request
                                .link
                                .as_deref()
                                .filter(|link| !link.is_empty())
                                .ok_or(ApiError::NotAvailable)?;
                            self.private_link(page.id, &page.object, link, ctx.now)?;
                        }
                        page.id.id()
                    }
                    ResolvedBooking::Profile(_) => return Err(ApiError::NotAvailable),
                }
            }
            PowAction::Vote | PowAction::Comment | PowAction::Recover => {
                self.resolve_poll_path(ctx, &request.path).await?.id.id()
            }
        };
        self.issue_challenge(action, target, ctx.now)
            .map(|challenge| PowResponse { challenge })
            .ok_or(ApiError::NotAvailable)
    }

    pub(crate) async fn guard_write_ip(&self, ctx: &Ctx<'_>) -> ApiResult<u64> {
        let Some(rate) = &self.core.groupware.scheduling.write_rate else {
            return Ok(0);
        };
        let mut key = [0u8; 9];
        let key = ip_key(TAG_WRITE, ctx.remote_ip, &mut key);
        match rate_count(self, key, rate).await? {
            (count, retry_after) if count > rate.count => {
                Err(ApiError::RateLimited { retry_after })
            }
            (count, _) => Ok(count),
        }
    }

    pub(crate) async fn guard_read(&self, ctx: &Ctx<'_>) -> ApiResult<()> {
        let Some(rate) = &self.core.groupware.scheduling.read_rate else {
            return Ok(());
        };
        let mut key = [0u8; 9];
        let key = ip_key(TAG_READ, ctx.remote_ip, &mut key);
        match rate_count(self, key, rate).await? {
            (count, retry_after) if count > rate.count => {
                Err(ApiError::RateLimited { retry_after })
            }
            _ => Ok(()),
        }
    }

    pub(crate) async fn guard_write(
        &self,
        ctx: &Ctx<'_>,
        action: PowAction,
        target: u64,
        pow: Option<&PowSolution>,
    ) -> ApiResult<()> {
        let ip_count = self.guard_write_ip(ctx).await?;
        self.guard_write_target(ctx, action, target, pow, ip_count)
            .await
    }

    pub(crate) async fn guard_write_target(
        &self,
        ctx: &Ctx<'_>,
        action: PowAction,
        target: u64,
        pow: Option<&PowSolution>,
        ip_count: u64,
    ) -> ApiResult<()> {
        let config = &self.core.groupware.scheduling;
        let mut wants_pow = config.captcha_mode == CaptchaMode::Always
            || (config.captcha_mode == CaptchaMode::Adaptive
                && config
                    .write_rate
                    .as_ref()
                    .is_some_and(|rate| ip_count.saturating_mul(2) > rate.count));

        if let Some(rate) = &config.page_write_rate {
            let mut key = [0u8; 9];
            key[0] = TAG_TARGET;
            key[1..].copy_from_slice(&target.to_be_bytes());
            let (count, retry_after) = rate_count(self, &key, rate).await?;
            if count > rate.count {
                if config.captcha_mode == CaptchaMode::Disabled {
                    return Err(ApiError::RateLimited { retry_after });
                }
                wants_pow = true;
            }
        }

        if wants_pow {
            self.verify_pow(pow, action, target, ctx.now).await
        } else {
            Ok(())
        }
    }

    pub(crate) async fn guard_address(&self, address: &str) -> ApiResult<()> {
        let Some(rate) = &self.core.groupware.scheduling.write_rate else {
            return Ok(());
        };
        let mut key = Vec::with_capacity(address.len() + 1);
        key.push(TAG_ADDRESS);
        key.extend(address.bytes().map(|ch| ch.to_ascii_lowercase()));
        match rate_count(self, &key, rate).await? {
            (count, retry_after) if count > rate.count => {
                Err(ApiError::RateLimited { retry_after })
            }
            _ => Ok(()),
        }
    }

    pub(crate) async fn guard_code_send(&self, poll_id: u64, address: &str) -> ApiResult<()> {
        let rate = Rate {
            count: POLL_CODES_PER_DAY,
            period: Duration::from_millis(DAY * 1000),
        };
        let mut key = Vec::with_capacity(address.len() + 9);
        key.push(TAG_CODE_SEND);
        key.extend_from_slice(&poll_id.to_be_bytes());
        key.extend(address.bytes().map(|ch| ch.to_ascii_lowercase()));
        match rate_count(self, &key, &rate).await? {
            (count, retry_after) if count > rate.count => {
                Err(ApiError::RateLimited { retry_after })
            }
            _ => Ok(()),
        }
    }

    pub(crate) async fn guard_booking_resend(&self, booking_id: u64) -> ApiResult<()> {
        for (tag, count, period) in [
            (TAG_RESEND_WAIT, 1, BOOKING_RESEND_WAIT),
            (TAG_RESEND, BOOKING_RESENDS_PER_DAY, DAY),
        ] {
            let rate = Rate {
                count,
                period: Duration::from_millis(period * 1000),
            };
            let mut key = [0u8; 9];
            key[0] = tag;
            key[1..].copy_from_slice(&booking_id.to_be_bytes());
            let (sent, retry_after) = rate_count(self, &key, &rate).await?;
            if sent > rate.count {
                return Err(ApiError::RateLimited { retry_after });
            }
        }
        Ok(())
    }

    pub(crate) async fn keeps_dead_record(&self, page_id: u64) -> bool {
        match rate_count(self, &dead_record_key(page_id), &dead_record_rate()).await {
            Ok((count, _)) => count <= DEAD_RECORDS_PER_DAY,
            Err(err) => {
                trc::error!(err.id(page_id).caused_by(trc::location!()));
                false
            }
        }
    }

    pub(crate) async fn release_dead_record(&self, page_id: u64) {
        if let Err(err) = rate_add(self, &dead_record_key(page_id), &dead_record_rate(), -1).await {
            trc::error!(err.id(page_id).caused_by(trc::location!()));
        }
    }

    pub(crate) async fn guard_invitations(&self, account_id: u32, count: usize) -> ApiResult<()> {
        let rate = Rate {
            count: self.core.groupware.scheduling.poll.max_invitations_per_day,
            period: Duration::from_millis(DAY * 1000),
        };
        let mut key = [0u8; 5];
        key[0] = TAG_INVITE;
        key[1..].copy_from_slice(&account_id.to_be_bytes());
        match rate_add(self, &key, &rate, i64::try_from(count).unwrap_or(i64::MAX)).await? {
            (total, retry_after) if total > rate.count => {
                Err(ApiError::RateLimited { retry_after })
            }
            _ => Ok(()),
        }
    }

    pub(crate) fn issue_challenge(
        &self,
        action: PowAction,
        target: u64,
        now: u64,
    ) -> Option<Challenge> {
        let config = &self.core.groupware.scheduling;
        let expires = now + CHALLENGE_TTL;
        LinkToken::Pow(PowClaim {
            salt: rng().random(),
            action,
            target,
            expires,
        })
        .encode(config.link_cipher.as_ref()?)
        .map(|challenge| Challenge {
            challenge,
            difficulty: config.captcha_difficulty,
            expires,
        })
    }

    pub(crate) fn page_challenge(
        &self,
        action: PowAction,
        target: u64,
        now: u64,
    ) -> Option<Challenge> {
        if self.core.groupware.scheduling.captcha_mode == CaptchaMode::Always {
            self.issue_challenge(action, target, now)
        } else {
            None
        }
    }

    async fn verify_pow(
        &self,
        pow: Option<&PowSolution>,
        action: PowAction,
        target: u64,
        now: u64,
    ) -> ApiResult<()> {
        let config = &self.core.groupware.scheduling;
        let cipher = config.link_cipher.as_ref().ok_or(ApiError::NotAvailable)?;
        if let Some(pow) = pow
            && let Some(LinkToken::Pow(claim)) = LinkToken::decode(cipher, &pow.challenge)
            && claim.action == action
            && claim.target == target
            && claim.expires > now
            && is_solution(&pow.challenge, pow.nonce, config.captcha_difficulty)
        {
            let mut key = [0u8; 9];
            key[0] = TAG_POW_USED;
            key[1..].copy_from_slice(&claim.salt.to_be_bytes());
            let uses = self
                .in_memory_store()
                .key_incr(
                    KeyValue::with_prefix(KV_SCHEDULING, key, 1)
                        .expires(claim.expires.saturating_sub(now) + 1),
                )
                .await
                .caused_by(trc::location!())?;
            if uses == 1 {
                return Ok(());
            }
        }
        Err(ApiError::CaptchaRequired {
            challenge: self
                .issue_challenge(action, target, now)
                .ok_or(ApiError::NotAvailable)?,
        })
    }
}

async fn rate_count(server: &Server, key: &[u8], rate: &Rate) -> trc::Result<(u64, u64)> {
    rate_add(server, key, rate, 1).await
}

async fn rate_add(
    server: &Server,
    key: &[u8],
    rate: &Rate,
    amount: i64,
) -> trc::Result<(u64, u64)> {
    let now = now();
    let window = RateWindow::new(rate, now);
    server
        .in_memory_store()
        .key_incr(
            KeyValue::new(window.bucket(KV_RATE_LIMIT_SCHEDULING, key), amount)
                .expires(window.expires_in),
        )
        .await
        .caused_by(trc::location!())
        .map(|count| (u64::try_from(count).unwrap_or_default(), window.expires_in))
}

fn dead_record_rate() -> Rate {
    Rate {
        count: DEAD_RECORDS_PER_DAY,
        period: Duration::from_millis(DAY * 1000),
    }
}

fn dead_record_key(page_id: u64) -> [u8; 9] {
    let mut key = [0u8; 9];
    key[0] = TAG_DEAD_RECORD;
    key[1..].copy_from_slice(&page_id.to_be_bytes());
    key
}

fn ip_key(tag: u8, ip: IpAddr, buf: &mut [u8; 9]) -> &[u8] {
    buf[0] = tag;
    match ip {
        IpAddr::V4(ip) => {
            buf[1..5].copy_from_slice(&ip.octets());
            &buf[..5]
        }
        IpAddr::V6(ip) => match ip.to_ipv4_mapped() {
            Some(ip) => {
                buf[1..5].copy_from_slice(&ip.octets());
                &buf[..5]
            }
            None => {
                buf[1..9].copy_from_slice(&ip.octets()[..8]);
                &buf[..9]
            }
        },
    }
}
