/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{
    Scheduler,
    api::{ApiError, ApiResult},
};
use aws_lc_rs::constant_time::verify_slices_are_equal;
use common::KV_SCHEDULING;
use store::{
    Value,
    dispatch::lookup::KeyValue,
    rand::{RngExt, rng},
};
use trc::AddContext;
use types::id::Id;

const TAG_BOOKING_CODE: u8 = b'c';
const TAG_BOOKING_ATTEMPTS: u8 = b'a';
const TAG_POLL_CODE: u8 = b'C';
const TAG_POLL_ATTEMPTS: u8 = b'A';
const TAG_BOOKING_LOCKED: u8 = b'l';
const TAG_POLL_LOCKED: u8 = b'L';

#[derive(Clone, Copy)]
pub(crate) enum CodeTarget {
    Booking(Id),
    PollResponse(Id),
}

struct StoredCode(Vec<u8>);

impl CodeTarget {
    fn code_key(self) -> [u8; 9] {
        match self {
            CodeTarget::Booking(id) => tagged_key(TAG_BOOKING_CODE, id),
            CodeTarget::PollResponse(id) => tagged_key(TAG_POLL_CODE, id),
        }
    }

    fn attempts_key(self) -> [u8; 9] {
        match self {
            CodeTarget::Booking(id) => tagged_key(TAG_BOOKING_ATTEMPTS, id),
            CodeTarget::PollResponse(id) => tagged_key(TAG_POLL_ATTEMPTS, id),
        }
    }

    fn locked_key(self) -> [u8; 9] {
        match self {
            CodeTarget::Booking(id) => tagged_key(TAG_BOOKING_LOCKED, id),
            CodeTarget::PollResponse(id) => tagged_key(TAG_POLL_LOCKED, id),
        }
    }
}

impl Scheduler<'_> {
    fn code_limits(&self, target: CodeTarget) -> (u32, u64) {
        let config = &self.core.groupware.scheduling;
        match target {
            CodeTarget::Booking(_) => (config.booking.code_attempts, config.booking.code_expiry),
            CodeTarget::PollResponse(_) => (config.poll.code_attempts, config.poll.code_expiry),
        }
    }

    pub(crate) async fn issue_code(&self, target: CodeTarget, ttl: u64) -> ApiResult<String> {
        self.ensure_code_unlocked(target).await?;
        self.store_code(target, ttl).await
    }

    pub(crate) async fn ensure_code_unlocked(&self, target: CodeTarget) -> ApiResult<()> {
        if self
            .in_memory_store()
            .key_exists(KeyValue::<()>::build_key(KV_SCHEDULING, target.locked_key()).as_slice())
            .await
            .caused_by(trc::location!())?
        {
            return Err(ApiError::RateLimited {
                retry_after: self.code_limits(target).1.max(1),
            });
        }
        Ok(())
    }

    pub(crate) async fn store_code(&self, target: CodeTarget, ttl: u64) -> ApiResult<String> {
        let store = self.in_memory_store();
        if matches!(target, CodeTarget::PollResponse(_)) {
            store
                .key_delete(
                    KeyValue::<()>::build_key(KV_SCHEDULING, target.attempts_key()).as_slice(),
                )
                .await
                .caused_by(trc::location!())?;
        }
        let code = format!("{:06}", rng().random_range(0..1_000_000u32));
        store
            .key_set(
                KeyValue::with_prefix(KV_SCHEDULING, target.code_key(), code.as_bytes().to_vec())
                    .expires(ttl.max(1)),
            )
            .await
            .caused_by(trc::location!())?;
        Ok(code)
    }

    pub(crate) async fn check_code(&self, target: CodeTarget, code: &str) -> ApiResult<()> {
        let store = self.in_memory_store();
        let (attempts_limit, expiry) = self.code_limits(target);
        let max_attempts = i64::from(attempts_limit.max(1));
        let attempts = store
            .key_incr(
                KeyValue::with_prefix(KV_SCHEDULING, target.attempts_key(), 1)
                    .expires(expiry.max(1)),
            )
            .await
            .caused_by(trc::location!())?;
        let code_key = KeyValue::<()>::build_key(KV_SCHEDULING, target.code_key());
        let Some(StoredCode(stored)) = store
            .key_get::<StoredCode>(code_key.as_slice())
            .await
            .caused_by(trc::location!())?
        else {
            return Err(ApiError::Expired);
        };
        if attempts <= max_attempts
            && verify_slices_are_equal(&stored, code.trim().as_bytes()).is_ok()
        {
            return Ok(());
        }
        let attempts_left = u32::try_from(max_attempts - attempts).unwrap_or(0);
        if attempts_left == 0 {
            store
                .key_set(
                    KeyValue::with_prefix(KV_SCHEDULING, target.locked_key(), vec![1u8])
                        .expires(expiry.max(1)),
                )
                .await
                .caused_by(trc::location!())?;
            store
                .key_delete(code_key.as_slice())
                .await
                .caused_by(trc::location!())?;
        }
        Err(ApiError::WrongCode { attempts_left })
    }

    pub(crate) async fn clear_code(&self, target: CodeTarget) {
        let store = self.in_memory_store();
        for key in [
            target.code_key(),
            target.attempts_key(),
            target.locked_key(),
        ] {
            if let Err(err) = store
                .key_delete(KeyValue::<()>::build_key(KV_SCHEDULING, key).as_slice())
                .await
            {
                trc::error!(err.caused_by(trc::location!()));
            }
        }
    }
}

pub(crate) fn tagged_key(tag: u8, id: Id) -> [u8; 9] {
    let mut key = [0u8; 9];
    key[0] = tag;
    key[1..].copy_from_slice(&id.id().to_be_bytes());
    key
}

impl store::Deserialize for StoredCode {
    fn deserialize(bytes: &[u8]) -> trc::Result<Self> {
        Ok(StoredCode(bytes.to_vec()))
    }
}

impl From<Value<'static>> for StoredCode {
    fn from(value: Value<'static>) -> Self {
        match value {
            Value::Blob(bytes) => StoredCode(bytes.into_owned()),
            Value::Text(text) => StoredCode(text.into_owned().into_bytes()),
            _ => StoredCode(Vec::new()),
        }
    }
}

impl std::fmt::Debug for StoredCode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("StoredCode")
    }
}
