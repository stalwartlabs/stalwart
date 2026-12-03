/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: LicenseRef-SEL
 *
 * This file is subject to the Stalwart Enterprise License Agreement (SEL) and
 * is NOT open source software.
 *
 */

mod health;
pub mod repair;

use super::SideWrite;
use crate::{BlobStore, Store, registry::bootstrap::Bootstrap};
use health::SideHealth;
use registry::schema::structs::MirroredBlobStore;
use std::{sync::Arc, time::Duration};
use trc::StoreEvent;

const DELETE_KEYS_PER_TIMEOUT: usize = 100;
const BYTES_PER_EXTRA_SECOND: usize = 1 << 20;

pub struct MirroredBlob {
    sides: [BlobStore; 2],
    health: [SideHealth; 2],
    data: Store,
    read_timeout: Duration,
    write_timeout: Duration,
    repair_interval: Duration,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub(crate) enum Side {
    Primary = 0,
    Secondary = 1,
}

enum SideError {
    Skipped,
    TimedOut(trc::Error),
    Failed(trc::Error),
}

impl SideError {
    fn may_have_written(&self) -> bool {
        !matches!(self, SideError::Skipped)
    }

    fn into_error(self, side: Side) -> trc::Error {
        match self {
            SideError::Skipped => StoreEvent::UnexpectedError
                .ctx(trc::Key::Id, side.name())
                .details("Mirrored blob store side is down"),
            SideError::TimedOut(err) | SideError::Failed(err) => err,
        }
    }

    #[cold]
    #[inline(never)]
    fn log(self, side: Side) {
        if let SideError::Failed(err) = self {
            trc::error!(
                err.ctx(trc::Key::Id, side.name())
                    .details("Mirrored blob store side failed")
            );
        }
    }
}

impl Side {
    fn other(self) -> Side {
        match self {
            Side::Primary => Side::Secondary,
            Side::Secondary => Side::Primary,
        }
    }

    fn index(self) -> usize {
        self as usize
    }

    fn name(self) -> &'static str {
        match self {
            Side::Primary => "primary",
            Side::Secondary => "secondary",
        }
    }

    fn from_byte(byte: u8) -> Option<Side> {
        match byte {
            0 => Some(Side::Primary),
            1 => Some(Side::Secondary),
            _ => None,
        }
    }
}

impl MirroredBlob {
    pub async fn open(config: MirroredBlobStore, bp: &mut Bootstrap) -> Result<BlobStore, String> {
        if config.primary == config.secondary {
            return Err(
                "The primary and secondary stores of a mirrored blob store must differ".to_string(),
            );
        }

        let primary = BlobStore::open_base(config.primary, bp).await?;
        let secondary = BlobStore::open_base(config.secondary, bp).await?;
        let failure_threshold = u32::try_from(config.failure_threshold).unwrap_or(u32::MAX);
        let down_for = config.down_duration.into_inner();

        Ok(BlobStore::Mirrored(Arc::new(MirroredBlob {
            sides: [primary, secondary],
            health: [
                SideHealth::new(failure_threshold, down_for),
                SideHealth::new(failure_threshold, down_for),
            ],
            data: bp.data_store.clone(),
            read_timeout: config.read_timeout.into_inner(),
            write_timeout: config.write_timeout.into_inner(),
            repair_interval: config.repair_interval.into_inner(),
        })))
    }

    pub fn primary(&self) -> &BlobStore {
        self.side(Side::Primary)
    }

    pub fn repair_interval(&self) -> Duration {
        self.repair_interval
    }

    pub async fn get_blob(&self, key: &[u8]) -> trc::Result<Option<Vec<u8>>> {
        let first = if self.is_down(Side::Primary) && !self.is_down(Side::Secondary) {
            Side::Secondary
        } else {
            Side::Primary
        };

        let first_missed = match self
            .call(first, self.read_timeout, self.side(first).get_raw_blob(key))
            .await
        {
            Ok(Some(data)) if !data.is_empty() => return Ok(Some(data)),
            Ok(_) => Ok(()),
            Err(err) => Err(err),
        };

        let second = first.other();
        match (
            first_missed,
            self.call(
                second,
                self.read_timeout,
                self.side(second).get_raw_blob(key),
            )
            .await,
        ) {
            (Ok(()), Ok(Some(data))) => {
                if let Err(err) = self.record(first, &[key]).await {
                    trc::error!(err.caused_by(trc::location!()));
                }
                Ok(Some(data))
            }
            (Err(err), Ok(Some(data))) => {
                err.log(first);
                Ok(Some(data))
            }
            (Ok(()), Ok(None)) => Ok(None),
            (Err(err), Ok(None)) => Err(err.into_error(first)),
            (_, Err(err)) => Err(err.into_error(second)),
        }
    }

    pub fn put_blob(&self, key: &[u8], data: Vec<u8>) -> impl Future<Output = trc::Result<()>> {
        self.write(key, data, SideWrite::Put)
    }

    pub fn replace_blob(&self, key: &[u8], data: Vec<u8>) -> impl Future<Output = trc::Result<()>> {
        self.write(key, data, SideWrite::Replace)
    }

    async fn write(&self, key: &[u8], data: Vec<u8>, mode: SideWrite) -> trc::Result<()> {
        let timeout = self.write_timeout_for(data.len());
        let primary = self.primary();
        let secondary = self.side(Side::Secondary);
        let (primary_result, secondary_result) = if primary.takes_owned() && secondary.takes_owned()
        {
            let copy = data.clone();
            tokio::join!(
                self.call(
                    Side::Primary,
                    timeout,
                    primary.side_write_owned(key, copy, mode)
                ),
                self.call(
                    Side::Secondary,
                    timeout,
                    secondary.side_write_owned(key, data, mode)
                ),
            )
        } else {
            tokio::join!(
                self.call(
                    Side::Primary,
                    timeout,
                    primary.side_write_borrowed(key, &data, mode)
                ),
                self.call(
                    Side::Secondary,
                    timeout,
                    secondary.side_write_borrowed(key, &data, mode)
                ),
            )
        };
        let discard = match (&primary_result, &secondary_result) {
            (Err(err), Ok(_)) if self.left_partial(Side::Primary, mode, err) => Some(Side::Primary),
            (Ok(_), Err(err)) if self.left_partial(Side::Secondary, mode, err) => {
                Some(Side::Secondary)
            }
            _ => None,
        };
        if let Some(side) = discard {
            Box::pin(self.discard_side(side, key)).await;
        }
        self.settle(&[key], primary_result, secondary_result).await
    }

    fn left_partial(&self, side: Side, mode: SideWrite, err: &SideError) -> bool {
        err.may_have_written() && self.side(side).may_leave_partial(mode)
    }

    async fn discard_side(&self, side: Side, key: &[u8]) {
        match tokio::time::timeout(self.write_timeout, self.side(side).delete_raw_blob(key)).await {
            Ok(Ok(_)) => {}
            Ok(Err(err)) => discard_failed(side, key, err),
            Err(_) => discard_failed(
                side,
                key,
                StoreEvent::UnexpectedError.ctx(trc::Key::Elapsed, self.write_timeout),
            ),
        }
    }

    pub async fn delete_blob(&self, key: &[u8]) -> trc::Result<bool> {
        let (primary, secondary) = tokio::join!(
            self.call(
                Side::Primary,
                self.write_timeout,
                self.primary().delete_raw_blob(key)
            ),
            self.call(
                Side::Secondary,
                self.write_timeout,
                self.side(Side::Secondary).delete_raw_blob(key)
            ),
        );
        let deleted = matches!(primary, Ok(true)) || matches!(secondary, Ok(true));
        self.settle(&[key], primary, secondary)
            .await
            .map(|_| deleted)
    }

    pub async fn delete_blobs(&self, keys: &[&[u8]]) -> trc::Result<()> {
        let timeout = self.write_timeout.saturating_mul(
            u32::try_from(keys.len().div_ceil(DELETE_KEYS_PER_TIMEOUT))
                .unwrap_or(u32::MAX)
                .max(1),
        );
        let (primary, secondary) = tokio::join!(
            self.call(Side::Primary, timeout, self.primary().delete_blobs(keys)),
            self.call(
                Side::Secondary,
                timeout,
                self.side(Side::Secondary).delete_blobs(keys)
            ),
        );
        self.settle(keys, primary, secondary).await
    }

    async fn settle<T>(
        &self,
        keys: &[&[u8]],
        primary: Result<T, SideError>,
        secondary: Result<T, SideError>,
    ) -> trc::Result<()> {
        match (primary, secondary) {
            (Ok(_), Ok(_)) => Ok(()),
            (Err(SideError::Skipped), Err(err)) => Err(err.into_error(Side::Secondary)),
            (Err(err), Err(_)) => Err(err.into_error(Side::Primary)),
            (Err(err), Ok(_)) => {
                err.log(Side::Primary);
                self.record(Side::Primary, keys).await
            }
            (Ok(_), Err(err)) => {
                err.log(Side::Secondary);
                self.record(Side::Secondary, keys).await
            }
        }
    }

    fn write_timeout_for(&self, len: usize) -> Duration {
        self.write_timeout
            .saturating_add(Duration::from_secs((len / BYTES_PER_EXTRA_SECOND) as u64))
    }

    async fn call<T>(
        &self,
        side: Side,
        timeout: Duration,
        op: impl Future<Output = trc::Result<T>>,
    ) -> Result<T, SideError> {
        if self.is_down(side) && !self.is_down(side.other()) {
            return Err(SideError::Skipped);
        }
        match tokio::time::timeout(timeout, op).await {
            Ok(Ok(value)) => {
                if self.health(side).record_success() {
                    trc::event!(Store(StoreEvent::BlobMirrorUp), Id = side.name());
                }
                Ok(value)
            }
            Ok(Err(err)) => Err(SideError::Failed(self.on_failure(side, err))),
            Err(_) => Err(self.on_timeout(side, timeout)),
        }
    }

    async fn try_call<T>(
        &self,
        side: Side,
        timeout: Duration,
        op: impl Future<Output = trc::Result<T>>,
    ) -> trc::Result<T> {
        self.call(side, timeout, op)
            .await
            .map_err(|err| err.into_error(side))
    }

    #[cold]
    #[inline(never)]
    fn on_timeout(&self, side: Side, timeout: Duration) -> SideError {
        trc::event!(
            Store(StoreEvent::BlobMirrorTimeout),
            Id = side.name(),
            Elapsed = timeout,
        );
        SideError::TimedOut(
            self.on_failure(
                side,
                StoreEvent::UnexpectedError
                    .ctx(trc::Key::Id, side.name())
                    .ctx(trc::Key::Elapsed, timeout)
                    .details("Mirrored blob store side timed out"),
            ),
        )
    }

    #[cold]
    #[inline(never)]
    fn on_failure(&self, side: Side, err: trc::Error) -> trc::Error {
        let health = self.health(side);
        if health.record_failure() {
            trc::event!(
                Store(StoreEvent::BlobMirrorDown),
                Id = side.name(),
                Elapsed = health.down_for(),
                CausedBy = err.clone(),
            );
        }
        err
    }

    fn is_down(&self, side: Side) -> bool {
        self.health(side).is_down()
    }

    fn health(&self, side: Side) -> &SideHealth {
        &self.health[side.index()]
    }

    fn side(&self, side: Side) -> &BlobStore {
        &self.sides[side.index()]
    }
}

#[cold]
#[inline(never)]
fn discard_failed(side: Side, key: &[u8], err: trc::Error) {
    trc::error!(
        err.ctx(trc::Key::Id, side.name())
            .ctx(trc::Key::Key, key)
            .details("Mirrored blob store cleanup failed")
    );
}
