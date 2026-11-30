/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: LicenseRef-SEL
 *
 * This file is subject to the Stalwart Enterprise License Agreement (SEL) and
 * is NOT open source software.
 *
 */

use super::{MirroredBlob, Side, SideWrite};
use crate::{
    IterateParams, Subspace,
    write::{
        AnyClass, AnyKey, BatchBuilder, ValueClass,
        assert::AssertValue,
        key::{DeserializeBigEndian, SystemKind},
        now,
    },
};
use trc::{AddContext, StoreEvent};
use types::blob_hash::BlobHash;

const UNCOMMITTED_GRACE: u64 = 86_400;
const REPAIR_BATCH_SIZE: usize = 256;
const STAMP_RANDOM_BITS: u32 = 16;
const STAMP_COPIED: u64 = 1;
const STAMP_SUSPECT: u64 = 1 << 1;
const STAMP_FLAGS: u64 = STAMP_COPIED | STAMP_SUSPECT;

#[derive(Default)]
struct RepairBatch {
    repaired: usize,
    next: Option<Vec<u8>>,
}

struct RepairKey;

#[derive(Clone, Copy)]
struct RepairStamp(u64);

enum Liveness {
    Committed,
    Uncommitted,
    Untracked,
}

enum Resolution {
    Keep,
    Clear,
    Copied,
    Suspect,
}

impl RepairKey {
    const KIND: u8 = SystemKind::BlobMirrorRepair as u8;

    fn class(side: Side, blob_key: &[u8]) -> ValueClass {
        let mut key = Vec::with_capacity(blob_key.len() + 2);
        key.push(Self::KIND);
        key.push(side as u8);
        key.extend_from_slice(blob_key);
        ValueClass::Any(AnyClass {
            subspace: Subspace::System,
            key,
        })
    }

    fn parse(key: &[u8]) -> Option<(Side, &[u8])> {
        match key {
            [kind, side, blob_key @ ..] if *kind == Self::KIND && !blob_key.is_empty() => {
                Side::from_byte(*side).map(|side| (side, blob_key))
            }
            _ => None,
        }
    }

    fn resolve(
        batch: &mut BatchBuilder,
        key: Vec<u8>,
        stamp: RepairStamp,
        resolution: &Resolution,
    ) {
        let class = ValueClass::Any(AnyClass {
            subspace: Subspace::System,
            key,
        });
        batch.assert_value(class.clone(), AssertValue::U64(stamp.0));
        match resolution {
            Resolution::Copied => {
                batch.set(class, RepairStamp::new().copied().0.to_be_bytes().to_vec());
            }
            Resolution::Suspect => {
                batch.set(class, RepairStamp::new().suspect().0.to_be_bytes().to_vec());
            }
            Resolution::Clear | Resolution::Keep => {
                batch.clear(class);
            }
        }
    }

    fn bound(key: Vec<u8>) -> AnyKey<Vec<u8>> {
        AnyKey {
            subspace: Subspace::System,
            key,
        }
    }
}

impl RepairStamp {
    fn new() -> Self {
        RepairStamp(
            (now() << STAMP_RANDOM_BITS) | (u64::from(rand::random::<u16>()) & !STAMP_FLAGS),
        )
    }

    fn recorded_at(self) -> u64 {
        self.0 >> STAMP_RANDOM_BITS
    }

    fn is_copied(self) -> bool {
        self.0 & STAMP_COPIED != 0
    }

    fn copied(self) -> Self {
        RepairStamp(self.0 | STAMP_COPIED)
    }

    fn is_suspect(self) -> bool {
        self.0 & STAMP_SUSPECT != 0
    }

    fn suspect(self) -> Self {
        RepairStamp(self.0 | STAMP_SUSPECT)
    }
}

impl MirroredBlob {
    pub(super) async fn record(&self, side: Side, keys: &[&[u8]]) -> trc::Result<()> {
        let stamp = RepairStamp::new().0.to_be_bytes();
        let mut batch = BatchBuilder::new();
        for key in keys {
            batch.set(RepairKey::class(side, key), stamp.to_vec());
            if batch.is_large_batch() {
                self.data
                    .write_batch(&mut batch)
                    .await
                    .caused_by(trc::location!())?;
                batch = BatchBuilder::new();
            }
        }
        if !batch.is_empty() {
            self.data
                .write_batch(&mut batch)
                .await
                .caused_by(trc::location!())?;
        }
        Ok(())
    }

    pub async fn repair(&self) -> trc::Result<usize> {
        let mut repaired = 0;
        let mut after = None;
        loop {
            let batch = self
                .repair_batch(after.as_deref(), REPAIR_BATCH_SIZE)
                .await?;
            repaired += batch.repaired;
            match batch.next {
                Some(next) => after = Some(next),
                None => return Ok(repaired),
            }
        }
    }

    async fn repair_batch(
        &self,
        after: Option<&[u8]>,
        max_entries: usize,
    ) -> trc::Result<RepairBatch> {
        if self.is_down(Side::Primary) || self.is_down(Side::Secondary) {
            return Ok(RepairBatch::default());
        }

        let mut entries = Vec::with_capacity(max_entries);
        self.data
            .iterate(
                IterateParams::new(
                    RepairKey::bound(after.map_or_else(|| vec![RepairKey::KIND], <[u8]>::to_vec)),
                    RepairKey::bound(vec![RepairKey::KIND, u8::MAX]),
                )
                .ascending(),
                |key, value| {
                    if after.is_none_or(|after| after != key) {
                        entries.push((key.to_vec(), RepairStamp(value.deserialize_be_u64(0)?)));
                    }
                    Ok(entries.len() < max_entries)
                },
            )
            .await
            .caused_by(trc::location!())?;

        let next = if entries.len() == max_entries {
            entries.last().map(|(key, _)| key.clone())
        } else {
            None
        };
        let now = now();
        let mut resolved = Vec::with_capacity(entries.len());

        for (key, stamp) in entries {
            if self.is_down(Side::Primary) || self.is_down(Side::Secondary) {
                break;
            }
            let Some((side, blob_key)) = RepairKey::parse(&key) else {
                continue;
            };
            match self.repair_entry(side, blob_key, stamp, now).await {
                Ok(Resolution::Keep) => {}
                Ok(resolution) => resolved.push((key, stamp, resolution)),
                Err(err) => {
                    trc::error!(
                        err.ctx(trc::Key::Id, side.name())
                            .ctx(trc::Key::Key, blob_key)
                            .details("Failed to repair mirrored blob")
                    );
                }
            }
        }

        let repaired = resolved
            .iter()
            .filter(|(_, _, resolution)| matches!(resolution, Resolution::Clear))
            .count();
        if !resolved.is_empty() {
            self.resolve(resolved).await?;
        }

        Ok(RepairBatch { repaired, next })
    }

    async fn repair_entry(
        &self,
        side: Side,
        blob_key: &[u8],
        stamp: RepairStamp,
        now: u64,
    ) -> trc::Result<Resolution> {
        let liveness = self.liveness(blob_key).await?;
        let source = side.other();

        match liveness {
            Liveness::Committed if stamp.is_copied() => Ok(Resolution::Clear),
            Liveness::Committed | Liveness::Untracked => {
                match self
                    .try_call(
                        source,
                        self.read_timeout,
                        self.side(source).get_raw_blob(blob_key),
                    )
                    .await?
                    .filter(|data| !data.is_empty())
                {
                    Some(data) => {
                        if let Err(err) = self
                            .call(
                                side,
                                self.write_timeout_for(data.len()),
                                self.side(side)
                                    .side_write_owned(blob_key, data, SideWrite::Copy),
                            )
                            .await
                        {
                            if self.left_partial(side, SideWrite::Copy, &err) {
                                self.discard_side(side, blob_key).await;
                            }
                            return Err(err.into_error(side));
                        }
                        Ok(if matches!(liveness, Liveness::Committed) {
                            Resolution::Copied
                        } else {
                            Resolution::Clear
                        })
                    }
                    None if matches!(liveness, Liveness::Untracked) => {
                        self.delete_on(side, blob_key).await
                    }
                    None => {
                        let on_side = self
                            .try_call(
                                side,
                                self.read_timeout,
                                self.side(side).get_raw_blob(blob_key),
                            )
                            .await?
                            .is_some_and(|data| !data.is_empty());
                        if !matches!(self.liveness(blob_key).await?, Liveness::Committed) {
                            Ok(Resolution::Keep)
                        } else if on_side {
                            self.record(source, &[blob_key]).await?;
                            Ok(Resolution::Clear)
                        } else if !stamp.is_suspect() {
                            Ok(Resolution::Suspect)
                        } else {
                            trc::event!(
                                Store(StoreEvent::BlobMirrorLost),
                                Key = blob_key,
                                Id = side.name(),
                            );
                            Ok(Resolution::Clear)
                        }
                    }
                }
            }
            Liveness::Uncommitted
                if now.saturating_sub(stamp.recorded_at()) >= UNCOMMITTED_GRACE =>
            {
                self.delete_on(side, blob_key).await
            }
            Liveness::Uncommitted => Ok(Resolution::Keep),
        }
    }

    async fn liveness(&self, blob_key: &[u8]) -> trc::Result<Liveness> {
        match BlobHash::try_from_hash_slice(blob_key) {
            Ok(hash) => self
                .data
                .blob_exists(&hash)
                .await
                .caused_by(trc::location!())
                .map(|committed| {
                    if committed {
                        Liveness::Committed
                    } else {
                        Liveness::Uncommitted
                    }
                }),
            Err(_) => Ok(Liveness::Untracked),
        }
    }

    async fn delete_on(&self, side: Side, blob_key: &[u8]) -> trc::Result<Resolution> {
        self.try_call(
            side,
            self.write_timeout,
            self.side(side).delete_raw_blob(blob_key),
        )
        .await
        .map(|_| Resolution::Clear)
    }

    async fn resolve(&self, resolved: Vec<(Vec<u8>, RepairStamp, Resolution)>) -> trc::Result<()> {
        let mut batch = BatchBuilder::new();
        for (key, stamp, resolution) in &resolved {
            RepairKey::resolve(&mut batch, key.clone(), *stamp, resolution);
        }
        match self.data.write_batch(&mut batch).await {
            Ok(_) => Ok(()),
            Err(err) if err.matches(trc::EventType::Store(StoreEvent::AssertValueFailed)) => {
                for (key, stamp, resolution) in resolved {
                    let mut batch = BatchBuilder::new();
                    RepairKey::resolve(&mut batch, key, stamp, &resolution);
                    match self.data.write_batch(&mut batch).await {
                        Ok(_) => {}
                        Err(err)
                            if err
                                .matches(trc::EventType::Store(StoreEvent::AssertValueFailed)) => {}
                        Err(err) => return Err(err.caused_by(trc::location!())),
                    }
                }
                Ok(())
            }
            Err(err) => Err(err.caused_by(trc::location!())),
        }
    }
}

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../../../../stalwart-tests/unit/store/src/backend/composite/mirrored_blob/repair/tests.rs"]
mod tests;
