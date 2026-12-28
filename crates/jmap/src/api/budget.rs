/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../../stalwart-tests/unit/jmap/src/api/budget/tests.rs"]
mod tests;

use common::network::memory::{MEMORY_STEP, MemoryReservation, ReservationScope};
use jmap_proto::request::memory::ParseMemory;
use std::mem::take;
use trc::AddContext;

pub const SERIALIZED_COPIES: u64 = 3;
pub const ARCHIVE_EXPANSION: u64 = 2;
const PARSE_EXPANSION: u64 = 20;
const PARSED_OBJECT_BYTES: u64 = 2560;
const PARSED_VALUE_BYTES: u64 = 384;
const LIGHT_REQUEST_BYTES: u64 = 16 * MEMORY_STEP;

pub struct GetBudget<'x> {
    scope: ReservationScope<'x>,
    estimate: u64,
    light: u64,
}

pub struct ParsedFile {
    reserved: u64,
    used: u64,
}

pub trait ReserveParse {
    fn reserve_parse(&mut self, json: &[u8]) -> trc::Result<u64>;
}

impl ReserveParse for MemoryReservation {
    fn reserve_parse(&mut self, json: &[u8]) -> trc::Result<u64> {
        if (json.len() as u64) < MEMORY_STEP / ParseMemory::MAX_PEAK_PER_BYTE {
            return Ok(0);
        }
        if ParseMemory::upper_bound(json).peak < MEMORY_STEP {
            return Ok(0);
        }
        let memory = ParseMemory::estimate(json);
        if memory.peak < MEMORY_STEP {
            return Ok(0);
        }
        self.try_reserve_within_limit(memory.peak)
            .caused_by(trc::location!())?;
        Ok(memory.kept)
    }
}

impl<'x> GetBudget<'x> {
    pub fn new(reservation: &'x mut MemoryReservation) -> Self {
        GetBudget {
            scope: reservation.scope(),
            estimate: 0,
            light: 0,
        }
    }

    pub fn add(&mut self, bytes: u64) -> trc::Result<()> {
        self.add_exact(bytes.saturating_mul(SERIALIZED_COPIES))
    }

    pub fn add_exact(&mut self, bytes: u64) -> trc::Result<()> {
        self.estimate = self.estimate.saturating_add(bytes);
        if self.estimate >= MEMORY_STEP {
            self.scope
                .try_reserve_extra(self.estimate)
                .caused_by(trc::location!())
        } else {
            Ok(())
        }
    }

    pub fn add_light(&mut self, bytes: u64) -> trc::Result<()> {
        self.light = self.light.saturating_add(bytes);
        if self.light >= LIGHT_REQUEST_BYTES {
            let light = take(&mut self.light);
            self.add(light)
        } else {
            Ok(())
        }
    }

    pub fn add_archive(&mut self, archive_bytes: usize, objects: usize) -> trc::Result<()> {
        self.add(
            (archive_bytes as u64)
                .saturating_mul(objects as u64)
                .saturating_mul(ARCHIVE_EXPANSION),
        )
    }

    pub fn add_file(&mut self, file_bytes: usize) -> trc::Result<ParsedFile> {
        let reserved = (file_bytes as u64).saturating_mul(PARSE_EXPANSION);
        self.add_exact(reserved)?;
        Ok(ParsedFile { reserved, used: 0 })
    }

    pub fn add_parsed(
        &mut self,
        file: &mut ParsedFile,
        objects: usize,
        values: usize,
    ) -> trc::Result<()> {
        file.used = file
            .used
            .saturating_add((objects as u64).saturating_mul(PARSED_OBJECT_BYTES))
            .saturating_add((values as u64).saturating_mul(PARSED_VALUE_BYTES));
        let missing = file.used.saturating_sub(file.reserved);
        file.reserved = file.reserved.saturating_add(missing);
        self.add_exact(missing)
    }

    pub fn release_file(&mut self, file: ParsedFile) {
        self.estimate = self.estimate.saturating_sub(file.reserved);
    }

    pub fn commit(self) {
        self.scope.commit();
    }
}
