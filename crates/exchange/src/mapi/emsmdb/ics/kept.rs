/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

use crate::mapi::emsmdb::message::load::DECODED_PER_SOURCE_BYTE;
use exchange_proto::convert::ical::KeptOccurrences;

const MAX_KEPT_SERIES: usize = 16;
const MAX_KEPT_BYTES: u64 = 8 * 1024 * 1024;

#[derive(Debug, Default)]
pub struct KeptSeries {
    series: Vec<KeptOccurrences>,
}

impl KeptSeries {
    pub fn insert(&mut self, kept: KeptOccurrences) {
        if let Some(uid) = kept.uid() {
            self.remove(uid);
        }
        let size = charge(&kept);
        if size > MAX_KEPT_BYTES {
            return;
        }
        while self.series.len() >= MAX_KEPT_SERIES
            || self.charge().saturating_add(size) > MAX_KEPT_BYTES
        {
            self.series.remove(0);
        }
        self.series.push(kept);
    }

    pub fn append(&mut self, other: KeptSeries) {
        for kept in other.series {
            self.insert(kept);
        }
    }

    pub fn get(&self, uid: &str) -> Option<&KeptOccurrences> {
        self.series.iter().find(|kept| kept.uid() == Some(uid))
    }

    pub fn remove(&mut self, uid: &str) {
        self.series.retain(|kept| kept.uid() != Some(uid));
    }

    pub fn clear(&mut self) {
        self.series.clear();
    }

    pub fn is_empty(&self) -> bool {
        self.series.is_empty()
    }

    pub fn charge(&self) -> u64 {
        self.series.iter().map(charge).fold(0, u64::saturating_add)
    }
}

fn charge(kept: &KeptOccurrences) -> u64 {
    u64::try_from(kept.size())
        .unwrap_or(u64::MAX)
        .saturating_mul(DECODED_PER_SOURCE_BYTE)
}

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../../../../stalwart-tests/unit/exchange/src/mapi/emsmdb/ics/kept/tests.rs"]
mod tests;
