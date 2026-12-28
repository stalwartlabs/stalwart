/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

use crate::mapi::emsmdb::message::load::DECODED_PER_SOURCE_BYTE;
use calcard::icalendar::{ICalendar, ICalendarComponentType};
use exchange_proto::convert::ical::KeptOccurrences;

const MAX_KEPT_SERIES: usize = 16;
const MAX_KEPT_BYTES: u64 = 8 * 1024 * 1024;

#[derive(Debug)]
pub struct KeptMeeting {
    pub ical: ICalendar,
    pub size: usize,
}

#[derive(Debug)]
pub enum Kept {
    Occurrences(KeptOccurrences),
    Meeting(KeptMeeting),
}

#[derive(Debug, Default)]
pub struct KeptSeries {
    series: Vec<Kept>,
}

impl KeptMeeting {
    pub fn fits(&self) -> bool {
        charge(self.size) <= MAX_KEPT_BYTES
    }
}

impl From<KeptOccurrences> for Kept {
    fn from(occurrences: KeptOccurrences) -> Self {
        Kept::Occurrences(occurrences)
    }
}

impl Kept {
    fn uid(&self) -> Option<&str> {
        match self {
            Kept::Occurrences(occurrences) => occurrences.uid(),
            Kept::Meeting(meeting) => meeting
                .ical
                .components
                .iter()
                .find(|component| component.component_type == ICalendarComponentType::VEvent)?
                .uid(),
        }
    }

    fn charge(&self) -> u64 {
        charge(match self {
            Kept::Occurrences(occurrences) => occurrences.size(),
            Kept::Meeting(meeting) => meeting.size,
        })
    }
}

fn charge(size: usize) -> u64 {
    u64::try_from(size)
        .unwrap_or(u64::MAX)
        .saturating_mul(DECODED_PER_SOURCE_BYTE)
}

impl KeptSeries {
    pub fn insert(&mut self, kept: impl Into<Kept>) {
        let kept = kept.into();
        if let Some(uid) = kept.uid() {
            self.remove(uid);
        }
        let size = kept.charge();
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
        self.series.iter().find_map(|kept| match kept {
            Kept::Occurrences(occurrences) if occurrences.uid() == Some(uid) => Some(occurrences),
            _ => None,
        })
    }

    pub fn meeting(&self, uid: &str) -> Option<&ICalendar> {
        self.series.iter().find_map(|kept| match kept {
            Kept::Meeting(meeting) if kept.uid() == Some(uid) => Some(&meeting.ical),
            _ => None,
        })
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
        self.series
            .iter()
            .map(Kept::charge)
            .fold(0, u64::saturating_add)
    }
}

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../../../../stalwart-tests/unit/exchange/src/mapi/emsmdb/ics/kept/tests.rs"]
mod tests;
