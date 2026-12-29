/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use jmap_proto::method::availability::BusyStatus;

pub(super) struct BusyInterval<E> {
    pub(super) start: i64,
    pub(super) end: i64,
    pub(super) status: BusyStatus,
    pub(super) event: Option<E>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Edge {
    Start,
    End,
}

#[derive(Debug, Clone, Copy)]
struct Boundary {
    time: i64,
    edge: Edge,
    status: BusyStatus,
}

#[derive(Debug, Default)]
pub(super) struct BusyTimeline {
    boundaries: Vec<Boundary>,
}

#[derive(Debug, Default)]
struct ActiveStatuses {
    tentative: u32,
    unavailable: u32,
    confirmed: u32,
}

impl BusyTimeline {
    pub(super) fn insert(&mut self, start: i64, end: i64, status: BusyStatus) {
        self.boundaries.extend([
            Boundary {
                time: start,
                edge: Edge::Start,
                status,
            },
            Boundary {
                time: end,
                edge: Edge::End,
                status,
            },
        ]);
    }

    pub(super) fn merge_into<E>(mut self, intervals: &mut Vec<BusyInterval<E>>) {
        self.boundaries
            .sort_unstable_by_key(|boundary| boundary.time);
        let mut active = ActiveStatuses::default();
        let mut current: Option<(i64, BusyStatus)> = None;
        let mut boundaries = self.boundaries.into_iter().peekable();

        while let Some(boundary) = boundaries.next() {
            let time = boundary.time;
            active.apply(boundary);
            while let Some(boundary) = boundaries.next_if(|next| next.time == time) {
                active.apply(boundary);
            }

            let status = active.top();
            if current.map(|(_, status)| status) != status {
                if let Some((start, status)) = current {
                    intervals.push(BusyInterval {
                        start,
                        end: time,
                        status,
                        event: None,
                    });
                }
                current = status.map(|status| (time, status));
            }
        }
    }
}

impl ActiveStatuses {
    fn apply(&mut self, boundary: Boundary) {
        let count = match boundary.status {
            BusyStatus::Tentative => &mut self.tentative,
            BusyStatus::Unavailable => &mut self.unavailable,
            BusyStatus::Confirmed => &mut self.confirmed,
        };
        match boundary.edge {
            Edge::Start => *count += 1,
            Edge::End => *count -= 1,
        }
    }

    fn top(&self) -> Option<BusyStatus> {
        [
            (self.confirmed, BusyStatus::Confirmed),
            (self.unavailable, BusyStatus::Unavailable),
            (self.tentative, BusyStatus::Tentative),
        ]
        .into_iter()
        .find(|(count, _)| *count > 0)
        .map(|(_, status)| status)
    }
}

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../../../stalwart-tests/unit/jmap/src/principal/availability/timeline/tests.rs"]
mod tests;
