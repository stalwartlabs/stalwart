/*
 * SPDX-FileCopyrightText: 2025 Andrew Gallant <jamslam@gmail.com> (https://github.com/BurntSushi/bttf)
 *
 * SPDX-License-Identifier: Unlicense OR MIT
 */

use super::{MAX_PERIOD_CANDIDATES, RecurrenceRule, RecurrenceRuleInner};
use crate::common::timezone::ZonedDateTime;
use jiff::civil::DateTime;

#[derive(Clone, Debug)]
pub(super) struct RecurrenceSet {
    pub(super) civil: Vec<DateTime>,
    pub(super) zoned: Vec<(ZonedDateTime, bool)>,
    pub(super) hours: Axis,
    pub(super) minutes: Axis,
    pub(super) seconds: Axis,
    cursor: usize,
    len: usize,
    pub(super) spent: usize,
    pub(super) overflowed: bool,
}

#[derive(Clone, Copy, Debug)]
pub(super) enum Axis {
    Fixed(i8),
    Rule,
}

impl Axis {
    fn values<'a>(&'a self, rule: &'a [i8]) -> &'a [i8] {
        match self {
            Axis::Fixed(value) => std::slice::from_ref(value),
            Axis::Rule => rule,
        }
    }
}

impl RecurrenceSet {
    pub(super) fn new() -> RecurrenceSet {
        RecurrenceSet {
            civil: vec![],
            zoned: vec![],
            hours: Axis::Fixed(0),
            minutes: Axis::Fixed(0),
            seconds: Axis::Fixed(0),
            cursor: 0,
            len: 0,
            spent: 0,
            overflowed: false,
        }
    }

    pub(super) fn take_spent(&mut self) -> usize {
        std::mem::take(&mut self.spent)
    }

    pub(super) fn is_empty(&self) -> bool {
        self.cursor >= self.len && self.zoned.is_empty()
    }

    pub(super) fn begin_period(&mut self, cur: DateTime) {
        self.civil.clear();
        self.zoned.clear();
        self.hours = Axis::Fixed(cur.hour());
        self.minutes = Axis::Fixed(cur.minute());
        self.seconds = Axis::Fixed(cur.second());
        self.cursor = 0;
        self.len = 0;
    }

    fn candidate(&self, rule: &RecurrenceRuleInner, index: usize) -> Option<DateTime> {
        let hours = self.hours.values(&rule.by_hour);
        let minutes = self.minutes.values(&rule.by_minute);
        let seconds = self.seconds.values(&rule.by_second);
        let per_hour = minutes.len() * seconds.len();
        let per_date = hours.len() * per_hour;
        let date = self.civil.get(index.checked_div(per_date)?)?;
        let time = index % per_date;
        date.with()
            .hour(*hours.get(time / per_hour)?)
            .minute(*minutes.get(time / seconds.len() % minutes.len())?)
            .second(*seconds.get(time % seconds.len())?)
            .build()
            .ok()
    }

    pub(super) fn seek(&mut self, rule: &RecurrenceRuleInner, start: DateTime) {
        let (mut low, mut high) = (0, self.len);
        while low < high {
            let middle = low + (high - low) / 2;
            if self
                .candidate(rule, middle)
                .is_some_and(|candidate| candidate < start)
            {
                low = middle + 1;
            } else {
                high = middle;
            }
        }
        self.cursor = low;
    }

    pub(super) fn select_positions(&mut self, rule: &RecurrenceRule) {
        self.spent += rule.inner.by_set_pos.len();
        let len = self.len;
        let mut indices = rule
            .inner
            .by_set_pos
            .iter()
            .filter_map(|position| {
                let offset = usize::try_from(position.unsigned_abs()).ok()?;
                if *position > 0 {
                    offset.checked_sub(1).filter(|index| *index < len)
                } else {
                    len.checked_sub(offset)
                }
            })
            .collect::<Vec<_>>();
        indices.sort_unstable();
        indices.dedup();
        let tz = rule.tz();
        let selected = indices
            .into_iter()
            .filter_map(|index| tz.interpret_local(self.candidate(&rule.inner, index)?))
            .collect::<Vec<_>>();
        self.zoned = selected;
        self.cursor = self.len;
        self.zoned.sort_by_key(|(zdt, _)| *zdt);
        self.zoned.dedup_by_key(|(zdt, _)| *zdt);
        self.zoned.reverse();
    }

    pub(super) fn insert(&mut self, dt: DateTime) {
        self.spent += 1;
        self.civil.push(dt);
    }

    pub(super) fn clear(&mut self) {
        self.civil.clear();
        self.zoned.clear();
        self.cursor = 0;
        self.len = 0;
    }

    pub(super) fn retain(&mut self, predicate: impl FnMut(&mut DateTime) -> bool) {
        self.civil.retain_mut(predicate);
    }

    pub(super) fn expand<E, I>(&mut self, expand: E)
    where
        E: Fn(DateTime) -> I,
        I: Iterator<Item = DateTime>,
    {
        let len = self.civil.len();
        for i in 0..len {
            self.civil.extend(expand(self.civil[i]));
            if self.civil.len() > MAX_PERIOD_CANDIDATES {
                self.overflowed = true;
                self.civil.clear();
                return;
            }
        }
        self.spent += self.civil.len() - len;
        self.civil.drain(..len);
    }

    pub(super) fn canonicalize(&mut self, rule: &RecurrenceRuleInner) {
        self.civil.sort();
        self.civil.dedup();
        let per_date = self.hours.values(&rule.by_hour).len()
            * self.minutes.values(&rule.by_minute).len()
            * self.seconds.values(&rule.by_second).len();
        match self.civil.len().checked_mul(per_date) {
            Some(len) => self.len = len,
            None => {
                self.overflowed = true;
                self.clear();
            }
        }
    }

    pub(super) fn pop(&mut self, rule: &RecurrenceRule) -> Option<(ZonedDateTime, bool)> {
        loop {
            let (next, in_gap) = self.zoned.pop().or_else(|| self.pop_civil(rule))?;
            if next < rule.inner.start {
                self.spent += 1;
                continue;
            }
            if let Some(ref until) = rule.inner.until
                && &next > until
            {
                self.clear();
                return None;
            }
            return Some((next, in_gap));
        }
    }

    fn pop_civil(&mut self, rule: &RecurrenceRule) -> Option<(ZonedDateTime, bool)> {
        let tz = rule.tz();
        while self.cursor < self.len {
            let index = self.cursor;
            self.cursor += 1;
            let Some(dt) = self.candidate(&rule.inner, index) else {
                continue;
            };
            let Some(next) = tz.interpret_local(dt) else {
                continue;
            };
            return Some(next);
        }
        None
    }
}
