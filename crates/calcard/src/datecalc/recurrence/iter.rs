/*
 * SPDX-FileCopyrightText: 2025 Andrew Gallant <jamslam@gmail.com> (https://github.com/BurntSushi/bttf)
 *
 * SPDX-License-Identifier: Unlicense OR MIT
 */

use super::{
    MAX_EXPANSION_WORK, MAX_ITER_LOOP, RecurrenceRule, RecurrenceRuleInner, expander::Expander,
    set::RecurrenceSet,
};
use crate::{common::timezone::ZonedDateTime, icalendar::ICalendarFrequency};
use jiff::{
    SignedDuration, Timestamp, ToSpan,
    civil::{DateTime, Time},
};

impl RecurrenceRule {
    pub fn iter(&self) -> RecurrenceIter<'_> {
        RecurrenceIter {
            rule: self,
            set: RecurrenceSet::new(),
            cur: Some((0, self.inner.civil_start)),
            remaining: self.inner.count,
            lead: Lead::Unchecked,
            budget: MAX_ITER_LOOP,
            work: MAX_EXPANSION_WORK,
            unproductive: usize::MAX,
            period_work: 0,
            exhausted: false,
            gap_instants: Vec::new(),
        }
    }

    pub(crate) fn dates(&self, max_work: usize) -> RecurrenceDates<'_> {
        RecurrenceDates {
            instances: RecurrenceIter {
                work: max_work,
                ..self.iter()
            },
            next: None,
        }
    }
}

impl RecurrenceRuleInner {
    fn anchor_before(&self, date: DateTime) -> Option<(i64, DateTime)> {
        let start = self.civil_start;
        let years = i64::from(date.year()) - i64::from(start.year());
        let days = || start.date().duration_until(date.date()).as_hours() / 24;
        let seconds = || start.duration_until(date).as_secs();
        let (elapsed, interval) = match self.freq {
            ICalendarFrequency::Yearly => (years, i64::from(self.interval.get_years())),
            ICalendarFrequency::Monthly => (
                years * 12 + i64::from(date.month()) - i64::from(start.month()),
                i64::from(self.interval.get_months()),
            ),
            ICalendarFrequency::Weekly => (days() / 7, i64::from(self.interval.get_weeks())),
            ICalendarFrequency::Daily => (days(), i64::from(self.interval.get_days())),
            ICalendarFrequency::Hourly => (seconds() / 3600, i64::from(self.interval.get_hours())),
            ICalendarFrequency::Minutely => (seconds() / 60, self.interval.get_minutes()),
            ICalendarFrequency::Secondly => (seconds(), self.interval.get_seconds()),
        };
        let may_miss_day = matches!(
            self.freq,
            ICalendarFrequency::Yearly | ICalendarFrequency::Monthly
        );
        let mut attempt = elapsed.checked_div(interval)? - 1;
        while attempt > 0 {
            let anchor = start
                .checked_add(self.interval.checked_mul(attempt).ok()?)
                .ok()?;
            if !may_miss_day || anchor.day() == start.day() {
                return Some((attempt, anchor));
            }
            attempt -= 1;
        }
        None
    }
}

impl<'r> IntoIterator for &'r RecurrenceRule {
    type IntoIter = RecurrenceIter<'r>;
    type Item = ZonedDateTime;

    fn into_iter(self) -> RecurrenceIter<'r> {
        self.iter()
    }
}

#[derive(Clone, Copy, Debug)]
enum Lead {
    Unchecked,
    Held(ZonedDateTime),
    Done,
}

#[derive(Clone, Debug)]
pub struct RecurrenceIter<'r> {
    rule: &'r RecurrenceRule,
    set: RecurrenceSet,
    cur: Option<(i64, DateTime)>,
    remaining: Option<u32>,
    lead: Lead,
    budget: u32,
    work: usize,
    unproductive: usize,
    period_work: usize,
    exhausted: bool,
    gap_instants: Vec<Timestamp>,
}

impl<'r> RecurrenceIter<'r> {
    fn expand(&mut self) {
        let Some((_, cur)) = self.cur else { return };
        Expander {
            rule: self.rule,
            cur,
        }
        .expand(&mut self.set);
    }

    fn is_done(&self) -> bool {
        self.cur.is_none() && self.set.is_empty()
    }

    pub fn is_exhausted(&self) -> bool {
        self.exhausted
    }

    pub(crate) fn with_unproductive_budget(mut self, units: usize) -> Self {
        self.unproductive = units;
        self
    }

    pub(crate) fn unproductive_budget(&self) -> usize {
        self.unproductive.saturating_sub(self.set.spent)
    }

    fn period_start(&self, dt: DateTime) -> Option<DateTime> {
        let rule = &self.rule.inner;
        match rule.freq {
            ICalendarFrequency::Yearly => Some(dt.first_of_year().start_of_day()),
            ICalendarFrequency::Monthly => Some(dt.first_of_month().start_of_day()),
            ICalendarFrequency::Weekly => rule
                .week_start
                .first_of_week(dt.date())
                .map(|date| date.to_datetime(Time::MIN)),
            ICalendarFrequency::Daily => Some(dt.start_of_day()),
            ICalendarFrequency::Hourly => dt.with().minute(0).second(0).build().ok(),
            ICalendarFrequency::Minutely => dt.with().second(0).build().ok(),
            ICalendarFrequency::Secondly => Some(dt),
        }
    }

    fn skip_ahead(&self, attempt: i64, next: DateTime) -> Option<(i64, DateTime)> {
        let rule = &self.rule.inner;
        if !matches!(
            rule.freq,
            ICalendarFrequency::Hourly
                | ICalendarFrequency::Minutely
                | ICalendarFrequency::Secondly
        ) {
            return None;
        }
        let expander = Expander {
            rule: self.rule,
            cur: next,
        };
        let boundary = if !expander.satisfies_by_month(next)
            || !expander.satisfies_by_year_day(next)
            || !expander.satisfies_by_month_day(next)
            || !expander.satisfies_by_week_day(next)
        {
            next.date().tomorrow().ok()?.to_datetime(Time::MIN)
        } else if rule.freq != ICalendarFrequency::Hourly && !expander.satisfies_by_hour(next) {
            next.with()
                .minute(0)
                .second(0)
                .build()
                .ok()?
                .checked_add(1.hour())
                .ok()?
        } else if rule.freq == ICalendarFrequency::Secondly && !expander.satisfies_by_minute(next) {
            next.with()
                .second(0)
                .build()
                .ok()?
                .checked_add(1.minute())
                .ok()?
        } else {
            return None;
        };
        let step = SignedDuration::try_from(rule.interval).ok()?.as_secs();
        let elapsed = rule.civil_start.duration_until(boundary).as_secs();
        let skipped = attempt.max(elapsed.checked_add(step - 1)? / step);
        let anchor = rule
            .civil_start
            .checked_add(rule.interval.checked_mul(skipped).ok()?)
            .ok()?;
        Some((skipped, anchor))
    }

    fn increment(&self) -> Option<(i64, DateTime)> {
        let (mut attempt, orig) = self.cur?;
        let interval = self.rule.inner.interval;
        loop {
            attempt = attempt.checked_add(1)?;
            let interval = interval.checked_mul(attempt).ok()?;
            let mut next = self.rule.inner.civil_start.checked_add(interval).ok()?;
            if let Some((skipped, anchor)) = self.skip_ahead(attempt, next) {
                attempt = skipped;
                next = anchor;
            }
            if let Some(ref until) = self.rule.inner.until
                && self
                    .rule
                    .tz()
                    .from_local(self.period_start(next).unwrap_or(next))
                    .is_none_or(|start| &start > until)
            {
                return None;
            }
            let r = &self.rule.inner;
            match r.freq {
                ICalendarFrequency::Yearly if next.day() != orig.day() => {
                    if r.by_month.is_empty()
                        && r.by_week.is_empty()
                        && r.by_year_day.is_empty()
                        && r.by_month_day.is_empty()
                        && r.by_week_day.is_empty()
                    {
                        continue;
                    }
                }
                ICalendarFrequency::Monthly
                    if next.day() != orig.day()
                        && r.by_week_day.is_empty()
                        && r.by_month_day.is_empty() =>
                {
                    continue;
                }
                _ => {}
            }
            return Some((attempt, next));
        }
    }
}

impl<'r> Iterator for RecurrenceIter<'r> {
    type Item = ZonedDateTime;

    fn next(&mut self) -> Option<ZonedDateTime> {
        match self.lead {
            Lead::Done => self.next_rule(),
            Lead::Held(next) => {
                self.lead = Lead::Done;
                Some(next)
            }
            Lead::Unchecked => {
                self.lead = Lead::Done;
                self.next_lead()
            }
        }
    }
}

impl<'r> RecurrenceIter<'r> {
    fn next_lead(&mut self) -> Option<ZonedDateTime> {
        if self.remaining == Some(0) {
            return None;
        }
        let start = self.rule.inner.start;
        match self.next_rule() {
            Some(first) if first == start || self.yields_start_after(first) => Some(first),
            Some(first) => {
                match self.remaining {
                    Some(0) => {}
                    remaining => {
                        self.remaining = remaining.map(|count| count - 1);
                        self.lead = Lead::Held(first);
                    }
                }
                Some(start)
            }
            None => Some(start),
        }
    }

    fn yields_start_after(&self, first: ZonedDateTime) -> bool {
        let start = self.rule.inner.start;
        let civil_start = self.rule.inner.civil_start;
        if first.naive_local() >= civil_start {
            return false;
        }
        let mut rest = self.clone();
        rest.remaining = None;
        rest.find(|next| *next == start || next.naive_local() >= civil_start) == Some(start)
    }

    fn skip_before(&mut self, date: ZonedDateTime) {
        let rule = &self.rule.inner;
        if rule.count.is_none()
            && let Some((attempt, _)) = self.cur
            && let Some(anchor) = rule
                .anchor_before(date.naive_local())
                .filter(|(skipped, _)| *skipped > attempt)
        {
            self.set.clear();
            self.cur = Some(anchor);
            self.lead = Lead::Done;
        }
    }

    fn next_rule(&mut self) -> Option<ZonedDateTime> {
        if self.remaining == Some(0) {
            return None;
        }
        while !self.is_done() {
            if let Some((zdt, in_gap)) = self.set.pop(self.rule) {
                let instant = zdt.to_timestamp();
                if in_gap {
                    self.gap_instants.push(instant);
                } else if self.gap_instants.binary_search(&instant).is_ok() {
                    continue;
                } else if self.gap_instants.last().is_some_and(|last| *last < instant) {
                    self.gap_instants.clear();
                }
                self.budget = MAX_ITER_LOOP;
                self.unproductive += std::mem::take(&mut self.period_work);
                self.remaining = self.remaining.map(|count| count - 1);
                return Some(zdt);
            }
            let discarded = self.set.take_spent();
            self.work = self.work.saturating_sub(discarded);
            self.unproductive = self.unproductive.saturating_sub(discarded);
            let Some(budget) = self.budget.checked_sub(1).filter(|_| self.unproductive > 0) else {
                self.exhausted = true;
                return None;
            };
            self.budget = budget;
            self.expand();
            let spent = self.set.take_spent() + 1;
            self.work = self.work.saturating_sub(spent);
            self.period_work = spent.min(self.unproductive);
            self.unproductive -= self.period_work;
            if self.set.overflowed || self.work == 0 {
                self.set.clear();
                self.cur = None;
                self.exhausted = true;
                return None;
            }
            self.cur = self.increment();
        }
        None
    }
}

impl<'r> std::iter::FusedIterator for RecurrenceIter<'r> {}

#[derive(Debug)]
pub(crate) struct RecurrenceDates<'r> {
    instances: RecurrenceIter<'r>,
    next: Option<ZonedDateTime>,
}

impl RecurrenceDates<'_> {
    pub(crate) fn contains_next(&mut self, date: ZonedDateTime) -> bool {
        if self.next.is_none_or(|next| next < date) {
            if self.instances.is_exhausted() {
                return false;
            }
            self.instances.skip_before(date);
            self.next = self.instances.find(|next| *next >= date);
        }
        self.next == Some(date)
    }
}
