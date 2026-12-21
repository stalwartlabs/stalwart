/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

use calcard::{
    datecalc::RRule,
    icalendar::{
        ICalendarComponent, ICalendarFrequency, ICalendarProperty, ICalendarRecurrenceRule,
        ICalendarValue,
    },
};
use jiff::{
    Timestamp, ToSpan,
    civil::{Date, Time},
};

use super::{
    RecurrenceId,
    series::{MAX_INSTANCE_SCAN, MAX_RECURRENCE_RULES, Series, Span, recurrence_rules},
};
use crate::{
    convert::{
        BlobLimits,
        blob::{MAX_COUNT, MAX_DAILY_INTERVAL},
    },
    eas::commands::appdata::MAX_LIST_ITEMS,
};

const _: () = assert!(
    MAX_COUNT as usize <= MAX_LIST_ITEMS && MAX_COUNT <= BlobLimits::DEFAULT.max_exceptions as u32
);

pub(super) enum RenderedPattern<'c> {
    Rule(&'c ICalendarRecurrenceRule),
    Carrier(Carrier),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Carrier {
    interval: u16,
    time: Time,
    slots: Vec<CarrierSlot>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct CarrierSlot {
    pub day: Date,
    pub instance: Timestamp,
    pub excluded: bool,
    pub moved: bool,
}

impl Carrier {
    pub fn rule(&self) -> ICalendarRecurrenceRule {
        ICalendarRecurrenceRule {
            freq: ICalendarFrequency::Daily,
            interval: (self.interval > 1).then_some(self.interval),
            count: Some(self.count()),
            ..ICalendarRecurrenceRule::default()
        }
    }

    pub fn time(&self) -> Time {
        self.time
    }

    pub fn slot(&self, day: Date) -> Option<&CarrierSlot> {
        self.slots
            .binary_search_by_key(&day, |slot| slot.day)
            .ok()
            .and_then(|index| self.slots.get(index))
    }

    pub fn instance_on(&self, series: &Series<'_>, device: Timestamp) -> Option<RecurrenceId> {
        self.slot(series.local(device).date())
            .map(|slot| RecurrenceId(slot.instance))
    }

    pub fn slots(&self) -> &[CarrierSlot] {
        &self.slots
    }

    pub fn days(&self) -> impl Iterator<Item = Date> + '_ {
        let first = self.slots.first().map(|slot| slot.day);
        (0..self.count()).map_while(move |step| {
            first?
                .checked_add((i64::from(step) * i64::from(self.interval)).days())
                .ok()
        })
    }

    pub fn deleted_days(&self) -> impl Iterator<Item = Date> + '_ {
        self.days()
            .filter(|day| self.slot(*day).is_none_or(|slot| slot.excluded))
    }

    fn count(&self) -> u32 {
        match (self.slots.first(), self.slots.last()) {
            (Some(first), Some(last)) => first
                .day
                .until(last.day)
                .ok()
                .and_then(|span| u32::try_from(span.get_days()).ok())
                .map_or(1, |days| days / u32::from(self.interval) + 1),
            _ => 0,
        }
    }
}

impl<'c> Series<'c> {
    pub fn rendered_pattern(&self) -> Option<RenderedPattern<'c>> {
        let master = self.master.and_then(|index| self.component(index))?;
        if master.property(&ICalendarProperty::Rdate).is_some()
            && let Some(carrier) = self.carrier(master)
        {
            return Some(RenderedPattern::Carrier(carrier));
        }
        recurrence_rules(master).next().map(RenderedPattern::Rule)
    }

    pub fn carrier_instance(&self, device: Timestamp) -> Option<RecurrenceId> {
        match self.rendered_pattern()? {
            RenderedPattern::Carrier(carrier) => carrier.instance_on(self, device),
            RenderedPattern::Rule(_) => None,
        }
    }

    pub fn retain_rule_instances(
        &self,
        rule: &ICalendarRecurrenceRule,
        ids: &mut Vec<RecurrenceId>,
    ) {
        let Some((span, rule)) = self
            .master
            .and_then(|index| self.component(index))
            .and_then(|master| self.span(master))
            .and_then(|span| Some((span, RRule::from_ical(rule, span.start, span.all_day).ok()?)))
        else {
            ids.clear();
            return;
        };
        let Some(&RecurrenceId(last)) = ids.last() else {
            return;
        };
        debug_assert!(ids.is_sorted());
        let start = span.start.to_timestamp();
        let mut members = rule
            .iter()
            .take(MAX_INSTANCE_SCAN)
            .map(|instance| instance.to_timestamp())
            .take_while(|instant| *instant <= last)
            .peekable();
        ids.retain(|id| {
            while members.next_if(|instant| *instant < id.0).is_some() {}
            id.0 == start || members.next_if_eq(&id.0).is_some()
        });
    }

    fn carrier(&self, master: &ICalendarComponent) -> Option<Carrier> {
        let span = self.span(master)?;
        let rules: Vec<&ICalendarRecurrenceRule> = recurrence_rules(master)
            .take(MAX_RECURRENCE_RULES + 1)
            .collect();
        if rules.len() > MAX_RECURRENCE_RULES
            || rules
                .iter()
                .any(|rule| rule.count.is_none() && rule.until.is_none())
            || !self.plain_rdates(master, &span)
        {
            return None;
        }
        let start = span.start.to_timestamp();
        let mut members: Vec<Timestamp> = self
            .dates(master, &ICalendarProperty::Rdate)
            .take(MAX_INSTANCE_SCAN + 1)
            .map(|zoned| zoned.to_timestamp())
            .collect();
        if members.len() > MAX_INSTANCE_SCAN {
            return None;
        }
        members.push(start);
        for rule in rules {
            let rule = RRule::from_ical(rule, span.start, span.all_day).ok()?;
            let before = members.len();
            members.extend(
                rule.iter()
                    .take(MAX_INSTANCE_SCAN + 1)
                    .map(|instance| instance.to_timestamp()),
            );
            if members.len() - before > MAX_INSTANCE_SCAN {
                return None;
            }
        }
        members.sort_unstable();
        members.dedup();
        if members.len() < 2 || members.first() != Some(&start) {
            return None;
        }
        let mut excluded: Vec<Timestamp> =
            self.exdates().map(|zoned| zoned.to_timestamp()).collect();
        excluded.sort_unstable();
        let time = span.start.naive_local().time();
        let slots: Vec<CarrierSlot> = members
            .into_iter()
            .map(|instance| {
                let local = self.local(instance);
                CarrierSlot {
                    day: local.date(),
                    instance,
                    excluded: excluded.binary_search(&instance).is_ok(),
                    moved: local.time() != time,
                }
            })
            .collect();
        let mut interval = 0i64;
        for pair in slots.windows(2) {
            let [previous, next] = pair else {
                continue;
            };
            let gap = previous.day.until(next.day).ok()?.get_days();
            if gap <= 0 {
                return None;
            }
            interval = gcd(interval, i64::from(gap));
        }
        let carrier = Carrier {
            interval: u16::try_from(interval)
                .ok()
                .filter(|interval| *interval <= MAX_DAILY_INTERVAL)?,
            time,
            slots,
        };
        let live = carrier.slots.iter().filter(|slot| !slot.excluded).count();
        (live > 1 && carrier.count() <= MAX_COUNT).then_some(carrier)
    }

    fn plain_rdates(&self, master: &ICalendarComponent, span: &Span) -> bool {
        master
            .properties(&ICalendarProperty::Rdate)
            .flat_map(|entry| entry.values.iter())
            .all(|value| match value {
                ICalendarValue::PartialDateTime(value) => value.has_time() != span.all_day,
                _ => false,
            })
    }
}

fn gcd(a: i64, b: i64) -> i64 {
    if b == 0 { a } else { gcd(b, a % b) }
}

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../../../stalwart-tests/unit/exchange-proto/src/convert/ical/carrier/tests.rs"]
mod tests;
