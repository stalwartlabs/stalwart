/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

use calcard::{
    datecalc::RRule,
    icalendar::{ICalendarComponent, ICalendarProperty, ICalendarRecurrenceRule},
};
use jiff::{Timestamp, civil::Date};
use std::iter::once;

use super::{
    IndexedInstance, RecurrenceId,
    carrier::{Carrier, RenderedPattern},
    series::{MAX_INSTANCE_SCAN, MAX_RECURRENCE_RULES, Series, Span, recurrence_rules},
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EventOccurrence {
    pub instance: RecurrenceId,
    pub original: Timestamp,
    pub start: Timestamp,
    pub end: Timestamp,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EventOccurrences {
    pub first: Option<EventOccurrence>,
    pub last: Option<EventOccurrence>,
    pub modified: Vec<EventOccurrence>,
    pub deleted: Vec<RecurrenceId>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OccurrenceBounds {
    First,
    FirstAndLast,
}

impl Series<'_> {
    pub fn occurrences(&self, bounds: OccurrenceBounds) -> Option<EventOccurrences> {
        let master = self
            .master
            .and_then(|index| self.component(index))
            .filter(|component| component.is_recurrent())?;
        let span = self.span(master)?;
        match self.rendered_pattern()? {
            RenderedPattern::Carrier(carrier) => self.carrier_occurrences(&carrier, &span, bounds),
            RenderedPattern::Rule(rule) => self.rule_occurrences(
                master,
                &span,
                bounds,
                master
                    .property(&ICalendarProperty::Rdate)
                    .is_some()
                    .then_some(rule),
            ),
        }
    }

    pub fn instance_at(&self, index: usize) -> IndexedInstance {
        match self.rendered_pattern() {
            Some(RenderedPattern::Carrier(carrier)) => match index
                .checked_sub(1)
                .and_then(|position| carrier.days().nth(position))
            {
                Some(day) => match carrier.slot(day) {
                    Some(slot) if !slot.excluded => {
                        IndexedInstance::Instance(RecurrenceId(slot.instance))
                    }
                    _ => IndexedInstance::Deleted,
                },
                None => IndexedInstance::OutOfRange,
            },
            Some(RenderedPattern::Rule(_)) => match self.nth_rule_instance(index) {
                Some(id) if self.excluded(id) => IndexedInstance::Deleted,
                Some(id) => IndexedInstance::Instance(id),
                None => IndexedInstance::OutOfRange,
            },
            None => IndexedInstance::NotRecurring,
        }
    }

    pub fn original_instant(&self, instance: RecurrenceId) -> Timestamp {
        match self.rendered_pattern() {
            Some(RenderedPattern::Carrier(carrier)) => carrier
                .slots()
                .binary_search_by_key(&instance.0, |slot| slot.instance)
                .ok()
                .and_then(|position| carrier.slots().get(position))
                .and_then(|slot| self.pattern_instant(&carrier, slot.day))
                .unwrap_or(instance.0),
            _ => instance.0,
        }
    }

    fn pattern_instant(&self, carrier: &Carrier, day: Date) -> Option<Timestamp> {
        Some(
            self.tz
                .from_local(day.to_datetime(carrier.time()))?
                .to_timestamp(),
        )
    }

    fn carrier_occurrences(
        &self,
        carrier: &Carrier,
        span: &Span,
        bounds: OccurrenceBounds,
    ) -> Option<EventOccurrences> {
        let deleted: Vec<RecurrenceId> = carrier
            .deleted_days()
            .map(|day| self.pattern_instant(carrier, day).map(RecurrenceId))
            .collect::<Option<_>>()?;
        let mut overrides: Vec<(RecurrenceId, usize)> = self
            .overrides()
            .map(|(index, _, instance)| (instance, index))
            .collect();
        overrides.sort_unstable();
        let mut modified = Vec::new();
        let mut first = None;
        let mut last = None;
        for slot in carrier.slots().iter().filter(|slot| !slot.excluded) {
            let instance = RecurrenceId(slot.instance);
            let original = self.pattern_instant(carrier, slot.day)?;
            let (start, end, overridden) = match overrides
                .binary_search_by_key(&instance, |(instance, _)| *instance)
                .ok()
                .and_then(|position| overrides.get(position))
                .and_then(|(_, index)| self.component(*index))
                .and_then(|component| self.span(component))
            {
                Some(span) => (span.start, span.end, true),
                None => {
                    let start = self.at(slot.instance);
                    let end = start.checked_add(span.duration())?;
                    (start, end, false)
                }
            };
            let occurrence = EventOccurrence {
                instance,
                original,
                start: start.to_timestamp(),
                end: end.to_timestamp(),
            };
            if overridden || slot.moved {
                modified.push(occurrence);
            }
            first.get_or_insert(occurrence);
            last = Some(occurrence);
        }
        Some(EventOccurrences {
            first,
            last: last.filter(|_| bounds == OccurrenceBounds::FirstAndLast),
            modified,
            deleted,
        })
    }

    fn rule_occurrences(
        &self,
        master: &ICalendarComponent,
        span: &Span,
        bounds: OccurrenceBounds,
        hidden: Option<&ICalendarRecurrenceRule>,
    ) -> Option<EventOccurrences> {
        let mut deleted: Vec<RecurrenceId> = self
            .exdates()
            .map(|zoned| RecurrenceId(zoned.to_timestamp()))
            .collect();
        deleted.sort_unstable();
        deleted.dedup();
        let mut shown = Vec::new();
        if let Some(rule) = hidden {
            shown = self.overrides().map(|(_, _, instance)| instance).collect();
            shown.sort_unstable();
            self.retain_rule_instances(rule, &mut shown);
            self.retain_rule_instances(rule, &mut deleted);
        }
        let mut modified: Vec<EventOccurrence> = self
            .overrides()
            .filter(|(_, _, instance)| deleted.binary_search(instance).is_err())
            .filter(|(_, _, instance)| hidden.is_none() || shown.binary_search(instance).is_ok())
            .filter_map(|(_, component, instance)| {
                let span = self.span(component)?;
                Some(EventOccurrence {
                    instance,
                    original: instance.0,
                    start: span.start.to_timestamp(),
                    end: span.end.to_timestamp(),
                })
            })
            .collect();
        modified.sort_by_key(|occurrence| occurrence.instance);
        modified.dedup_by_key(|occurrence| occurrence.instance);

        let mut range = None;
        let mut members = once(span.start.to_timestamp()).chain(
            self.dates(master, &ICalendarProperty::Rdate)
                .take_while(|_| hidden.is_none())
                .map(|zoned| zoned.to_timestamp()),
        );
        for instant in members.by_ref().take(MAX_INSTANCE_SCAN) {
            if deleted.binary_search(&RecurrenceId(instant)).is_err() {
                widen(&mut range, instant);
            }
        }
        let mut open = members.next().is_some();
        let mut rules = recurrence_rules(master);
        for value in rules.by_ref().take(MAX_RECURRENCE_RULES) {
            let Ok(rule) = RRule::from_ical(value, span.start, span.all_day) else {
                open = true;
                continue;
            };
            let walk_all = bounds == OccurrenceBounds::FirstAndLast
                && (value.count.is_some() || value.until.is_some());
            let mut instants = rule.iter().map(|instance| instance.to_timestamp());
            for instant in instants.by_ref().take(MAX_INSTANCE_SCAN) {
                if deleted.binary_search(&RecurrenceId(instant)).is_err() {
                    widen(&mut range, instant);
                    if !walk_all {
                        break;
                    }
                }
            }
            open |= !walk_all || instants.next().is_some();
        }
        open |= rules.next().is_some();

        let occurrence = |instant: Timestamp| {
            let instance = RecurrenceId(instant);
            if let Ok(index) =
                modified.binary_search_by_key(&instance, |occurrence| occurrence.instance)
            {
                return modified.get(index).copied();
            }
            let end = self.at(instant).checked_add(span.duration())?;
            Some(EventOccurrence {
                instance,
                original: instant,
                start: instant,
                end: end.to_timestamp(),
            })
        };
        let first = range.and_then(|(first, _)| occurrence(first));
        let last = range
            .filter(|_| bounds == OccurrenceBounds::FirstAndLast && !open)
            .and_then(|(_, last)| occurrence(last));
        Some(EventOccurrences {
            first,
            last,
            modified,
            deleted,
        })
    }
}

fn widen(range: &mut Option<(Timestamp, Timestamp)>, instant: Timestamp) {
    *range = Some(match *range {
        Some((first, last)) => (first.min(instant), last.max(instant)),
        None => (instant, instant),
    });
}
