/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{
    common::{
        PartialDateTime,
        jsprop::text::PointerString,
        timezone::{Tz, ZonedDateTime},
    },
    icalendar::{
        ICalendarDay, ICalendarDuration, ICalendarPeriod, ICalendarProperty,
        ICalendarRecurrenceRule, ICalendarValue, timezone::TzResolver,
    },
    jscalendar::{
        JSCalendarDateTime, JSCalendarId, JSCalendarProperty, JSCalendarValue,
        import::{EntryState, ImportedMap, ImportedValue, RemainingValues, State},
    },
};
use jmap_tools::{Key, Map, Value};
use smallvec::SmallVec;
use std::iter;

const RULE_CAPACITY: usize = 4;

struct RuleObject<I: JSCalendarId, B: JSCalendarId>(ImportedMap<I, B>);

impl<I: JSCalendarId, B: JSCalendarId> RuleObject<I, B> {
    fn insert(&mut self, property: JSCalendarProperty<I>, value: Option<ImportedValue<I, B>>) {
        if let Some(value) = value {
            self.0.insert_unchecked(property, value);
        }
    }

    fn insert_element(
        &mut self,
        property: JSCalendarProperty<I>,
        element: Option<JSCalendarValue<I, B>>,
    ) {
        self.insert(property, element.map(Value::Element));
    }

    fn insert_list<T>(
        &mut self,
        property: JSCalendarProperty<I>,
        items: &[T],
        to_value: impl FnMut(&T) -> ImportedValue<I, B>,
    ) {
        self.insert(
            property,
            (!items.is_empty()).then(|| Value::Array(items.iter().map(to_value).collect())),
        );
    }

    fn insert_numbers<T: Copy + Into<i64>>(
        &mut self,
        property: JSCalendarProperty<I>,
        items: &[T],
    ) {
        self.insert_list(property, items, |&number| {
            Value::Number(Into::<i64>::into(number).into())
        });
    }
}

impl ICalendarDay {
    fn into_jscalendar<I: JSCalendarId, B: JSCalendarId>(self) -> ImportedValue<I, B> {
        let mut day = Map::from(Vec::with_capacity(1 + usize::from(self.ordwk.is_some())));
        day.insert_unchecked(
            JSCalendarProperty::Day,
            Value::Element(JSCalendarValue::Weekday(self.weekday)),
        );
        if let Some(week) = self.ordwk {
            day.insert_unchecked(
                JSCalendarProperty::NthOfPeriod,
                Value::Number(i64::from(week).into()),
            );
        }
        Value::Object(day)
    }
}

impl ICalendarRecurrenceRule {
    fn into_jscalendar<I: JSCalendarId, B: JSCalendarId>(self, tz: Tz) -> ImportedValue<I, B> {
        let mut rule = RuleObject(Map::from(Vec::with_capacity(RULE_CAPACITY)));

        rule.insert_element(
            JSCalendarProperty::Frequency,
            Some(JSCalendarValue::Frequency(self.freq)),
        );
        rule.insert_element(
            JSCalendarProperty::Until,
            self.until
                .as_ref()
                .and_then(|until| until.to_date_time_with_tz(tz))
                .map(|until| {
                    JSCalendarValue::DateTime(JSCalendarDateTime::local(until.with_timezone(tz)))
                }),
        );
        rule.insert(
            JSCalendarProperty::Count,
            self.count
                .map(|count| Value::Number(u64::from(count).into())),
        );
        rule.insert(
            JSCalendarProperty::Interval,
            self.interval
                .map(|interval| Value::Number(u64::from(interval).into())),
        );
        rule.insert_element(
            JSCalendarProperty::FirstDayOfWeek,
            self.wkst.map(JSCalendarValue::Weekday),
        );
        rule.insert_element(
            JSCalendarProperty::Rscale,
            self.rscale.map(JSCalendarValue::CalendarScale),
        );
        rule.insert_element(
            JSCalendarProperty::Skip,
            self.skip.map(JSCalendarValue::Skip),
        );
        rule.insert_numbers(JSCalendarProperty::BySecond, &self.bysecond);
        rule.insert_numbers(JSCalendarProperty::ByMinute, &self.byminute);
        rule.insert_numbers(JSCalendarProperty::ByHour, &self.byhour);
        rule.insert_list(JSCalendarProperty::ByDay, &self.byday, |day| {
            day.into_jscalendar()
        });
        rule.insert_numbers(JSCalendarProperty::ByMonthDay, &self.bymonthday);
        rule.insert_numbers(JSCalendarProperty::ByYearDay, &self.byyearday);
        rule.insert_numbers(JSCalendarProperty::ByWeekNo, &self.byweekno);
        rule.insert_list(JSCalendarProperty::ByMonth, &self.bymonth, |&month| {
            Value::Element(JSCalendarValue::Month(month))
        });
        rule.insert_numbers(JSCalendarProperty::BySetPosition, &self.bysetpos);

        Value::Object(rule.0)
    }
}

enum PeriodEnd {
    At(ZonedDateTime),
    After(ICalendarDuration),
}

impl PeriodEnd {
    fn into_duration(self, start: ZonedDateTime) -> ICalendarDuration {
        match self {
            PeriodEnd::At(end) => {
                ICalendarDuration::between(start, end.with_timezone(start.timezone()))
            }
            PeriodEnd::After(duration) => duration,
        }
    }
}

impl ICalendarPeriod {
    fn to_start_and_end(&self, tz: Tz) -> Option<(ZonedDateTime, PeriodEnd)> {
        Some(match self {
            ICalendarPeriod::Range { start, end } => (
                start.to_date_time_with_tz(tz)?,
                PeriodEnd::At(end.to_date_time_with_tz(tz)?),
            ),
            ICalendarPeriod::Duration { start, duration } => (
                start.to_date_time_with_tz(tz)?,
                PeriodEnd::After(duration.clone()),
            ),
        })
    }
}

impl JSCalendarDateTime {
    pub(super) fn override_pointer<I: JSCalendarId>(self) -> String {
        String::from_pointer([
            JSCalendarProperty::<I>::RecurrenceOverrides
                .to_string()
                .as_ref(),
            self.to_rfc3339().as_str(),
        ])
    }
}

impl<I: JSCalendarId, B: JSCalendarId> State<I, B> {
    pub(super) fn import_rule(&mut self, entry: &mut EntryState, rule: ICalendarRecurrenceRule) {
        self.convert(
            entry,
            JSCalendarProperty::RecurrenceRule,
            rule.into_jscalendar(self.tz_start.unwrap_or_default()),
        );
    }

    pub(super) fn import_periods(
        &mut self,
        entry: &mut EntryState,
        first: Box<ICalendarPeriod>,
        rest: RemainingValues,
        tz_resolver: &TzResolver<String>,
    ) {
        let tz = entry
            .resolve_tz(tz_resolver)
            .or(self.tz_start)
            .unwrap_or_default();
        let periods = iter::once(first.to_start_and_end(tz))
            .chain(rest.as_slice().iter().map(|value| match value {
                ICalendarValue::Period(period) => period.to_start_and_end(tz),
                _ => None,
            }))
            .collect::<Option<SmallVec<_, 1>>>();
        let Some(periods) = periods else {
            entry.keep_values(ICalendarValue::Period(first), rest);
            return;
        };

        self.has_dates = true;
        if let Some((start, _)) = periods.first() {
            self.adopt_time_zone(start.timezone());
        }
        let tz_start = self.tz_start.unwrap_or_default();

        for (position, (start, end)) in periods.into_iter().enumerate() {
            let start = start.with_timezone(tz_start);
            let recurrence_id = JSCalendarDateTime::local(start);

            self.upsert_member(
                JSCalendarProperty::RecurrenceOverrides,
                Key::Property(JSCalendarProperty::DateTime(recurrence_id)),
                Value::Object(Map::from(vec![(
                    Key::Property(JSCalendarProperty::Duration),
                    Value::Element(JSCalendarValue::Duration(end.into_duration(start))),
                )])),
            );

            if position == 0 {
                entry.set_map_name();
                entry.set_converted_to(|| recurrence_id.override_pointer::<I>());
            } else {
                self.add_period_conversion_prop(recurrence_id);
            }
        }
    }

    pub(super) fn import_recurrence_dates(
        &mut self,
        entry: &mut EntryState,
        first: PartialDateTime,
        rest: RemainingValues,
        tz_resolver: &TzResolver<String>,
    ) {
        let tz = entry.take_date_tz(&first, tz_resolver).or(self.tz_start);
        let Some(dt) = first.to_date_time_with_tz(tz.unwrap_or_default()) else {
            entry.keep_values(ICalendarValue::PartialDateTime(first), rest);
            return;
        };

        self.has_dates = true;
        if tz == self.tz_start {
            entry.remove_tz_id(tz);
        }
        self.adopt_time_zone(dt.timezone());

        let instance = Value::Object(Map::from(
            if matches!(entry.entry.name, ICalendarProperty::Exdate) {
                vec![(
                    Key::Property(JSCalendarProperty::Excluded),
                    Value::Bool(true),
                )]
            } else {
                vec![]
            },
        ));
        let tz_start = self.tz_start;
        let recurrence_id = JSCalendarDateTime::local_in(dt, tz_start);

        if entry.entry.name == ICalendarProperty::Rdate && !entry.entry.params.is_empty() {
            entry.set_map_name();
        }
        entry.set_converted_to(|| recurrence_id.override_pointer::<I>());
        self.upsert_members(
            JSCalendarProperty::RecurrenceOverrides,
            iter::once(recurrence_id)
                .chain(rest.filter_map(|value| {
                    value
                        .into_partial_date_time()
                        .and_then(|dt| dt.to_date_time_with_tz(tz.unwrap_or_default()))
                        .map(|dt| JSCalendarDateTime::local_in(dt, tz_start))
                }))
                .map(|recurrence_id| {
                    (
                        Key::Property(JSCalendarProperty::DateTime(recurrence_id)),
                        instance.clone(),
                    )
                }),
        );
    }
}
