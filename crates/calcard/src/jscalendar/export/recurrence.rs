/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{
    common::{
        IanaParse, PartialDateTime,
        export::OutputBudget,
        timezone::{NaiveTimestamp, Tz},
    },
    icalendar::{
        ICalendarComponent, ICalendarDay, ICalendarEntry, ICalendarMonth, ICalendarProperty,
        ICalendarRecurrenceRule,
    },
    jscalendar::{
        JSCalendarDateTime, JSCalendarId, JSCalendarProperty, JSCalendarValue,
        export::ConvertedComponent, ext::JSCalendarObjectExt,
    },
};
use jmap_tools::{Key, Map, Value};

trait RuleParts {
    fn into_numbers<T: TryFrom<i64>>(self) -> Vec<T>;
}

impl<I: JSCalendarId, B: JSCalendarId> RuleParts
    for Vec<Value<'_, JSCalendarProperty<I>, JSCalendarValue<I, B>>>
{
    fn into_numbers<T: TryFrom<i64>>(self) -> Vec<T> {
        self.into_iter()
            .filter_map(|part| part.as_i64().and_then(|number| T::try_from(number).ok()))
            .collect()
    }
}

impl JSCalendarDateTime {
    fn to_until(self, tz: Tz, is_date: bool) -> Option<PartialDateTime> {
        self.to_naive_date_time()
            .and_then(|dt| tz.resolve_local_datetime(dt))
            .map(|dt| {
                if is_date {
                    PartialDateTime::from_date_timestamp(dt.naive_timestamp())
                } else if dt.timezone().is_floating() {
                    PartialDateTime::from_naive_timestamp(dt.naive_timestamp())
                } else {
                    PartialDateTime::from_utc_timestamp(dt.utc_local().naive_timestamp())
                }
            })
    }
}

impl ICalendarDay {
    fn from_jscalendar<I: JSCalendarId, B: JSCalendarId>(
        day: Value<'_, JSCalendarProperty<I>, JSCalendarValue<I, B>>,
    ) -> Option<Self> {
        let mut weekday = None;
        let mut ordwk = None;

        for (key, value) in day.into_expanded_object() {
            match (key, value) {
                (
                    Key::Property(JSCalendarProperty::Day),
                    Value::Element(JSCalendarValue::Weekday(value)),
                ) => {
                    weekday = Some(value);
                }
                (Key::Property(JSCalendarProperty::NthOfPeriod), Value::Number(value)) => {
                    ordwk = value.as_i64().and_then(|nth| i16::try_from(nth).ok());
                }
                _ => {}
            }
        }

        weekday.map(|weekday| ICalendarDay { weekday, ordwk })
    }

    fn is_valid_nth<I: JSCalendarId, B: JSCalendarId>(
        day: &Value<'_, JSCalendarProperty<I>, JSCalendarValue<I, B>>,
    ) -> bool {
        !matches!(
            day.as_object()
                .and_then(|day| day.lookup(&Key::Property(JSCalendarProperty::NthOfPeriod))),
            Some(Value::Number(nth)) if nth
                .as_i64()
                .is_none_or(|nth| i16::try_from(nth).is_err())
        )
    }
}

impl ICalendarComponent {
    pub(super) fn import_recurrence_rule<I: JSCalendarId, B: JSCalendarId>(
        &mut self,
        members: Map<'_, JSCalendarProperty<I>, JSCalendarValue<I, B>>,
        tz: Tz,
        is_date: bool,
        conversions: &mut Option<ConvertedComponent<'_, I, B>>,
        output: &mut OutputBudget,
    ) {
        let Some(Value::Element(JSCalendarValue::Frequency(freq))) =
            members.lookup(&Key::Property(JSCalendarProperty::Frequency))
        else {
            self.insert_jsprop(
                output,
                &[JSCalendarProperty::RecurrenceRule::<I>.to_string().as_ref()],
                Value::Object(members),
            );
            return;
        };
        let mut rrule = ICalendarRecurrenceRule {
            freq: *freq,
            ..Default::default()
        };

        for (key, value) in members.into_vec() {
            let Key::Property(key) = key else {
                self.insert_jsprop(
                    output,
                    &[
                        JSCalendarProperty::RecurrenceRule::<I>.to_string().as_ref(),
                        key.to_string().as_ref(),
                    ],
                    value,
                );
                continue;
            };
            match (key, value) {
                (JSCalendarProperty::Until, Value::Element(JSCalendarValue::DateTime(value))) => {
                    rrule.until = value.to_until(tz, is_date);
                }
                (JSCalendarProperty::Count, Value::Number(value))
                    if value
                        .as_u64()
                        .is_some_and(|count| count >= 1 && u32::try_from(count).is_ok()) =>
                {
                    rrule.count = value.as_u64().and_then(|count| u32::try_from(count).ok());
                }
                (JSCalendarProperty::Interval, Value::Number(value))
                    if value.as_u64().is_some_and(|interval| {
                        interval >= 1 && u16::try_from(interval).is_ok()
                    }) =>
                {
                    rrule.interval = value
                        .as_u64()
                        .and_then(|interval| u16::try_from(interval).ok());
                }
                (JSCalendarProperty::BySecond, Value::Array(value)) => {
                    rrule.bysecond = value.into_numbers();
                }
                (JSCalendarProperty::ByMinute, Value::Array(value)) => {
                    rrule.byminute = value.into_numbers();
                }
                (JSCalendarProperty::ByHour, Value::Array(value)) => {
                    rrule.byhour = value.into_numbers();
                }
                (JSCalendarProperty::ByDay, Value::Array(value))
                    if value.iter().all(ICalendarDay::is_valid_nth) =>
                {
                    rrule
                        .byday
                        .extend(value.into_iter().filter_map(ICalendarDay::from_jscalendar));
                }
                (JSCalendarProperty::ByMonthDay, Value::Array(value)) => {
                    rrule.bymonthday = value.into_numbers();
                }
                (JSCalendarProperty::ByYearDay, Value::Array(value)) => {
                    rrule.byyearday = value.into_numbers();
                }
                (JSCalendarProperty::ByWeekNo, Value::Array(value)) => {
                    rrule.byweekno = value.into_numbers();
                }
                (JSCalendarProperty::ByMonth, Value::Array(value)) => {
                    rrule.bymonth = value
                        .into_iter()
                        .filter_map(|month| {
                            month
                                .as_str()
                                .and_then(|month| ICalendarMonth::parse(month.as_bytes()))
                        })
                        .collect();
                }
                (JSCalendarProperty::BySetPosition, Value::Array(value)) => {
                    rrule.bysetpos = value.into_numbers();
                }
                (
                    JSCalendarProperty::FirstDayOfWeek,
                    Value::Element(JSCalendarValue::Weekday(value)),
                ) => {
                    rrule.wkst = Some(value);
                }
                (
                    JSCalendarProperty::Rscale,
                    Value::Element(JSCalendarValue::CalendarScale(value)),
                ) => {
                    rrule.rscale = Some(value);
                }
                (JSCalendarProperty::Skip, Value::Element(JSCalendarValue::Skip(value))) => {
                    rrule.skip = Some(value);
                }
                (
                    JSCalendarProperty::Type
                    | JSCalendarProperty::ICalendar
                    | JSCalendarProperty::Frequency,
                    _,
                ) => {}
                (key, value) => {
                    self.insert_jsprop(
                        output,
                        &[
                            JSCalendarProperty::RecurrenceRule::<I>.to_string().as_ref(),
                            key.to_string().as_ref(),
                        ],
                        value,
                    );
                }
            }
        }

        self.push_converted(
            ICalendarEntry::new(ICalendarProperty::Rrule).with_value(rrule),
            &JSCalendarProperty::RecurrenceRule,
            conversions,
            output,
        );
    }
}
