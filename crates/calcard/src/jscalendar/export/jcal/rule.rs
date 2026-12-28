/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::{JcalText, JcalValue};
use crate::{
    common::{IanaParse, PartialDateTime, parser::Integer},
    icalendar::{ICalendarMonth, ICalendarRecurrenceRule, ICalendarValueType, ValueType},
    jscalendar::{JSCalendarId, JSCalendarProperty, JSCalendarValue},
};
use jmap_tools::{Map, Value};
use smallvec::SmallVec;
use std::{borrow::Cow, slice};

pub(super) trait JcalRule {
    fn to_rule(&self) -> Option<ICalendarRecurrenceRule>;
    fn into_rule_text(self) -> String;
}

trait JcalRuleBytes {
    fn is_rule_value(&self) -> bool;
}

trait JcalRulePart: Sized {
    fn rule_text(&self) -> Option<&str>;
    fn rule_value<T: IanaParse>(&self) -> Option<T>;
    fn rule_integer<T: TryFrom<i64>>(&self) -> Option<T>;
    fn rule_month(&self) -> Option<ICalendarMonth>;
    fn rule_until(&self) -> Option<PartialDateTime>;
}

trait JcalRuleList<T> {
    fn append_parts<V>(&mut self, items: &[V], convert: impl Fn(&V) -> Option<T>) -> Option<()>;
}

impl<I: JSCalendarId, B: JSCalendarId> JcalRule
    for Map<'_, JSCalendarProperty<I>, JSCalendarValue<I, B>>
{
    fn to_rule(&self) -> Option<ICalendarRecurrenceRule> {
        let mut rule = ICalendarRecurrenceRule::default();
        let mut has_frequency = false;
        for (part, value) in self.iter() {
            let items = match value {
                Value::Array(items) => items.as_slice(),
                value => slice::from_ref(value),
            };
            let part = part.to_string();
            hashify::fnc_map_ignore_case!(part.as_bytes(),
                b"FREQ" => {
                    for item in items {
                        rule.freq = item.rule_value()?;
                        has_frequency = true;
                    }
                },
                b"UNTIL" => {
                    for item in items {
                        rule.until = Some(item.rule_until()?);
                    }
                },
                b"COUNT" => {
                    for item in items {
                        rule.count = Some(item.rule_integer().filter(|count| *count > 0)?);
                    }
                },
                b"INTERVAL" => {
                    for item in items {
                        rule.interval = Some(item.rule_integer().filter(|interval| *interval > 0)?);
                    }
                },
                b"BYSECOND" => {
                    rule.bysecond.append_parts(items, |item| item.rule_integer())?;
                },
                b"BYMINUTE" => {
                    rule.byminute.append_parts(items, |item| item.rule_integer())?;
                },
                b"BYHOUR" => {
                    rule.byhour.append_parts(items, |item| item.rule_integer())?;
                },
                b"BYDAY" => {
                    rule.byday.append_parts(items, |item| item.rule_value())?;
                },
                b"BYMONTHDAY" => {
                    rule.bymonthday.append_parts(items, |item| item.rule_integer())?;
                },
                b"BYYEARDAY" => {
                    rule.byyearday.append_parts(items, |item| item.rule_integer())?;
                },
                b"BYWEEKNO" => {
                    rule.byweekno.append_parts(items, |item| item.rule_integer())?;
                },
                b"BYMONTH" => {
                    rule.bymonth.append_parts(items, |item| item.rule_month())?;
                },
                b"BYSETPOS" => {
                    rule.bysetpos.append_parts(items, |item| item.rule_integer())?;
                },
                b"WKST" => {
                    for item in items {
                        rule.wkst = Some(item.rule_value()?);
                    }
                },
                b"RSCALE" => {
                    for item in items {
                        rule.rscale = Some(item.rule_value()?);
                    }
                },
                b"SKIP" => {
                    for item in items {
                        rule.skip = Some(item.rule_value()?);
                    }
                },
                _ => return None,
            );
        }
        has_frequency.then_some(rule)
    }

    fn into_rule_text(self) -> String {
        let mut rule = String::with_capacity(self.len() * "BYMONTHDAY=10;".len());
        for (part, value) in self.into_vec() {
            let part = part.to_string();
            if !part.bytes().all(|ch| ch.is_ascii_alphabetic()) {
                continue;
            }
            let is_until = part.eq_ignore_ascii_case("until");
            let start = rule.len();
            if start > 0 {
                rule.push(';');
            }
            rule.extend(part.chars().map(|ch| ch.to_ascii_uppercase()));

            let mut separator = '=';
            for value in value.into_items(&ValueType::Ical(ICalendarValueType::Recur)) {
                let value = match value.as_i64() {
                    Some(number) => Cow::Owned(number.to_string()),
                    None => value.into_string().unwrap_or_default(),
                };
                let value = if is_until {
                    value.to_basic_format(false)
                } else {
                    SmallVec::from(value.as_bytes())
                };
                if value.is_rule_value() {
                    rule.push(separator);
                    rule.extend(value.into_iter().map(char::from));
                    separator = ',';
                }
            }
            if separator == '=' {
                rule.truncate(start);
            }
        }
        rule
    }
}

impl JcalRuleBytes for [u8] {
    fn is_rule_value(&self) -> bool {
        !self.is_empty()
            && self
                .iter()
                .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, b'+' | b'-'))
    }
}

impl<I: JSCalendarId, B: JSCalendarId> JcalRulePart
    for Value<'_, JSCalendarProperty<I>, JSCalendarValue<I, B>>
{
    fn rule_text(&self) -> Option<&str> {
        match self {
            Value::Str(text) if text.as_bytes().is_rule_value() => Some(text),
            _ => None,
        }
    }

    fn rule_value<T: IanaParse>(&self) -> Option<T> {
        T::parse(self.rule_text()?.as_bytes())
    }

    fn rule_integer<T: TryFrom<i64>>(&self) -> Option<T> {
        let value = match self.as_i64() {
            Some(value) => value,
            None => self.rule_value::<Integer>()?.0,
        };
        T::try_from(value).ok()
    }

    fn rule_month(&self) -> Option<ICalendarMonth> {
        match self {
            Value::Number(_) => Some(ICalendarMonth::new(self.rule_integer()?, false)),
            value => value.rule_value(),
        }
    }

    fn rule_until(&self) -> Option<PartialDateTime> {
        match self {
            Value::Element(JSCalendarValue::DateTime(until)) => Some((*until).into()),
            Value::Str(text) => {
                let text = text.to_basic_format(false);
                match PartialDateTime::from_timestamp_bytes(&text, false) {
                    (until, true) if text.is_rule_value() => Some(until),
                    _ => None,
                }
            }
            _ => None,
        }
    }
}

impl<T> JcalRuleList<T> for Vec<T> {
    fn append_parts<V>(&mut self, items: &[V], convert: impl Fn(&V) -> Option<T>) -> Option<()> {
        self.reserve_exact(items.len());
        for item in items {
            self.push(convert(item)?);
        }
        Some(())
    }
}
