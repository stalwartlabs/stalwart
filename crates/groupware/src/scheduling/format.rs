/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::scheduling::{ItipTimeKind, ItipValue};
use calcard::{
    common::timezone::Tz,
    icalendar::{ICalendarDay, ICalendarFrequency, ICalendarRecurrenceRule, ICalendarWeekday},
};
use common::i18n::{self, Locale, PluralForms};
use compact_str::ToCompactString;
use icu_calendar::{Date as IcuDate, Gregorian};
use icu_datetime::{
    DateTimeFormatter, fieldsets,
    input::{DateTime as IcuDateTime, Time as IcuTime},
};
use icu_locale_core::{Locale as IcuLocale, locale};
use icu_plurals::{PluralCategory, PluralRuleType, PluralRules, PluralRulesOptions};
use jiff::{
    Timestamp,
    civil::{Date, DateTime, ISOWeekDate, Weekday},
};
use std::{fmt::Write, iter};

const HOURS_PER_DAY: u8 = 24;
const MINUTES_PER_HOUR: u8 = 60;
const MONTHS: OrdinalRange = OrdinalRange(12);
const WEEKDAY_ORDINALS: OrdinalRange = OrdinalRange(53);
const MONTH_DAYS: OrdinalRange = OrdinalRange(31);
const YEAR_DAYS: OrdinalRange = OrdinalRange(366);
const WEEK_NUMBERS: OrdinalRange = OrdinalRange(53);
const SET_POSITIONS: OrdinalRange = OrdinalRange(366);
const WEEKDAYS: [ICalendarWeekday; 7] = [
    ICalendarWeekday::Sunday,
    ICalendarWeekday::Monday,
    ICalendarWeekday::Tuesday,
    ICalendarWeekday::Wednesday,
    ICalendarWeekday::Thursday,
    ICalendarWeekday::Friday,
    ICalendarWeekday::Saturday,
];
const WEEKDAY_SLOTS: u32 = WEEKDAY_ORDINALS.len() + 1;
const DAY_WORDS: usize = words_for(WEEKDAY_SLOTS * WEEKDAYS.len() as u32);
const MONTH_WORDS: usize = MONTHS.words();
const MONTH_DAY_WORDS: usize = MONTH_DAYS.words();
const YEAR_DAY_WORDS: usize = YEAR_DAYS.words();
const WEEK_NO_WORDS: usize = WEEK_NUMBERS.words();
const SET_POS_WORDS: usize = SET_POSITIONS.words();

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DateStyle {
    Short,
    Long,
}

pub struct TextFormatter {
    pub locale: &'static Locale,
    date_short: DateTimeFormatter<fieldsets::YMDT>,
    date_long: DateTimeFormatter<fieldsets::YMDT>,
    day_short: DateTimeFormatter<fieldsets::YMD>,
    day_long: DateTimeFormatter<fieldsets::YMD>,
    weekday_short: DateTimeFormatter<fieldsets::E>,
    weekday: DateTimeFormatter<fieldsets::E>,
    month: DateTimeFormatter<fieldsets::M>,
    cardinal: PluralRules,
    ordinal: PluralRules,
}

impl TextFormatter {
    pub fn new(language: &str) -> trc::Result<Self> {
        let locale = i18n::locale_or_default(language);
        let icu_locale = IcuLocale::try_from_str(locale.name).unwrap_or(locale!("en-US"));
        let failed = |detail: &'static str| {
            move |err: icu_datetime::DateTimeFormatterLoadError| {
                trc::EventType::Calendar(trc::CalendarEvent::ItipMessageError)
                    .into_err()
                    .caused_by(trc::location!())
                    .details(detail)
                    .ctx(trc::Key::Reason, err.to_compact_string())
            }
        };
        let plural_prefs = (&icu_locale).into();
        let datetime_prefs = (&icu_locale).into();
        let plural_rules = |options| {
            PluralRules::try_new(plural_prefs, options).map_err(|err| {
                trc::EventType::Calendar(trc::CalendarEvent::ItipMessageError)
                    .into_err()
                    .caused_by(trc::location!())
                    .details("Failed to load plural rules")
                    .ctx(trc::Key::Reason, err.to_compact_string())
            })
        };

        Ok(Self {
            locale,
            date_short: DateTimeFormatter::try_new(
                datetime_prefs,
                fieldsets::YMD::medium().with_time_hm(),
            )
            .map_err(failed("Failed to load short date formatter"))?,
            date_long: DateTimeFormatter::try_new(
                datetime_prefs,
                fieldsets::YMD::long().with_time_hm(),
            )
            .map_err(failed("Failed to load long date formatter"))?,
            day_short: DateTimeFormatter::try_new(datetime_prefs, fieldsets::YMD::medium())
                .map_err(failed("Failed to load short day formatter"))?,
            day_long: DateTimeFormatter::try_new(datetime_prefs, fieldsets::YMD::long())
                .map_err(failed("Failed to load long day formatter"))?,
            weekday_short: DateTimeFormatter::try_new(datetime_prefs, fieldsets::E::short())
                .map_err(failed("Failed to load short weekday formatter"))?,
            weekday: DateTimeFormatter::try_new(datetime_prefs, fieldsets::E::long())
                .map_err(failed("Failed to load weekday formatter"))?,
            month: DateTimeFormatter::try_new(datetime_prefs, fieldsets::M::long())
                .map_err(failed("Failed to load month formatter"))?,
            cardinal: plural_rules(PluralRulesOptions::default())?,
            ordinal: plural_rules(
                PluralRulesOptions::default().with_type(PluralRuleType::Ordinal),
            )?,
        })
    }

    pub fn field(&self, out: &mut String, value: &ItipValue, style: DateStyle) {
        match value {
            ItipValue::Text(text) => out.push_str(text),
            ItipValue::Time(time) => {
                let tz = Tz::from_id(time.tz_id).unwrap_or(Tz::UTC);
                let (weekday, date, day) = match style {
                    DateStyle::Short => (&self.weekday_short, &self.date_short, &self.day_short),
                    DateStyle::Long => (&self.weekday, &self.date_long, &self.day_long),
                };
                let local = tz
                    .from_timestamp(Timestamp::from_second(time.start).unwrap_or_default())
                    .naive_local();
                let Some(local) = icu_datetime(local) else {
                    return;
                };
                let local_date = local.date;
                let _ = write!(out, "{}, ", weekday.format(&local_date));
                match time.kind {
                    ItipTimeKind::DateTime => {
                        let _ = write!(out, "{}", date.format(&local));
                        tz.write_name(out, time.start);
                    }
                    ItipTimeKind::Date => {
                        let _ = write!(out, "{}", day.format(&local_date));
                    }
                }
            }
            ItipValue::Rrule(rrule) => self.recurrence(out, rrule),
            ItipValue::Participants(_) => {}
        }
    }

    pub fn count(&self, forms: &PluralForms, value: u64) -> String {
        let mut out = String::new();
        let form = self.cardinal.category_for(value).plural_form(forms);
        write_number(&mut out, form, "$n", value);
        out
    }

    pub fn field_to_string(&self, value: &ItipValue, style: DateStyle) -> String {
        let mut out = String::with_capacity(32);
        self.field(&mut out, value, style);
        out
    }

    pub fn recurrence(&self, out: &mut String, rule: &ICalendarRecurrenceRule) {
        let start = out.len();
        self.write_frequency(out, &rule.freq, rule.interval.unwrap_or(1));

        if !rule.byday.is_empty() {
            let mut days = BitSet::<DAY_WORDS>::default();
            for day in &rule.byday {
                let slot = match day.ordwk {
                    None | Some(0) => Some(0),
                    Some(ordwk) => WEEKDAY_ORDINALS.index(ordwk.into()).map(|index| index + 1),
                };
                if let Some(slot) = slot {
                    days.insert(slot * WEEKDAYS.len() + day.weekday as usize);
                }
            }
            let mut items = days.iter().filter_map(|bit| {
                let slot = bit / WEEKDAYS.len();
                Some(ICalendarDay {
                    ordwk: slot
                        .checked_sub(1)
                        .map(|index| WEEKDAY_ORDINALS.value(index) as i16),
                    weekday: *WEEKDAYS.get(bit % WEEKDAYS.len())?,
                })
            });
            self.write_clause(out, start, self.locale.calendar_rrule_on, |out| {
                self.write_list(out, days.len(), |out, _| {
                    if let Some(day) = items.next() {
                        self.write_day(out, &day);
                    }
                })
            });
        }

        if !rule.byhour.is_empty() || !rule.byminute.is_empty() {
            let hours = distinct_values(&rule.byhour, HOURS_PER_DAY);
            let minutes = distinct_values(&rule.byminute, MINUTES_PER_HOUR);
            let len = hours.count_ones() as usize * minutes.count_ones() as usize;
            let mut times = set_bits(hours)
                .flat_map(|hour| set_bits(minutes).map(move |minute| (hour, minute)));
            self.write_clause(out, start, self.locale.calendar_rrule_at, |out| {
                self.write_list(out, len, |out, _| {
                    if let Some((hour, minute)) = times.next() {
                        let _ = write!(out, "{hour:02}:{minute:02}");
                    }
                })
            });
        }

        if !rule.bymonthday.is_empty() {
            let month_days = OrdinalSet::<MONTH_DAY_WORDS>::new(
                rule.bymonthday.iter().map(|day| i32::from(*day)),
                MONTH_DAYS,
            );
            let mut items = month_days.iter();
            self.write_clause(out, start, self.locale.calendar_rrule_on_the, |out| {
                self.write_list(out, month_days.len(), |out, _| {
                    if let Some(day) = items.next() {
                        self.write_signed_ordinal(out, day);
                    }
                })
            });
        }

        if !rule.bymonth.is_empty() {
            let months = OrdinalSet::<MONTH_WORDS>::new(
                rule.bymonth.iter().map(|month| i32::from(month.month())),
                MONTHS,
            );
            let mut items = months.iter();
            self.write_clause(out, start, self.locale.calendar_rrule_in, |out| {
                self.write_list(out, months.len(), |out, _| {
                    if let Some(month) = items.next() {
                        self.write_month(out, month.unsigned_abs() as u8);
                    }
                })
            });
        }

        if !rule.byyearday.is_empty() {
            let year_days = OrdinalSet::<YEAR_DAY_WORDS>::new(
                rule.byyearday.iter().map(|day| i32::from(*day)),
                YEAR_DAYS,
            );
            let mut items = year_days.iter();
            self.write_clause(out, start, self.locale.calendar_rrule_on, |out| {
                self.write_list(out, year_days.len(), |out, _| {
                    if let Some(day) = items.next() {
                        self.write_counted(out, day, self.locale.calendar_rrule_year_day);
                    }
                })
            });
        }

        if !rule.byweekno.is_empty() {
            let week_numbers = OrdinalSet::<WEEK_NO_WORDS>::new(
                rule.byweekno.iter().map(|week| i32::from(*week)),
                WEEK_NUMBERS,
            );
            let mut items = week_numbers.iter();
            self.write_clause(out, start, self.locale.calendar_rrule_in, |out| {
                self.write_list(out, week_numbers.len(), |out, _| {
                    if let Some(week) = items.next() {
                        self.write_counted(out, week, self.locale.calendar_rrule_week_no);
                    }
                })
            });
        }

        if !rule.bysetpos.is_empty() {
            let set_positions =
                OrdinalSet::<SET_POS_WORDS>::new(rule.bysetpos.iter().copied(), SET_POSITIONS);
            let mut items = set_positions.iter();
            self.write_clause(out, start, self.locale.calendar_rrule_setpos, |out| {
                self.write_list(out, set_positions.len(), |out, _| {
                    if let Some(position) = items.next() {
                        self.write_signed_ordinal(out, position);
                    }
                })
            });
        }

        if let Some(count) = rule.count.as_ref() {
            if out.len() > start {
                out.push_str(", ");
            }
            let form = self
                .cardinal
                .category_for(*count)
                .plural_form(&self.locale.calendar_rrule_count);
            write_number(out, form, "$n", *count as u64);
        }
    }

    fn write_clause(
        &self,
        out: &mut String,
        start: usize,
        template: &str,
        write_items: impl FnOnce(&mut String),
    ) {
        let restore = out.len();
        if out.len() > start {
            out.push(' ');
        }

        let (before, after) = template.split_once("$list").unwrap_or((template, ""));
        out.push_str(before);
        let items_start = out.len();
        write_items(out);

        if out.len() == items_start {
            out.truncate(restore);
        } else {
            out.push_str(after);
        }
    }

    fn write_list(
        &self,
        out: &mut String,
        len: usize,
        mut write_item: impl FnMut(&mut String, usize),
    ) {
        match len {
            0 => {}
            1 => write_item(out, 0),
            _ => {
                let conjunction = self.locale.calendar_rrule_and;
                let (prefix, rest) = conjunction.split_once("$a").unwrap_or(("", conjunction));
                let (separator, suffix) = rest.split_once("$b").unwrap_or((rest, ""));

                out.push_str(prefix);
                for index in 0..len - 1 {
                    if index > 0 {
                        out.push_str(", ");
                    }
                    write_item(out, index);
                }
                out.push_str(separator);
                write_item(out, len - 1);
                out.push_str(suffix);
            }
        }
    }

    fn write_frequency(&self, out: &mut String, freq: &ICalendarFrequency, interval: u16) {
        let entry = match freq {
            ICalendarFrequency::Secondly => self.locale.calendar_rrule_secondly,
            ICalendarFrequency::Minutely => self.locale.calendar_rrule_minutely,
            ICalendarFrequency::Hourly => self.locale.calendar_rrule_hourly,
            ICalendarFrequency::Daily => self.locale.calendar_rrule_daily,
            ICalendarFrequency::Weekly => self.locale.calendar_rrule_weekly,
            ICalendarFrequency::Monthly => self.locale.calendar_rrule_monthly,
            ICalendarFrequency::Yearly => self.locale.calendar_rrule_yearly,
        };
        let form = self
            .cardinal
            .category_for(interval as u32)
            .plural_form(&entry);
        write_number(out, form, "$n", interval as u64);
    }

    fn write_ordinal(&self, out: &mut String, n: u32) {
        let form = self
            .ordinal
            .category_for(n)
            .plural_form(&self.locale.calendar_rrule_ordinal);
        write_number(out, form, "$n", n as u64);
    }

    fn write_signed_ordinal(&self, out: &mut String, value: i32) {
        if value < 0 {
            let (before, after) = self
                .locale
                .calendar_rrule_from_end
                .split_once("$ordinal")
                .unwrap_or((self.locale.calendar_rrule_from_end, ""));
            out.push_str(before);
            self.write_ordinal(out, value.unsigned_abs());
            out.push_str(after);
        } else {
            self.write_ordinal(out, value.unsigned_abs());
        }
    }

    fn write_counted(&self, out: &mut String, value: i32, template: &str) {
        let count = value.unsigned_abs() as u64;

        if value < 0 {
            let (before, after) = self
                .locale
                .calendar_rrule_from_end
                .split_once("$ordinal")
                .unwrap_or((self.locale.calendar_rrule_from_end, ""));
            out.push_str(before);
            write_number(out, template, "$n", count);
            out.push_str(after);
        } else {
            write_number(out, template, "$n", count);
        }
    }

    fn write_weekday(&self, out: &mut String, weekday: ICalendarWeekday) {
        let weekday = match weekday {
            ICalendarWeekday::Monday => Weekday::Monday,
            ICalendarWeekday::Tuesday => Weekday::Tuesday,
            ICalendarWeekday::Wednesday => Weekday::Wednesday,
            ICalendarWeekday::Thursday => Weekday::Thursday,
            ICalendarWeekday::Friday => Weekday::Friday,
            ICalendarWeekday::Saturday => Weekday::Saturday,
            ICalendarWeekday::Sunday => Weekday::Sunday,
        };

        if let Some(date) = ISOWeekDate::new(2024, 1, weekday)
            .ok()
            .and_then(|date| icu_date(date.date()))
        {
            let _ = write!(out, "{}", self.weekday.format(&date));
        }
    }

    fn write_month(&self, out: &mut String, month: u8) {
        if let Some(date) = Date::new(2024, month.clamp(1, 12) as i8, 1)
            .ok()
            .and_then(icu_date)
        {
            let _ = write!(out, "{}", self.month.format(&date));
        }
    }

    fn write_day(&self, out: &mut String, day: &ICalendarDay) {
        let Some(occurrence) = day.ordwk.filter(|occurrence| *occurrence != 0) else {
            self.write_weekday(out, day.weekday);
            return;
        };

        let (wrap_before, wrap_after) = if occurrence < 0 {
            let from_end = self.locale.calendar_rrule_from_end;
            from_end.split_once("$ordinal").unwrap_or((from_end, ""))
        } else {
            ("", "")
        };

        out.push_str(wrap_before);

        let mut rest = self.locale.calendar_rrule_nth_weekday;
        loop {
            let Some((at, placeholder)) = ["$ordinal", "$weekday"]
                .into_iter()
                .filter_map(|placeholder| rest.find(placeholder).map(|at| (at, placeholder)))
                .min()
            else {
                out.push_str(rest);
                break;
            };

            out.push_str(&rest[..at]);
            if placeholder == "$ordinal" {
                self.write_ordinal(out, occurrence.unsigned_abs() as u32);
            } else {
                self.write_weekday(out, day.weekday);
            }
            rest = &rest[at + placeholder.len()..];
        }

        out.push_str(wrap_after);
    }
}

trait ZoneName {
    fn write_name(&self, out: &mut String, at: i64);
}

trait PluralCategoryExt {
    fn plural_form(&self, forms: &PluralForms) -> &'static str;
}

impl PluralCategoryExt for PluralCategory {
    fn plural_form(&self, forms: &PluralForms) -> &'static str {
        match self {
            PluralCategory::Zero => forms.zero,
            PluralCategory::One => forms.one,
            PluralCategory::Two => forms.two,
            PluralCategory::Few => forms.few,
            PluralCategory::Many => forms.many,
            PluralCategory::Other => forms.other,
        }
    }
}

impl ZoneName for Tz {
    fn write_name(&self, out: &mut String, at: i64) {
        if self.is_floating() {
            return;
        }
        if self.is_utc() {
            out.push_str(" (UTC)");
            return;
        }
        out.push_str(" (");
        if let Some(name) = self.iana_name() {
            let city = name.rsplit_once('/').map_or(name, |(_, city)| city);
            out.extend(city.chars().map(|ch| if ch == '_' { ' ' } else { ch }));
            out.push_str(", ");
        }
        out.push_str("GMT");
        let offset = self.offset_at_unix(at);
        if offset != 0 {
            let minutes = offset.unsigned_abs() / 60;
            let _ = write!(
                out,
                "{}{}",
                if offset < 0 { '-' } else { '+' },
                minutes / 60
            );
            if !minutes.is_multiple_of(60) {
                let _ = write!(out, ":{:02}", minutes % 60);
            }
        }
        out.push(')');
    }
}

fn write_number(out: &mut String, template: &str, placeholder: &str, value: u64) {
    let mut rest = template;

    while let Some((before, after)) = rest.split_once(placeholder) {
        out.push_str(before);
        let _ = write!(out, "{value}");
        rest = after;
    }

    out.push_str(rest);
}

fn distinct_values(values: &[u8], end: u8) -> u64 {
    values
        .iter()
        .filter(|value| **value < end)
        .fold(0u64, |mask, value| mask | (1 << value))
        .max(1)
}

#[derive(Clone, Copy)]
struct BitSet<const WORDS: usize> {
    words: [u64; WORDS],
    len: usize,
}

impl<const WORDS: usize> Default for BitSet<WORDS> {
    fn default() -> Self {
        Self {
            words: [0; WORDS],
            len: 0,
        }
    }
}

impl<const WORDS: usize> BitSet<WORDS> {
    fn insert(&mut self, index: usize) {
        let bits = u64::BITS as usize;
        if let Some(word) = self.words.get_mut(index / bits) {
            let mask = 1 << (index % bits);
            if *word & mask == 0 {
                *word |= mask;
                self.len += 1;
            }
        }
    }

    fn len(&self) -> usize {
        self.len
    }

    fn iter(self) -> impl Iterator<Item = usize> {
        let mut words = self.words;
        let mut word_index = 0;
        iter::from_fn(move || {
            loop {
                let word = words.get_mut(word_index)?;
                if *word != 0 {
                    let bit = word.trailing_zeros() as usize;
                    *word &= *word - 1;
                    return Some(word_index * u64::BITS as usize + bit);
                }
                word_index += 1;
            }
        })
    }
}

#[derive(Clone, Copy)]
struct OrdinalRange(u32);

impl OrdinalRange {
    const fn len(self) -> u32 {
        2 * self.0
    }

    const fn words(self) -> usize {
        words_for(self.len())
    }

    fn index(self, value: i32) -> Option<usize> {
        let magnitude = value.unsigned_abs();
        if magnitude == 0 || magnitude > self.0 {
            return None;
        }
        let offset = if value < 0 { self.0 } else { 0 };
        usize::try_from(offset + magnitude - 1).ok()
    }

    fn value(self, index: usize) -> i32 {
        let index = index as i32;
        let max = self.0 as i32;
        if index < max {
            index + 1
        } else {
            max - index - 1
        }
    }
}

struct OrdinalSet<const WORDS: usize> {
    bits: BitSet<WORDS>,
    range: OrdinalRange,
}

impl<const WORDS: usize> OrdinalSet<WORDS> {
    fn new(values: impl Iterator<Item = i32>, range: OrdinalRange) -> Self {
        let mut bits = BitSet::default();
        for index in values.filter_map(|value| range.index(value)) {
            bits.insert(index);
        }
        Self { bits, range }
    }

    fn len(&self) -> usize {
        self.bits.len()
    }

    fn iter(&self) -> impl Iterator<Item = i32> {
        let range = self.range;
        self.bits.iter().map(move |index| range.value(index))
    }
}

const fn words_for(bits: u32) -> usize {
    bits.div_ceil(u64::BITS) as usize
}

fn set_bits(mask: u64) -> impl Iterator<Item = u8> {
    (0..u64::BITS as u8).filter(move |bit| mask & (1 << bit) != 0)
}

pub fn hyperlink(value: &str) -> Option<&str> {
    let (scheme, _) = value.split_once(':')?;

    hashify::set_ignore_case!(
        scheme.as_bytes(),
        "https",
        "http",
        "tel",
        "sip",
        "sips",
        "xmpp"
    )
    .then_some(value)
}

fn icu_date(date: Date) -> Option<IcuDate<Gregorian>> {
    IcuDate::try_new_gregorian(i32::from(date.year()), date.month() as u8, date.day() as u8).ok()
}

fn icu_datetime(datetime: DateTime) -> Option<IcuDateTime<Gregorian>> {
    Some(IcuDateTime {
        date: icu_date(datetime.date())?,
        time: IcuTime::try_new(
            datetime.hour() as u8,
            datetime.minute() as u8,
            datetime.second() as u8,
            datetime.subsec_nanosecond() as u32,
        )
        .ok()?,
    })
}

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../../stalwart-tests/unit/groupware/src/scheduling/format/tests.rs"]
mod tests;
