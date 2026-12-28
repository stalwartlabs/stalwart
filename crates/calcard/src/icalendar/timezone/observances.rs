/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{
    common::{PartialDateTime, timezone::NaiveTimestamp},
    icalendar::{
        ICalendarComponent, ICalendarComponentType, ICalendarEntry, ICalendarProperty,
        ICalendarRecurrenceRule, ICalendarWeekday,
    },
};
use jiff::{
    Timestamp,
    civil::{self, Date, Weekday},
    tz::{Offset, TimeZone},
};

pub(super) const TZ_RULE_ACTIVE_SECONDS: i64 = 366 * 86400;
const MAX_OBSERVANCES: usize = 4096;

#[derive(PartialEq, Eq)]
pub(super) struct TzRuleKey {
    pub(super) month: u8,
    pub(super) ordwk: i16,
    pub(super) weekday: ICalendarWeekday,
    hour: u8,
    minute: u8,
    second: u8,
    pub(super) from_offset: i32,
    pub(super) to_offset: i32,
}

pub(super) struct TzObservance {
    pub(super) at: i64,
    pub(super) from_offset: i32,
    pub(super) to_offset: i32,
    pub(super) is_dst: bool,
    pub(super) name: Option<String>,
    pub(super) rrule: Option<ICalendarRecurrenceRule>,
}

pub(super) struct Observances(pub(super) Vec<TzObservance>);

impl TzObservance {
    fn onset(&self) -> civil::DateTime {
        naive_utc(self.at.saturating_add(self.from_offset as i64))
    }

    pub(super) fn rule_key(&self) -> Option<(i32, TzRuleKey)> {
        let onset = self.onset();
        let day = u32::from(onset.day().unsigned_abs());
        let ordwk = if day.saturating_add(7)
            > days_in_month(
                i32::from(onset.year()),
                u32::from(onset.month().unsigned_abs()),
            ) {
            -1
        } else {
            ((day - 1) / 7 + 1) as i16
        };

        Some((
            i32::from(onset.year()),
            TzRuleKey {
                month: u8::try_from(onset.month()).ok()?,
                ordwk,
                weekday: onset.weekday().into(),
                hour: u8::try_from(onset.hour()).ok()?,
                minute: u8::try_from(onset.minute()).ok()?,
                second: u8::try_from(onset.second()).ok()?,
                from_offset: self.from_offset,
                to_offset: self.to_offset,
            },
        ))
    }

    pub(super) fn into_component(self) -> ICalendarComponent {
        let mut component = ICalendarComponent::new(if self.is_dst {
            ICalendarComponentType::Daylight
        } else {
            ICalendarComponentType::Standard
        });

        component
            .entries
            .push(ICalendarEntry::new(ICalendarProperty::Dtstart).with_value(
                PartialDateTime::from_naive_timestamp(self.onset().naive_timestamp()),
            ));
        component.entries.push(
            ICalendarEntry::new(ICalendarProperty::Tzoffsetfrom)
                .with_value(PartialDateTime::from_offset_seconds(self.from_offset)),
        );
        component.entries.push(
            ICalendarEntry::new(ICalendarProperty::Tzoffsetto)
                .with_value(PartialDateTime::from_offset_seconds(self.to_offset)),
        );
        if let Some(name) = self.name {
            component
                .entries
                .push(ICalendarEntry::new(ICalendarProperty::Tzname).with_value(name));
        }
        if let Some(rrule) = self.rrule {
            component
                .entries
                .push(ICalendarEntry::new(ICalendarProperty::Rrule).with_value(rrule));
        }

        component
    }
}

impl Observances {
    pub(super) fn between(tz: &TimeZone, from: i64, to: i64) -> Self {
        let Ok(start) = Timestamp::from_second(from) else {
            return Self(Vec::new());
        };
        let initial = tz.to_offset_info(start);
        let mut observances = Vec::with_capacity(estimated_observances(from, to));
        observances.push(TzObservance {
            at: from,
            from_offset: round_to_minute(initial.offset().seconds()),
            to_offset: round_to_minute(initial.offset().seconds()),
            is_dst: initial.dst().is_dst(),
            name: abbreviation(initial.abbreviation()),
            rrule: None,
        });

        let mut previous = initial.offset();
        for transition in tz.following(start) {
            let at = transition.timestamp().as_second();
            if at >= to || observances.len() >= MAX_OBSERVANCES {
                break;
            }
            observances.push(TzObservance {
                at,
                from_offset: round_to_minute(previous.seconds()),
                to_offset: round_to_minute(transition.offset().seconds()),
                is_dst: transition.dst().is_dst(),
                name: abbreviation(transition.abbreviation()),
                rrule: None,
            });
            previous = transition.offset();
        }

        let mut observances = Self(observances);
        observances.label();
        observances.collapse(to);
        observances
    }

    pub(super) fn fixed(offset: Offset, at: i64) -> Self {
        let offset = round_to_minute(offset.seconds());
        Self(vec![TzObservance {
            at,
            from_offset: offset,
            to_offset: offset,
            is_dst: false,
            name: None,
            rrule: None,
        }])
    }

    fn label(&mut self) {
        let mut daylight_offset = None;
        let mut standard_offset = None;

        for observance in &self.0 {
            let slot = if observance.is_dst {
                &mut daylight_offset
            } else {
                &mut standard_offset
            };
            *slot = Some(slot.map_or(observance.to_offset, |offset: i32| {
                offset.max(observance.to_offset)
            }));
        }

        if let (Some(daylight_offset), Some(standard_offset)) = (daylight_offset, standard_offset)
            && daylight_offset < standard_offset
        {
            for observance in &mut self.0 {
                observance.is_dst = !observance.is_dst;
            }
        }
    }
}

fn abbreviation(name: &str) -> Option<String> {
    (!name.is_empty()
        && !name.starts_with(['+', '-'])
        && name.bytes().all(|b| b.is_ascii_alphabetic()))
    .then(|| name.to_string())
}

fn estimated_observances(from: i64, to: i64) -> usize {
    let years = to.saturating_sub(from) / TZ_RULE_ACTIVE_SECONDS;

    (years.clamp(0, 1024) as usize) * 2 + 2
}

pub(super) fn round_to_minute(offset: i32) -> i32 {
    let minutes = (offset.unsigned_abs() + 30) / 60 * 60;

    if offset < 0 {
        -(minutes as i32)
    } else {
        minutes as i32
    }
}

impl PartialDateTime {
    fn from_offset_seconds(offset: i32) -> Self {
        let seconds = offset.unsigned_abs();

        Self {
            tz_hour: u8::try_from(seconds / 3600).ok(),
            tz_minute: u8::try_from((seconds % 3600) / 60).ok(),
            tz_minus: offset < 0,
            ..Default::default()
        }
    }
}

fn naive_utc(timestamp: i64) -> civil::DateTime {
    civil::DateTime::from_naive_timestamp(timestamp).unwrap_or(if timestamp < 0 {
        civil::DateTime::MIN
    } else {
        civil::DateTime::MAX
    })
}

pub(super) fn year_of(timestamp: i64) -> i32 {
    i32::from(naive_utc(timestamp).year())
}

pub(super) fn start_of_year(year: i32) -> i64 {
    i16::try_from(year)
        .ok()
        .and_then(|year| civil::DateTime::new(year, 1, 1, 0, 0, 0, 0).ok())
        .map_or(0, |date_time| date_time.naive_timestamp())
}

pub(super) fn days_in_month(year: i32, month: u32) -> u32 {
    i16::try_from(year)
        .ok()
        .zip(i8::try_from(month).ok())
        .and_then(|(year, month)| Date::new(year, month, 1).ok())
        .map_or(31, |date| u32::from(date.days_in_month().unsigned_abs()))
}

impl From<Weekday> for ICalendarWeekday {
    fn from(weekday: Weekday) -> Self {
        match weekday {
            Weekday::Monday => ICalendarWeekday::Monday,
            Weekday::Tuesday => ICalendarWeekday::Tuesday,
            Weekday::Wednesday => ICalendarWeekday::Wednesday,
            Weekday::Thursday => ICalendarWeekday::Thursday,
            Weekday::Friday => ICalendarWeekday::Friday,
            Weekday::Saturday => ICalendarWeekday::Saturday,
            Weekday::Sunday => ICalendarWeekday::Sunday,
        }
    }
}
