/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

use super::{
    patch::timestamp,
    props::{
        COUNTER_PROPOSAL, ORIGINAL_END_NAME, ORIGINAL_START_NAME, PROPOSED_END, PROPOSED_START,
    },
    series::{Series, Span},
};
use crate::{
    convert::{ConvertError, model::PropBag},
    mapi::prop::OwnedPropValue,
};
use calcard::{
    common::timezone::Tz,
    icalendar::{
        ICalendar, ICalendarComponent, ICalendarMethod, ICalendarProperty, ICalendarValue,
    },
};
use jiff::{Timestamp, civil::Time, tz::Offset};

const SECONDS_PER_HOUR: i64 = 3_600;
const SECONDS_PER_DAY: i64 = 24 * SECONDS_PER_HOUR;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CounterProposal {
    pub start: Timestamp,
    pub end: Timestamp,
    pub original: Option<(Timestamp, Timestamp)>,
}

impl CounterProposal {
    pub(super) fn of(series: &Series<'_>, component: &ICalendarComponent) -> Option<Self> {
        if !is_counter(series.ical) {
            return None;
        }
        Self::spanning(series, component, &series.span(component)?)
    }

    pub(super) fn with_span(
        series: &Series<'_>,
        component: &ICalendarComponent,
        span: &Span,
    ) -> Option<Self> {
        if !is_counter(series.ical) {
            return None;
        }
        Self::spanning(series, component, span)
    }

    fn spanning(series: &Series<'_>, component: &ICalendarComponent, span: &Span) -> Option<Self> {
        let start = span.start.to_timestamp();
        let end = span.end.to_timestamp();
        if end <= start {
            return None;
        }
        let original = original_time(series, component, ORIGINAL_START_NAME)
            .zip(original_time(series, component, ORIGINAL_END_NAME))
            .filter(|(start, end)| start < end);
        Some(CounterProposal {
            start,
            end,
            original,
        })
    }
}

pub fn event_counter_proposal(ical: &ICalendar) -> Option<CounterProposal> {
    let series = Series::new(ical)?;
    CounterProposal::of(&series, series.component(series.main)?)
}

pub fn meeting_proposal(props: &PropBag) -> Result<Option<(Timestamp, Timestamp)>, ConvertError> {
    if !matches!(
        props.get_any(COUNTER_PROPOSAL.prop()),
        Some(OwnedPropValue::Bool(true))
    ) {
        return Ok(None);
    }
    match (
        props.get_any(PROPOSED_START.prop()),
        props.get_any(PROPOSED_END.prop()),
    ) {
        (Some(OwnedPropValue::Time(start)), Some(OwnedPropValue::Time(end))) if start < end => {
            Ok(Some((timestamp(*start), timestamp(*end))))
        }
        _ => Err(ConvertError::Unsupported),
    }
}

pub fn proposal_zone(start: Timestamp, end: Timestamp, account: Tz) -> Tz {
    if account.from_timestamp(start).naive_local().time() == Time::midnight() {
        return account;
    }
    let length = end.as_second() - start.as_second() + SECONDS_PER_HOUR;
    if length < SECONDS_PER_DAY || length % SECONDS_PER_DAY > 2 * SECONDS_PER_HOUR {
        return account;
    }
    let since_midnight = start.as_second().rem_euclid(SECONDS_PER_DAY);
    let offset = if since_midnight < SECONDS_PER_DAY / 2 {
        -since_midnight
    } else {
        SECONDS_PER_DAY - since_midnight
    };
    i32::try_from(offset)
        .ok()
        .and_then(|offset| Offset::from_seconds(offset).ok())
        .map_or(account, Tz::Fixed)
}

fn is_counter(ical: &ICalendar) -> bool {
    ical.components
        .first()
        .and_then(|root| root.property(&ICalendarProperty::Method))
        .and_then(|entry| entry.values.first())
        .is_some_and(|value| matches!(value, ICalendarValue::Method(ICalendarMethod::Counter)))
}

fn original_time(
    series: &Series<'_>,
    component: &ICalendarComponent,
    name: &str,
) -> Option<Timestamp> {
    component
        .entries
        .iter()
        .find(|entry| matches!(&entry.name, ICalendarProperty::Other(other) if other.eq_ignore_ascii_case(name)))
        .and_then(|entry| series.resolve_any(entry))
        .map(|zoned| zoned.to_timestamp())
}
