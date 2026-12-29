/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::user::UserDataEntry;
use ahash::AHashMap;
use calcard::{
    common::{PartialDateTime, timezone::NaiveTimestamp},
    icalendar::{
        ICalendar, ICalendarComponent, ICalendarComponentType, ICalendarEntry, ICalendarParameter,
        ICalendarParameterName, ICalendarParameterValue, ICalendarProperty, ICalendarValue,
        ICalendarValueType, Uri,
    },
};

const SNOOZE_TIME: &str = "X-MOZ-SNOOZE-TIME";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ComparisonScope {
    AllData,
    SharedData,
    VisibleData,
    SchedulingData,
    SchedulingDataWithoutExclusions,
}

impl ComparisonScope {
    pub fn component_eq(self, a: &ICalendar, a_id: u32, b: &ICalendar, b_id: u32) -> bool {
        let [a, b] = [a, b].map(|ical| ScopedCalendar { ical, scope: self });
        a.component_eq(a_id, &b, b_id)
    }
}

pub trait ComparedCalendar {
    fn ical(&self) -> &ICalendar;

    fn entries<'x>(
        &self,
        comp_id: u32,
        component: &'x ICalendarComponent,
    ) -> Vec<&'x ICalendarEntry>;

    fn children(&self, comp_id: u32, component: &ICalendarComponent) -> Vec<u32>;

    fn entries_eq(&self, entries: &[&ICalendarEntry], other: &[&ICalendarEntry]) -> bool {
        entries.same_entries(other)
    }

    fn redundant_overrides(&self) -> Vec<u32>
    where
        Self: Sized,
    {
        let Some(overrides) = RedundantOverrides::new(self) else {
            return Vec::new();
        };
        self.ical()
            .components
            .iter()
            .enumerate()
            .filter(|(id, component)| {
                component.component_type.is_event_or_todo()
                    && component.is_recurrence_override()
                    && overrides.is_redundant(*id as u32)
            })
            .map(|(id, _)| id as u32)
            .collect()
    }

    fn component_eq(&self, comp_id: u32, other: &Self, other_id: u32) -> bool {
        let (Some(component), Some(other_component)) = (
            self.ical().component_by_id(comp_id),
            other.ical().component_by_id(other_id),
        ) else {
            return false;
        };
        component.component_type == other_component.component_type
            && self.entries_eq(
                &self.entries(comp_id, component),
                &other.entries(other_id, other_component),
            )
            && self.children_eq(
                self.children(comp_id, component),
                other,
                other.children(other_id, other_component),
            )
    }

    fn children_eq(&self, children: Vec<u32>, other: &Self, other_children: Vec<u32>) -> bool {
        if children.len() != other_children.len() {
            return false;
        }
        let mut candidates: AHashMap<ChildKey<'_>, Vec<u32>> =
            AHashMap::with_capacity(other_children.len());
        for other_child in other_children {
            let Some(key) = other.ical().child_key(other_child) else {
                return false;
            };
            candidates.entry(key).or_default().push(other_child);
        }

        children.into_iter().all(|child| {
            let Some(candidates) = self
                .ical()
                .child_key(child)
                .and_then(|key| candidates.get_mut(&key))
            else {
                return false;
            };
            match candidates
                .iter()
                .position(|other_child| self.component_eq(child, other, *other_child))
            {
                Some(index) => {
                    candidates.swap_remove(index);
                    true
                }
                None => false,
            }
        })
    }
}

pub struct ScopedCalendar<'x> {
    ical: &'x ICalendar,
    scope: ComparisonScope,
}

impl<'x> ScopedCalendar<'x> {
    pub fn new(ical: &'x ICalendar, scope: ComparisonScope) -> Self {
        ScopedCalendar { ical, scope }
    }

    pub fn shared_data(ical: &'x ICalendar) -> Self {
        ScopedCalendar::new(ical, ComparisonScope::SharedData)
    }
}

impl ComparedCalendar for ScopedCalendar<'_> {
    fn ical(&self) -> &ICalendar {
        self.ical
    }

    fn entries<'x>(&self, _: u32, component: &'x ICalendarComponent) -> Vec<&'x ICalendarEntry> {
        let mut entries = component
            .entries
            .iter()
            .filter(|entry| match self.scope {
                ComparisonScope::AllData => true,
                ComparisonScope::SharedData => !entry.name.is_volatile(),
                ComparisonScope::VisibleData => {
                    !entry.name.is_bookkeeping() && !entry.is_user_data()
                }
                ComparisonScope::SchedulingData
                | ComparisonScope::SchedulingDataWithoutExclusions => {
                    !entry.name.is_volatile()
                        && !entry.is_user_data()
                        && !matches!(
                            entry.name,
                            ICalendarProperty::Sequence | ICalendarProperty::Prodid
                        )
                        && (self.scope == ComparisonScope::SchedulingData
                            || entry.name != ICalendarProperty::Exdate)
                        && (entry.name != ICalendarProperty::Duration
                            || !self.ical.ends_by_date(component))
                }
            })
            .collect::<Vec<_>>();
        if self.scope != ComparisonScope::SharedData {
            self.ical.remove_location_names(component, &mut entries);
        }
        entries.sort_unstable_by(|a, b| a.name.cmp(&b.name));
        entries
    }

    fn children(&self, _: u32, component: &ICalendarComponent) -> Vec<u32> {
        let is_complete = matches!(
            self.scope,
            ComparisonScope::AllData | ComparisonScope::SharedData
        );
        component
            .component_ids
            .iter()
            .copied()
            .filter(|id| {
                self.ical.component_by_id(*id).map_or(is_complete, |child| {
                    !child.is_iana_timezone()
                        && (is_complete || child.component_type != ICalendarComponentType::VAlarm)
                })
            })
            .collect()
    }
}

type ChildKey<'x> = (&'x ICalendarComponentType, Option<i64>);

trait ChildComponentKey {
    fn child_key(&self, comp_id: u32) -> Option<ChildKey<'_>>;
}

impl ChildComponentKey for ICalendar {
    fn child_key(&self, comp_id: u32) -> Option<ChildKey<'_>> {
        let component = self.component_by_id(comp_id)?;
        Some((
            &component.component_type,
            component
                .property(&ICalendarProperty::RecurrenceId)
                .and_then(|entry| entry.values.first())
                .and_then(ICalendarValue::as_partial_date_time)
                .and_then(PartialDateTime::naive_timestamp),
        ))
    }
}

pub trait LocationNames {
    fn derives_location_names(
        &self,
        component: &ICalendarComponent,
        entry: &ICalendarEntry,
    ) -> bool;

    fn remove_location_names(
        &self,
        component: &ICalendarComponent,
        entries: &mut Vec<&ICalendarEntry>,
    );
}

impl LocationNames for ICalendar {
    fn derives_location_names(
        &self,
        component: &ICalendarComponent,
        entry: &ICalendarEntry,
    ) -> bool {
        if entry.name != ICalendarProperty::Location
            || !entry.is_derived()
            || entry.jsid().is_some()
        {
            return false;
        }
        let names = entry.values.first();
        let mut locations = component
            .component_ids
            .iter()
            .filter_map(|id| self.component_by_id(*id))
            .filter(|child| child.component_type == ICalendarComponentType::VLocation)
            .map(|location| {
                location
                    .property(&ICalendarProperty::Name)
                    .and_then(|name| name.values.first())
            })
            .peekable();
        locations.peek().is_some() && locations.all(|name| name != names)
    }

    fn remove_location_names(
        &self,
        component: &ICalendarComponent,
        entries: &mut Vec<&ICalendarEntry>,
    ) {
        if component
            .component_ids
            .iter()
            .filter_map(|id| self.component_by_id(*id))
            .any(|child| child.component_type == ICalendarComponentType::VLocation)
        {
            entries.retain(|entry| !self.derives_location_names(component, entry));
        }
    }
}

pub trait RecurrenceComponents {
    fn base_component_id(&self) -> Option<u32>;
}

impl RecurrenceComponents for ICalendar {
    fn base_component_id(&self) -> Option<u32> {
        self.components
            .iter()
            .position(|component| {
                component.component_type.is_event_or_todo() && !component.is_recurrence_override()
            })
            .map(|id| id as u32)
    }
}

pub struct RedundantOverrides<'x, C> {
    calendar: &'x C,
    base_id: u32,
    base: &'x ICalendarComponent,
    base_start: &'x ICalendarEntry,
    base_entries: Vec<&'x ICalendarEntry>,
}

impl<'x, C: ComparedCalendar> RedundantOverrides<'x, C> {
    pub fn new(calendar: &'x C) -> Option<Self> {
        let ical = calendar.ical();
        let base_id = ical.base_component_id()?;
        let base = ical.component_by_id(base_id)?;
        Some(RedundantOverrides {
            calendar,
            base_id,
            base,
            base_start: base.property(&ICalendarProperty::Dtstart)?,
            base_entries: calendar.entries(base_id, base).into_occurrence_entries(),
        })
    }

    pub fn is_redundant(&self, override_id: u32) -> bool {
        let Some(component) = self.calendar.ical().component_by_id(override_id) else {
            return false;
        };
        let (Some(recurrence_id), Some(start)) = (
            component.property(&ICalendarProperty::RecurrenceId),
            component.property(&ICalendarProperty::Dtstart),
        ) else {
            return false;
        };
        let Some(shift) = self.base_start.shift_to(start) else {
            return false;
        };

        start.values == recurrence_id.values
            && start.tz_id() == recurrence_id.tz_id()
            && [ICalendarProperty::Dtend, ICalendarProperty::Due]
                .iter()
                .all(
                    |name| match (self.base.property(name), component.property(name)) {
                        (Some(base_entry), Some(entry)) => {
                            base_entry.shift_to(entry) == Some(shift)
                        }
                        (None, None) => true,
                        _ => false,
                    },
                )
            && self.calendar.entries_eq(
                &self
                    .calendar
                    .entries(override_id, component)
                    .into_occurrence_entries(),
                &self.base_entries,
            )
            && self.calendar.children_eq(
                self.calendar.children(override_id, component),
                self.calendar,
                self.calendar.children(self.base_id, self.base),
            )
    }
}

pub trait EntryEquivalence {
    fn is_equivalent(&self, other: &Self) -> bool;

    fn shift_to(&self, other: &Self) -> Option<i64>;
}

impl EntryEquivalence for ICalendarEntry {
    fn is_equivalent(&self, other: &Self) -> bool {
        self.name == other.name
            && self.values.len() == other.values.len()
            && self.values.iter().zip(&other.values).all(|(value, other)| {
                value == other
                    || (self.name.is_calendar_address()
                        && value
                            .as_address()
                            .is_some_and(|address| other.as_address() == Some(address)))
            })
            && self.has_equivalent_params(other)
    }

    fn shift_to(&self, other: &Self) -> Option<i64> {
        let ([ICalendarValue::PartialDateTime(from)], [ICalendarValue::PartialDateTime(to)]) =
            (self.values.as_slice(), other.values.as_slice())
        else {
            return None;
        };
        (from.has_same_shape(to) && self.has_equivalent_params(other))
            .then(|| to.naive_timestamp()?.checked_sub(from.naive_timestamp()?))
            .flatten()
    }
}

pub trait NaiveDateTime {
    fn naive_timestamp(&self) -> Option<i64>;

    fn has_same_shape(&self, other: &Self) -> bool;

    fn shifted(&self, shift: i64) -> Option<PartialDateTime>;
}

impl NaiveDateTime for PartialDateTime {
    fn naive_timestamp(&self) -> Option<i64> {
        self.to_date_time()
            .map(|date_time| date_time.date_time.naive_timestamp())
    }

    fn has_same_shape(&self, other: &Self) -> bool {
        self.has_date() == other.has_date()
            && self.has_time() == other.has_time()
            && self.tz_hour == other.tz_hour
            && self.tz_minute == other.tz_minute
            && self.tz_minus == other.tz_minus
    }

    fn shifted(&self, shift: i64) -> Option<PartialDateTime> {
        let timestamp = self.naive_timestamp()?.checked_add(shift)?;
        let shifted = if self.has_time() {
            PartialDateTime::from_naive_timestamp(timestamp)
        } else {
            PartialDateTime::from_date_timestamp(timestamp)
        };
        Some(PartialDateTime {
            second: shifted.second.filter(|_| self.second.is_some()),
            tz_hour: self.tz_hour,
            tz_minute: self.tz_minute,
            tz_minus: self.tz_minus,
            ..shifted
        })
    }
}

pub trait EntryList {
    fn same_entries(&self, other: &Self) -> bool;
}

impl EntryList for [&ICalendarEntry] {
    fn same_entries(&self, other: &Self) -> bool {
        if self.len() != other.len() {
            return false;
        }
        let mut matched = vec![false; other.len()];
        self.iter().all(|entry| {
            let start = other.partition_point(|candidate| candidate.name < entry.name);
            other
                .get(start..)
                .unwrap_or_default()
                .iter()
                .zip(matched.get_mut(start..).unwrap_or_default())
                .take_while(|(candidate, _)| candidate.name == entry.name)
                .find(|(candidate, is_matched)| !**is_matched && entry.is_equivalent(candidate))
                .map(|(_, is_matched)| *is_matched = true)
                .is_some()
        })
    }
}

trait OccurrenceEntries {
    fn into_occurrence_entries(self) -> Self;
}

impl OccurrenceEntries for Vec<&ICalendarEntry> {
    fn into_occurrence_entries(mut self) -> Self {
        self.retain(|entry| {
            !matches!(
                entry.name,
                ICalendarProperty::RecurrenceId
                    | ICalendarProperty::Rrule
                    | ICalendarProperty::Rdate
                    | ICalendarProperty::Exrule
                    | ICalendarProperty::Exdate
                    | ICalendarProperty::Dtstart
                    | ICalendarProperty::Dtend
                    | ICalendarProperty::Due
            )
        });
        self
    }
}

trait EntryParameters {
    fn significant_params(&self) -> impl Iterator<Item = &ICalendarParameter> + Clone;

    fn has_equivalent_params(&self, other: &Self) -> bool;
}

impl EntryParameters for ICalendarEntry {
    fn significant_params(&self) -> impl Iterator<Item = &ICalendarParameter> + Clone {
        self.params.iter().filter(|param| match &param.value {
            ICalendarParameterValue::Value(value_type)
                if param.name == ICalendarParameterName::Value =>
            {
                self.values.is_empty()
                    || !self.values.iter().all(|value| value.is_of_type(value_type))
            }
            _ => true,
        })
    }

    fn has_equivalent_params(&self, other: &Self) -> bool {
        let (params, other_params) = (self.significant_params(), other.significant_params());
        params.clone().count() == other_params.clone().count()
            && params.clone().all(|param| {
                params.clone().filter(|item| *item == param).count()
                    == other_params.clone().filter(|item| *item == param).count()
            })
    }
}

trait ValueClass {
    fn is_of_type(&self, value_type: &ICalendarValueType) -> bool;

    fn as_address(&self) -> Option<&str>;
}

impl ValueClass for ICalendarValue {
    fn is_of_type(&self, value_type: &ICalendarValueType) -> bool {
        match (value_type, self) {
            (ICalendarValueType::Binary, ICalendarValue::Binary(_))
            | (ICalendarValueType::Boolean, ICalendarValue::Boolean(_))
            | (ICalendarValueType::CalAddress, ICalendarValue::Uri(_) | ICalendarValue::Text(_))
            | (ICalendarValueType::Duration, ICalendarValue::Duration(_))
            | (ICalendarValueType::Float, ICalendarValue::Float(_))
            | (ICalendarValueType::Integer, ICalendarValue::Integer(_))
            | (ICalendarValueType::Period, ICalendarValue::Period(_))
            | (ICalendarValueType::Recur, ICalendarValue::RecurrenceRule(_))
            | (ICalendarValueType::Text, ICalendarValue::Text(_))
            | (ICalendarValueType::Uri, ICalendarValue::Uri(_)) => true,
            (ICalendarValueType::Date, ICalendarValue::PartialDateTime(value)) => {
                value.has_date() && !value.has_time()
            }
            (ICalendarValueType::DateTime, ICalendarValue::PartialDateTime(value)) => {
                value.has_date() && value.has_time()
            }
            (ICalendarValueType::Time, ICalendarValue::PartialDateTime(value)) => {
                !value.has_date() && value.has_time()
            }
            _ => false,
        }
    }

    fn as_address(&self) -> Option<&str> {
        match self {
            ICalendarValue::Uri(Uri::Location(address)) | ICalendarValue::Text(address) => {
                Some(address)
            }
            _ => None,
        }
    }
}

pub trait PropertyClass {
    fn is_volatile(&self) -> bool;

    fn is_bookkeeping(&self) -> bool;

    fn is_calendar_address(&self) -> bool;
}

impl PropertyClass for ICalendarProperty {
    fn is_volatile(&self) -> bool {
        matches!(
            self,
            ICalendarProperty::Dtstamp | ICalendarProperty::LastModified
        )
    }

    fn is_bookkeeping(&self) -> bool {
        match self {
            ICalendarProperty::Dtstamp
            | ICalendarProperty::LastModified
            | ICalendarProperty::Created
            | ICalendarProperty::Sequence
            | ICalendarProperty::Prodid
            | ICalendarProperty::Version
            | ICalendarProperty::Calscale
            | ICalendarProperty::Method => true,
            ICalendarProperty::Other(name) => {
                hashify::set_ignore_case!(
                    name.as_bytes(),
                    "X-MOZ-GENERATION",
                    "X-MOZ-LASTACK",
                    "X-MOZ-SEND-INVITATIONS",
                    "X-MOZ-SEND-INVITATIONS-UNDISCLOSED",
                    "X-MOZ-INVITED-ATTENDEE",
                    "X-MOZ-RECEIVED-SEQUENCE",
                    "X-MOZ-RECEIVED-DTSTAMP",
                    "X-MOZ-RECEIVED-ENCRYPTED",
                    "X-MOZ-FAKED-MASTER",
                    "X-MICROSOFT-DISALLOW-COUNTER",
                    "X-MICROSOFT-CDO-REPLYTIME",
                    "X-MICROSOFT-CDO-OWNER-CRITICAL-CHANGE",
                    "X-MICROSOFT-CDO-ATTENDEE-CRITICAL-CHANGE",
                    "X-MICROSOFT-CDO-APPT-SEQUENCE",
                    "X-MICROSOFT-CDO-OWNERAPPTID",
                    "X-MICROSOFT-CDO-INSTTYPE",
                    "X-MS-OLK-APPTSEQTIME",
                    "X-MS-OLK-APPTLASTSEQUENCE",
                    "X-KDE-ICAL-IMPLEMENTATION-VERSION",
                    "X-KDE-LIBKCAL-ID",
                    "X-APPLE-TRAVEL-ADVISORY-BEHAVIOR",
                    "X-APPLE-NEEDS-REPLY",
                    "X-APPLE-CREATOR-IDENTITY",
                    "X-APPLE-CREATOR-TEAM-IDENTITY",
                    "X-SOGO-SEND-APPOINTMENT-NOTIFICATIONS"
                ) || name
                    .get(..SNOOZE_TIME.len())
                    .is_some_and(|prefix| prefix.eq_ignore_ascii_case(SNOOZE_TIME))
            }
            _ => false,
        }
    }

    fn is_calendar_address(&self) -> bool {
        matches!(
            self,
            ICalendarProperty::Organizer
                | ICalendarProperty::Attendee
                | ICalendarProperty::CalendarAddress
        )
    }
}

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../../stalwart-tests/unit/groupware/src/calendar/compare/tests.rs"]
mod tests;
