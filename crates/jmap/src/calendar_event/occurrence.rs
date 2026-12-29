/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::{
    EventMap, EventValue, JSCalendarEntries,
    error::EventRejection,
    lossless::LosslessOccurrence,
    validate::{EventEmailAddresses, EventTimeZones, InstanceMetadata, InstanceView},
};
use calcard::{
    common::timezone::Tz,
    jscalendar::{JSCalendar, JSCalendarProperty, JSCalendarValue},
};
use groupware::calendar::expand::LocalTimeResolver;
use jmap_proto::error::set::SetError;
use jmap_tools::{Key, Value};
use std::str::FromStr;
use store::ahash::{AHashMap, AHashSet};
use types::{blob::BlobId, id::Id};

pub(super) struct SeparateOccurrences(AHashMap<i64, usize>);

impl SeparateOccurrences {
    pub(super) fn new(entries: &[EventValue<'_>]) -> Self {
        SeparateOccurrences(
            entries
                .iter()
                .enumerate()
                .filter_map(|(index, entry)| Some((entry.as_object()?.occurrence_time()?, index)))
                .collect(),
        )
    }

    pub(super) fn find<'y, 'x>(
        &self,
        entries: &'y mut [EventValue<'x>],
        recurrence_id: i64,
    ) -> Option<&'y mut EventValue<'x>> {
        entries.get_mut(*self.0.get(&recurrence_id)?)
    }
}

trait OccurrenceTime {
    fn occurrence_time(&self) -> Option<i64>;

    fn override_times(&self) -> impl Iterator<Item = i64>;

    fn time_zone(&self, property: JSCalendarProperty<Id>) -> Option<Tz>;
}

impl OccurrenceTime for EventMap<'_> {
    fn occurrence_time(&self) -> Option<i64> {
        match self.get(&Key::Property(JSCalendarProperty::RecurrenceId))? {
            Value::Element(JSCalendarValue::DateTime(date_time)) => self
                .time_zone(JSCalendarProperty::RecurrenceIdTimeZone)
                .or_else(|| self.time_zone(JSCalendarProperty::TimeZone))
                .unwrap_or(Tz::UTC)
                .resolve_local(date_time.timestamp),
            _ => None,
        }
    }

    fn override_times(&self) -> impl Iterator<Item = i64> {
        let tz = self
            .time_zone(JSCalendarProperty::TimeZone)
            .unwrap_or(Tz::UTC);
        self.get(&Key::Property(JSCalendarProperty::RecurrenceOverrides))
            .and_then(Value::as_object)
            .into_iter()
            .flat_map(|overrides| overrides.keys())
            .filter_map(move |key| match key {
                Key::Property(JSCalendarProperty::DateTime(date_time)) => {
                    tz.resolve_local(date_time.timestamp)
                }
                _ => None,
            })
    }

    fn time_zone(&self, property: JSCalendarProperty<Id>) -> Option<Tz> {
        self.get(&Key::Property(property))
            .and_then(Value::as_str)
            .and_then(|tz| Tz::from_str(tz.as_ref()).ok())
    }
}

pub(super) trait UniqueOccurrences {
    fn assert_unique_occurrences(&self) -> Result<(), EventRejection>;
}

impl UniqueOccurrences for JSCalendar<'_, Id, BlobId> {
    fn assert_unique_occurrences(&self) -> Result<(), EventRejection> {
        let Some((Value::Object(event), others)) = self.entries().split_first() else {
            return Ok(());
        };
        let taken = others
            .iter()
            .filter_map(|entry| entry.as_object()?.occurrence_time())
            .collect::<AHashSet<_>>();
        if taken.is_empty() {
            return Ok(());
        }
        let duplicate = if event
            .occurrence_time()
            .is_some_and(|time| taken.contains(&time))
        {
            JSCalendarProperty::RecurrenceId
        } else if event.override_times().any(|time| taken.contains(&time)) {
            JSCalendarProperty::RecurrenceOverrides
        } else {
            return Ok(());
        };
        Err(EventRejection::DuplicateOccurrence(duplicate))
    }
}

pub(super) trait OccurrenceEntry: Sized {
    fn patched_occurrence(
        &self,
        patch: Self,
        metadata: &InstanceMetadata<'_>,
        id: Id,
        recurrence_id: i64,
    ) -> Result<Self, SetError<JSCalendarProperty<Id>>>;
}

impl OccurrenceEntry for EventValue<'_> {
    fn patched_occurrence(
        &self,
        patch: Self,
        metadata: &InstanceMetadata<'_>,
        id: Id,
        recurrence_id: i64,
    ) -> Result<Self, SetError<JSCalendarProperty<Id>>> {
        let event = self.as_object().ok_or(EventRejection::MissingEntry)?;
        let view = InstanceView {
            event,
            metadata,
            id,
            recurrence_ids: [recurrence_id; 2],
        };
        let mut members = Vec::new();
        for (key, value) in patch.into_expanded_object() {
            if !view.is_override_key(&key, &value)? {
                continue;
            }
            if matches!(key, Key::Property(JSCalendarProperty::Excluded)) {
                return Err(EventRejection::MisplacedExcluded.into());
            }
            members.push((key, value));
        }
        let occurrence = event.clone().with_lossless_patch(members)?;
        if let Some(event) = occurrence.as_object() {
            event.validate_time_zones()?;
            event.validate_email_addresses()?;
        }
        Ok(occurrence)
    }
}
