/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::{
    CalendarEventData, alarm::alerts::DefaultAlerts, dates::ComponentAlarms,
    sequence::ComponentSequence,
};
use ahash::AHashSet;
use calcard::icalendar::{
    ArchivedICalendar, ArchivedICalendarComponent, ArchivedICalendarProperty, ICalendar,
    ICalendarComponent, ICalendarProperty,
};

#[derive(Clone, Copy)]
struct KeptComponent {
    stored_id: u16,
    id: u16,
}

trait DatedCalendar {
    fn components_with_dates_of(&self, stored: &ArchivedICalendar) -> Option<Vec<KeptComponent>>;

    fn has_structure_of(&self, stored: &ArchivedICalendar, kept: &[KeptComponent]) -> bool;

    fn has_distinct_overrides(&self) -> bool;
}

trait DatedComponent {
    fn has_dates_of(&self, stored: &ArchivedICalendarComponent) -> bool;

    fn has_sequence_of(&self, stored: &ArchivedICalendarComponent) -> bool;
}

trait DateProperty {
    fn is_undated(&self) -> bool;
}

impl CalendarEventData {
    pub fn keep_dates(
        &mut self,
        stored: &ArchivedICalendar,
        default_alerts: &DefaultAlerts,
    ) -> bool {
        let Some(components) = self.event.components_with_dates_of(stored) else {
            return false;
        };
        for range in &mut self.time_ranges {
            match components.binary_search_by_key(&range.id, |component| component.stored_id) {
                Ok(index) => range.id = components[index].id,
                Err(_) => return false,
            }
        }
        let mut dated_ids = self
            .time_ranges
            .iter()
            .map(|range| range.id)
            .collect::<Vec<_>>();
        dated_ids.sort_unstable();
        dated_ids.dedup();
        self.alarms = dated_ids
            .into_iter()
            .flat_map(|comp_id| self.event.component_alarms(comp_id, default_alerts))
            .collect();
        true
    }
}

impl DatedCalendar for ICalendar {
    fn components_with_dates_of(&self, stored: &ArchivedICalendar) -> Option<Vec<KeptComponent>> {
        let mut components = self
            .components
            .iter()
            .enumerate()
            .filter(|(_, component)| !component.component_type.is_alarm());
        let mut kept = Vec::with_capacity(self.components.len());
        let mut changes_precedence = false;
        for (stored_id, stored) in stored
            .components
            .iter()
            .enumerate()
            .filter(|(_, component)| !component.component_type.is_alarm())
        {
            let (id, component) = components.next()?;
            if !component.has_dates_of(stored) {
                return None;
            }
            changes_precedence |=
                component.is_recurrence_override() && !component.has_sequence_of(stored);
            kept.push(KeptComponent {
                stored_id: u16::try_from(stored_id).ok()?,
                id: u16::try_from(id).ok()?,
            });
        }
        (components.next().is_none()
            && self.has_structure_of(stored, &kept)
            && (!changes_precedence || self.has_distinct_overrides()))
        .then_some(kept)
    }

    fn has_structure_of(&self, stored: &ArchivedICalendar, kept: &[KeptComponent]) -> bool {
        kept.iter().all(|parent| {
            let (Some(stored), Some(component)) = (
                stored.component_by_id(u32::from(parent.stored_id)),
                self.component_by_id(u32::from(parent.id)),
            ) else {
                return false;
            };
            let stored_ids = stored.component_ids.iter().filter_map(|stored_id| {
                let stored_id = u16::try_from(stored_id.to_native()).ok()?;
                kept.binary_search_by_key(&stored_id, |child| child.stored_id)
                    .ok()
                    .and_then(|index| kept.get(index))
                    .map(|child| u32::from(child.id))
            });
            let ids = component.component_ids.iter().copied().filter(|id| {
                self.component_by_id(*id)
                    .is_some_and(|child| !child.component_type.is_alarm())
            });
            stored_ids.eq(ids)
        })
    }

    fn has_distinct_overrides(&self) -> bool {
        let mut zone = None;
        let mut instants = AHashSet::with_capacity(self.components.len());
        self.components
            .iter()
            .filter_map(|component| {
                component
                    .property(&ICalendarProperty::RecurrenceId)
                    .map(|entry| (component, entry.params.as_slice()))
            })
            .all(|(component, params)| {
                *zone.get_or_insert(params) == params
                    && instants.insert(component.recurrence_instant())
            })
    }
}

impl DatedComponent for ICalendarComponent {
    fn has_dates_of(&self, stored: &ArchivedICalendarComponent) -> bool {
        if stored.component_type != self.component_type {
            return false;
        }
        let is_dated = self.component_type.is_event_or_todo();
        let mut stored_entries = stored
            .entries
            .iter()
            .filter(|entry| !is_dated || !entry.name.is_undated());
        self.entries
            .iter()
            .filter(|entry| !is_dated || !entry.name.is_undated())
            .all(|entry| stored_entries.next().is_some_and(|stored| stored == entry))
            && stored_entries.next().is_none()
    }

    fn has_sequence_of(&self, stored: &ArchivedICalendarComponent) -> bool {
        match (
            self.property(&ICalendarProperty::Sequence),
            stored.property(&ICalendarProperty::Sequence),
        ) {
            (Some(entry), Some(stored)) => stored == entry,
            (None, None) => true,
            _ => false,
        }
    }
}

macro_rules! undated_properties {
    ($($property:ident),+) => {
        $(
            impl DateProperty for $property {
                fn is_undated(&self) -> bool {
                    matches!(
                        self,
                        $property::Summary
                            | $property::Description
                            | $property::Dtstamp
                            | $property::LastModified
                            | $property::Sequence
                    )
                }
            }
        )+
    };
}

undated_properties!(ICalendarProperty, ArchivedICalendarProperty);

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../../stalwart-tests/unit/groupware/src/calendar/kept_dates/tests.rs"]
mod tests;
