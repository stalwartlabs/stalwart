/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

use ahash::{AHashMap, AHashSet};
use calcard::icalendar::{
    ICalendar, ICalendarComponent, ICalendarComponentType, ICalendarEntry,
    ICalendarParticipationStatus, ICalendarProperty,
};

use super::{
    RecurrenceId,
    answers::{MeetingAnswers, Size, has_other_organizer},
    participation::{is_own, own_partstat},
    patch::{TimeTarget, same_rule},
    series::{Series, recurrence_rules},
    to_message::address,
};

const MAX_DEPTH: usize = 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PersonalData {
    Kept,
    FromUpload,
}

#[derive(Debug, Clone)]
pub struct KeptOccurrences {
    ical: ICalendar,
    size: usize,
    personal: PersonalData,
}

#[derive(Debug, Clone, Copy)]
pub struct KeptLimits {
    pub max_size: usize,
    pub max_embedded: Option<usize>,
}

struct Plan {
    master: usize,
    exdates: Vec<ICalendarEntry>,
    zones: Vec<usize>,
    changed: Vec<usize>,
    answers: Vec<(RecurrenceId, ICalendarParticipationStatus)>,
}

impl KeptOccurrences {
    pub fn of(ical: &ICalendar, own_addresses: &[String], personal: PersonalData) -> Option<Self> {
        let series = Series::new(ical)?;
        let master = series.component(series.master?)?;
        if recurrence_rules(master).next().is_none() || !has_other_organizer(master, own_addresses)
        {
            return None;
        }
        let changed: Vec<usize> = series.overrides().map(|(index, _, _)| index).collect();
        if changed.is_empty() && !master.has_property(&ICalendarProperty::Exdate) {
            return None;
        }
        let mut kept = ICalendar {
            components: vec![ICalendarComponent {
                component_type: ICalendarComponentType::VCalendar,
                entries: Vec::new(),
                component_ids: Vec::new(),
            }],
        };
        for zone in zones(ical).map(|(index, _)| index) {
            copy_to_root(&mut kept, ical, zone);
        }
        push_to_root(
            &mut kept,
            ICalendarComponent {
                component_type: ICalendarComponentType::VEvent,
                entries: master
                    .entries
                    .iter()
                    .filter(|entry| match entry.name {
                        ICalendarProperty::Uid
                        | ICalendarProperty::Dtstart
                        | ICalendarProperty::Dtend
                        | ICalendarProperty::Duration
                        | ICalendarProperty::Rrule
                        | ICalendarProperty::Exdate
                        | ICalendarProperty::Organizer => true,
                        ICalendarProperty::Attendee => is_own(entry, own_addresses),
                        _ => false,
                    })
                    .cloned()
                    .collect(),
                component_ids: Vec::new(),
            },
        );
        for index in changed {
            copy_to_root(&mut kept, ical, index);
        }
        Some(KeptOccurrences {
            size: Size::of_calendar(&kept),
            ical: kept,
            personal,
        })
    }

    pub fn uid(&self) -> Option<&str> {
        self.ical
            .components
            .iter()
            .find(|component| component.component_type == ICalendarComponentType::VEvent)?
            .uid()
    }

    pub fn size(&self) -> usize {
        self.size
    }

    pub fn restore(
        &self,
        ical: &mut ICalendar,
        answers: &mut MeetingAnswers,
        own_addresses: &[String],
        limits: KeptLimits,
    ) -> bool {
        let Some(plan) = self
            .plan(ical, own_addresses, limits)
            .filter(|plan| !plan.exdates.is_empty() || !plan.changed.is_empty())
        else {
            return false;
        };
        for zone in plan.zones {
            copy_to_root(ical, &self.ical, zone);
        }
        if let Some(master) = ical.components.get_mut(plan.master) {
            master.entries.extend(plan.exdates);
        }
        let personal = match self.personal {
            PersonalData::Kept => None,
            PersonalData::FromUpload => personal_data(ical, plan.master),
        };
        for index in plan.changed {
            let Some(mut component) = copied(ical, &self.ical, index, 0) else {
                continue;
            };
            if let Some(personal) = &personal
                && let Some(own) = copied(ical, personal, 0, 0)
            {
                component.entries.extend(own.entries);
                component.component_ids.extend(own.component_ids);
            }
            push_to_root(ical, component);
        }
        for (id, status) in plan.answers {
            answers.keep(id, status);
        }
        true
    }

    fn plan(&self, ical: &ICalendar, own_addresses: &[String], limits: KeptLimits) -> Option<Plan> {
        let stored = Series::new(&self.ical)?;
        let stored_master = stored.component(stored.master?)?;
        let series = Series::new(ical)?;
        let master_index = series.master?;
        let master = series.component(master_index)?;
        let start = master.property(&ICalendarProperty::Dtstart)?;
        let span = series.span(master)?;
        let mut rules = recurrence_rules(master);
        let (Some(rule), None) = (rules.next(), rules.next()) else {
            return None;
        };
        if stored.uid() != series.uid()
            || !has_other_organizer(master, own_addresses)
            || !same_organizer(stored_master, master)
            || !stored.span(stored_master).is_some_and(|stored| {
                stored.all_day == span.all_day
                    && stored.start.to_timestamp() == span.start.to_timestamp()
            })
            || !same_rule(&stored, stored_master, rule, start)
        {
            return None;
        }

        let uploaded: AHashSet<RecurrenceId> = series.overrides().map(|(_, _, id)| id).collect();
        let removed: AHashSet<RecurrenceId> = stored
            .exdates()
            .map(|zoned| RecurrenceId(zoned.to_timestamp()))
            .collect();
        let changed: AHashMap<RecurrenceId, usize> = stored
            .overrides()
            .map(|(index, _, id)| (id, index))
            .collect();
        let mut ids: Vec<RecurrenceId> = removed
            .iter()
            .chain(changed.keys())
            .filter(|id| !uploaded.contains(id))
            .copied()
            .collect();
        series.retain_instances(&mut ids);
        if ids.is_empty() {
            return None;
        }

        let mut room = limits.max_size.saturating_sub(Size::of_calendar(ical));
        let mut embedded_room = limits.max_embedded.map_or(usize::MAX, |max| {
            let room = max.saturating_sub(ical.embedded_size());
            if self.ical.embedded_size() <= room {
                usize::MAX
            } else {
                room
            }
        });
        let personal_size = match self.personal {
            PersonalData::Kept => 0,
            PersonalData::FromUpload => {
                personal_data(ical, master_index).map_or(0, |personal| tree_size(&personal, 0, 0))
            }
        };
        let form = TimeTarget::of_start(&series, start);
        let uploaded_zones: AHashSet<&str> = zones(ical).map(|(_, name)| name).collect();
        let stored_zones: AHashMap<&str, usize> = zones(&self.ical)
            .map(|(index, name)| (name, index))
            .collect();
        let stored_status = own_partstat(stored_master, own_addresses);
        let mut plan = Plan {
            master: master_index,
            exdates: Vec::new(),
            zones: Vec::new(),
            changed: Vec::new(),
            answers: Vec::new(),
        };
        for id in ids {
            if removed.contains(&id) {
                let entry = form.entry(ICalendarProperty::Exdate, id.0, span.all_day);
                if let Some(left) = room.checked_sub(Size::of_entry(&entry)) {
                    room = left;
                    plan.exdates.push(entry);
                }
                continue;
            }
            let Some((index, component)) = changed
                .get(&id)
                .and_then(|index| Some((*index, stored.component(*index)?)))
            else {
                continue;
            };
            let mut missing: Vec<usize> = Vec::new();
            let mut same_zones = true;
            for entry in &component.entries {
                let Some(name) = entry.tz_id() else {
                    continue;
                };
                if uploaded_zones.contains(name) {
                    same_zones &= series.entry_zone(entry) == stored.entry_zone(entry);
                } else if let Some(zone) = stored_zones.get(name)
                    && !plan.zones.contains(zone)
                    && !missing.contains(zone)
                {
                    missing.push(*zone);
                }
            }
            let size: usize = missing
                .iter()
                .chain([&index])
                .map(|index| tree_size(&self.ical, *index, 0))
                .sum::<usize>()
                .saturating_add(personal_size);
            let embedded = if embedded_room == usize::MAX {
                0
            } else {
                embedded_size(&self.ical, index)
            };
            if !same_zones || size > room || embedded > embedded_room {
                continue;
            }
            room -= size;
            embedded_room -= embedded;
            plan.zones.append(&mut missing);
            plan.changed.push(index);
            if let Some(status) = own_partstat(component, own_addresses)
                && *status != ICalendarParticipationStatus::NeedsAction
                && Some(status) != stored_status
            {
                plan.answers.push((id, status.clone()));
            }
        }
        Some(plan)
    }
}

fn zones(ical: &ICalendar) -> impl Iterator<Item = (usize, &str)> {
    ical.components
        .iter()
        .enumerate()
        .filter(|(_, component)| component.component_type == ICalendarComponentType::VTimezone)
        .filter_map(|(index, component)| component.timezone().map(|(name, _)| (index, name)))
}

fn same_organizer(stored: &ICalendarComponent, uploaded: &ICalendarComponent) -> bool {
    let organizer = |component: &ICalendarComponent| {
        component
            .property(&ICalendarProperty::Organizer)
            .and_then(address)
            .map(str::to_ascii_lowercase)
    };
    organizer(stored).is_some_and(|stored| organizer(uploaded) == Some(stored))
}

fn embedded_size(ical: &ICalendar, index: usize) -> usize {
    let mut tree = ICalendar {
        components: Vec::new(),
    };
    if let Some(component) = copied(&mut tree, ical, index, 0) {
        tree.components.push(component);
    }
    tree.embedded_size()
}

fn personal_data(ical: &ICalendar, master: usize) -> Option<ICalendar> {
    let source = ical.components.get(master)?;
    let mut personal = ICalendar {
        components: vec![ICalendarComponent {
            component_type: ICalendarComponentType::VEvent,
            entries: source
                .entries
                .iter()
                .filter(|entry| {
                    matches!(
                        entry.name,
                        ICalendarProperty::Color
                            | ICalendarProperty::Categories
                            | ICalendarProperty::Transp
                    )
                })
                .cloned()
                .collect(),
            component_ids: Vec::new(),
        }],
    };
    for alarm in source
        .component_ids
        .iter()
        .filter_map(|id| usize::try_from(*id).ok())
        .filter(|id| {
            ical.components
                .get(*id)
                .is_some_and(|child| child.component_type == ICalendarComponentType::VAlarm)
        })
    {
        copy_to_root(&mut personal, ical, alarm);
    }
    Some(personal)
}

fn tree_size(ical: &ICalendar, index: usize, depth: usize) -> usize {
    let Some(component) = ical.components.get(index).filter(|_| depth < MAX_DEPTH) else {
        return 0;
    };
    component
        .component_ids
        .iter()
        .filter_map(|id| usize::try_from(*id).ok())
        .map(|id| tree_size(ical, id, depth + 1))
        .fold(Size::of_entries(&component.entries), usize::saturating_add)
}

fn copy_to_root(ical: &mut ICalendar, source: &ICalendar, index: usize) {
    if let Some(component) = copied(ical, source, index, 0) {
        push_to_root(ical, component);
    }
}

fn push_to_root(ical: &mut ICalendar, component: ICalendarComponent) {
    let Ok(id) = u32::try_from(ical.components.len()) else {
        return;
    };
    ical.components.push(component);
    if let Some(root) = ical.components.first_mut() {
        root.component_ids.push(id);
    }
}

fn copied(
    ical: &mut ICalendar,
    source: &ICalendar,
    index: usize,
    depth: usize,
) -> Option<ICalendarComponent> {
    let component = source.components.get(index).filter(|_| depth < MAX_DEPTH)?;
    let mut component_ids = Vec::with_capacity(component.component_ids.len());
    for child in &component.component_ids {
        let child = usize::try_from(*child)
            .ok()
            .and_then(|child| copied(ical, source, child, depth + 1));
        if let Some(child) = child
            && let Ok(id) = u32::try_from(ical.components.len())
        {
            ical.components.push(child);
            component_ids.push(id);
        }
    }
    Some(ICalendarComponent {
        component_type: component.component_type.clone(),
        entries: component.entries.clone(),
        component_ids,
    })
}

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../../../stalwart-tests/unit/exchange-proto/src/convert/ical/kept/tests.rs"]
mod tests;
