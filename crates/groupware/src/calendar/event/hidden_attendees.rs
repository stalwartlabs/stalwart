/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::calendar::{
    attendee_view::ParticipantComponent,
    compare::{RecurrenceComponents, RedundantOverrides, ScopedCalendar},
    identity::CalendarAddresses,
    jsprop::{JspropEntry, JspropTarget},
    privacy::OverrideRemoval,
    rights::EventChanges,
    user::{BASE_INSTANCE, ComponentAppender, InstanceKeys, OccurrenceAlarms, OccurrenceOverrides},
};
use ahash::AHashSet;
use calcard::icalendar::{
    ICalendar, ICalendarComponent, ICalendarComponentType, ICalendarEntry, ICalendarParameter,
    ICalendarParameterName, ICalendarProperty,
};
use std::borrow::Cow;

type InstanceId = (Option<u32>, u32);

const SERIES: InstanceId = (Some(BASE_INSTANCE), 0);

pub(super) struct HiddenAttendees<'x> {
    stored: &'x ICalendar,
    calendar: HiddenData<'x>,
    instances: Vec<StoredInstance<'x>>,
}

struct StoredInstance<'x> {
    id: InstanceId,
    component: &'x ICalendarComponent,
    is_shown: bool,
    hidden: HiddenData<'x>,
}

#[derive(Default)]
struct HiddenData<'x> {
    entries: Vec<&'x ICalendarEntry>,
    participants: Vec<u32>,
    params: Vec<(&'x ICalendarEntry, Vec<&'x ICalendarParameter>)>,
    has_partial_children: bool,
}

impl<'x> HiddenAttendees<'x> {
    pub fn new(stored: &'x ICalendar, view: &ICalendar) -> Self {
        let shown_ids = view
            .components
            .first()
            .map(|root| root.component_ids.iter().copied().collect::<AHashSet<_>>())
            .unwrap_or_default();
        let hidden_data = |comp_id: u32| {
            let component = stored.component_by_id(comp_id)?;
            let shown = view.component_by_id(comp_id)?;
            Some((component, HiddenData::new(stored, view, component, shown)))
        };
        HiddenAttendees {
            stored,
            calendar: hidden_data(0).map(|(_, hidden)| hidden).unwrap_or_default(),
            instances: stored
                .instances()
                .into_iter()
                .filter_map(|(id, comp_id)| {
                    let (component, hidden) = hidden_data(comp_id)?;
                    Some(StoredInstance {
                        id,
                        component,
                        is_shown: shown_ids.contains(&comp_id),
                        hidden,
                    })
                })
                .collect(),
        }
    }

    pub fn restore(&self, ical: &mut ICalendar, changes: &EventChanges) -> Option<()> {
        if self.is_empty() {
            return Some(());
        }
        if changes.invites_others()
            || (!changes.is_empty() && self.has_wide_pointers())
            || self.has_partial_children()
        {
            return None;
        }

        let sent = ical.instances();
        let mut restored = vec![(0, &self.calendar)];
        restored.extend(sent.iter().filter_map(|(id, comp_id)| {
            self.instance(*id)
                .or_else(|| self.instance(SERIES))
                .map(|instance| (*comp_id, &instance.hidden))
        }));
        let rebuilt = self.rebuild_overrides(ical, &sent)?;
        restored.extend(
            rebuilt
                .iter()
                .map(|(comp_id, instance)| (*comp_id, &instance.hidden)),
        );

        let mut appender = ComponentAppender::new(self.stored, ical.components.len() as u32);
        for (comp_id, hidden) in restored {
            let component = ical.components.get_mut(comp_id as usize)?;
            for entry in &mut component.entries {
                hidden.restore_params(entry);
            }
            component
                .entries
                .extend(hidden.entries.iter().copied().cloned());
            component.component_ids.extend(
                hidden
                    .participants
                    .iter()
                    .filter_map(|id| appender.copy_tree(*id)),
            );
        }
        ical.components.extend(appender.into_components());

        let redundant = RedundantOverrides::new(&ScopedCalendar::shared_data(ical))
            .map(|overrides| {
                rebuilt
                    .iter()
                    .filter(|(comp_id, instance)| {
                        instance.is_shown && overrides.is_redundant(*comp_id)
                    })
                    .map(|(comp_id, _)| *comp_id)
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        ical.remove_overrides(&redundant);
        Some(())
    }

    fn is_empty(&self) -> bool {
        self.calendar.is_empty()
            && self
                .instances
                .iter()
                .all(|instance| instance.is_shown && instance.hidden.is_empty())
    }

    fn has_wide_pointers(&self) -> bool {
        self.instances
            .iter()
            .flat_map(|instance| &instance.hidden.entries)
            .any(|entry| entry.jsprop_target() == JspropTarget::AnyParticipant)
    }

    fn has_partial_children(&self) -> bool {
        self.instances
            .iter()
            .any(|instance| instance.hidden.has_partial_children)
    }

    fn instance(&self, id: InstanceId) -> Option<&StoredInstance<'x>> {
        self.instances
            .binary_search_by_key(&id, |instance| instance.id)
            .ok()
            .and_then(|index| self.instances.get(index))
    }

    fn rebuild_overrides(
        &self,
        ical: &mut ICalendar,
        sent: &[(InstanceId, u32)],
    ) -> Option<Vec<(u32, &StoredInstance<'x>)>> {
        let mut missing = self
            .instances
            .iter()
            .filter(|instance| {
                sent.binary_search_by_key(&instance.id, |(id, _)| *id)
                    .is_err()
            })
            .peekable();
        if missing.peek().is_none() {
            return Some(Vec::new());
        }

        let mut keys = InstanceKeys::new(self.stored);
        let mut overrides = OccurrenceOverrides::new(ical, ical.base_component_id()?)?;
        let rebuilt = missing
            .map(|instance| {
                let start = keys.recurrence_id(instance.component)?;
                Some((overrides.push(start, OccurrenceAlarms::Copy)?, instance))
            })
            .collect::<Option<Vec<_>>>()?;
        overrides.into_personal_overrides(0).append_to(ical);

        for (comp_id, instance) in &rebuilt {
            let recurrence_id = instance
                .component
                .property(&ICalendarProperty::RecurrenceId)?;
            ical.components
                .get_mut(*comp_id as usize)?
                .entries
                .iter_mut()
                .find(|entry| entry.name == ICalendarProperty::RecurrenceId)?
                .clone_from(recurrence_id);
        }
        Some(rebuilt)
    }
}

impl<'x> HiddenData<'x> {
    fn new(
        stored: &'x ICalendar,
        view: &ICalendar,
        component: &'x ICalendarComponent,
        shown: &ICalendarComponent,
    ) -> Self {
        let mut hidden = HiddenData::default();
        let mut shown_entries = shown.entries.iter().peekable();
        for entry in &component.entries {
            match shown_entries
                .peek()
                .and_then(|shown| entry.hidden_params(shown))
            {
                Some(params) => {
                    shown_entries.next();
                    if !params.is_empty() {
                        hidden.params.push((entry, params));
                    }
                }
                None => hidden.entries.push(entry),
            }
        }
        for &id in &component.component_ids {
            let (Some(child), Some(shown)) = (stored.component_by_id(id), view.component_by_id(id))
            else {
                continue;
            };
            if child.component_type != shown.component_type {
                if child.component_type == ICalendarComponentType::Participant {
                    hidden.participants.push(id);
                }
            } else if child.component_type != ICalendarComponentType::VAlarm {
                hidden.has_partial_children |= child.entries.len() != shown.entries.len();
            }
        }
        hidden
    }

    fn is_empty(&self) -> bool {
        self.entries.is_empty()
            && self.participants.is_empty()
            && self.params.is_empty()
            && !self.has_partial_children
    }

    fn restore_params(&self, entry: &mut ICalendarEntry) {
        if self.params.is_empty() || entry.name != ICalendarProperty::Attendee {
            return;
        }
        let Some((_, params)) = entry.calendar_address().and_then(|address| {
            let address = CalendarAddresses::normalize(address);
            self.params.iter().find(|(attendee, _)| {
                attendee
                    .calendar_address()
                    .is_some_and(|stored| CalendarAddresses::normalize(stored) == address)
            })
        }) else {
            return;
        };
        for param in params {
            if !entry.params.contains(param) {
                entry.params.push(ICalendarParameter::clone(param));
            }
        }
    }
}

trait HiddenEntryParams {
    fn hidden_params(&self, shown: &Self) -> Option<Vec<&ICalendarParameter>>;
}

impl HiddenEntryParams for ICalendarEntry {
    fn hidden_params(&self, shown: &Self) -> Option<Vec<&ICalendarParameter>> {
        if self.name != shown.name || self.values != shown.values {
            return None;
        }
        let mut hidden = Vec::new();
        let mut shown_params = shown.params.iter().peekable();
        for param in &self.params {
            if shown_params.next_if(|shown| *shown == param).is_none() {
                if !matches!(
                    param.name,
                    ICalendarParameterName::DelegatedTo | ICalendarParameterName::DelegatedFrom
                ) {
                    return None;
                }
                hidden.push(param);
            }
        }
        shown_params.next().is_none().then_some(hidden)
    }
}

trait CalendarInstances {
    fn instances(&self) -> Vec<(InstanceId, u32)>;
}

impl CalendarInstances for ICalendar {
    fn instances(&self) -> Vec<(InstanceId, u32)> {
        let mut keys = InstanceKeys::new(self);
        let mut instances = self
            .components
            .iter()
            .zip(0u32..)
            .filter(|(component, _)| component.component_type.is_scheduling_object())
            .map(|(component, comp_id)| ((keys.of(component), 0), comp_id))
            .collect::<Vec<_>>();
        instances.sort_unstable();
        let mut next = (None, 0);
        for ((key, ordinal), _) in &mut instances {
            *ordinal = if *key == next.0 { next.1 } else { 0 };
            next = (*key, *ordinal + 1);
        }
        instances
    }
}

pub(super) trait KnownParticipants {
    fn drop_unknown_participant_ids(&mut self, view: &ICalendar, identities: &CalendarAddresses);

    fn drop_unknown_wide_pointers(&mut self, view: &ICalendar);

    fn drop_unknown_pointers(&mut self, view: &ICalendar);
}

impl KnownParticipants for ICalendar {
    fn drop_unknown_participant_ids(&mut self, view: &ICalendar, identities: &CalendarAddresses) {
        let mut own_ids = None;
        let mut is_unknown = |id: Option<Cow<'_, str>>| {
            id.is_some_and(|id| {
                !own_ids
                    .get_or_insert_with(|| {
                        view.components
                            .iter()
                            .flat_map(|component| {
                                component
                                    .entries
                                    .iter()
                                    .filter_map(|entry| entry.own_participant_id(identities))
                                    .chain(component.own_participant_id(identities))
                            })
                            .collect::<AHashSet<_>>()
                    })
                    .contains(&id)
            })
        };
        for component in &mut self.components {
            for entry in &mut component.entries {
                if entry.parameter(&ICalendarParameterName::Jsid).is_some()
                    && is_unknown(entry.own_participant_id(identities))
                {
                    entry
                        .params
                        .retain(|param| param.name != ICalendarParameterName::Jsid);
                }
            }
            if component.property(&ICalendarProperty::Jsid).is_some()
                && is_unknown(component.own_participant_id(identities))
            {
                component
                    .entries
                    .retain(|entry| entry.name != ICalendarProperty::Jsid);
            }
        }
        self.drop_unknown_wide_pointers(view);
        self.drop_unknown_pointers(view);
    }

    fn drop_unknown_wide_pointers(&mut self, view: &ICalendar) {
        if !self
            .components
            .iter()
            .flat_map(|component| &component.entries)
            .any(|entry| entry.jsprop_target().is_wide())
        {
            return;
        }
        let shown_instances = view.instances();
        let mut shown_components = vec![None; self.components.len()];
        for (id, comp_id) in self.instances() {
            if let Some(shown) = shown_components.get_mut(comp_id as usize) {
                *shown = shown_instances
                    .binary_search_by_key(&id, |(id, _)| *id)
                    .ok()
                    .and_then(|position| shown_instances.get(position))
                    .and_then(|(_, shown_id)| view.component_by_id(*shown_id));
            }
        }
        for (component, shown) in self.components.iter_mut().zip(shown_components) {
            let mut shown_lines = None;
            component.entries.retain(|entry| {
                !entry.jsprop_target().is_wide()
                    || entry.jsprop_line().is_some_and(|line| {
                        shown_lines
                            .get_or_insert_with(|| {
                                shown
                                    .into_iter()
                                    .flat_map(|shown| &shown.entries)
                                    .filter_map(JspropEntry::jsprop_line)
                                    .collect::<AHashSet<_>>()
                            })
                            .contains(&line)
                    })
            });
        }
    }

    fn drop_unknown_pointers(&mut self, view: &ICalendar) {
        let mut shown_ids = None;
        let unknown_ids = self
            .components
            .iter()
            .map(|component| {
                let mut ids = component
                    .entries
                    .iter()
                    .filter_map(JspropEntry::jsprop_participant_id)
                    .peekable();
                if ids.peek().is_none() {
                    return AHashSet::new();
                }
                let shown_ids = shown_ids.get_or_insert_with(|| {
                    view.components
                        .iter()
                        .flat_map(|component| &component.entries)
                        .filter_map(JspropEntry::jsprop_participant_id)
                        .collect::<AHashSet<_>>()
                });
                let listed_ids = component
                    .attendees()
                    .filter_map(ICalendarEntry::participant_id)
                    .chain(
                        component
                            .component_ids
                            .iter()
                            .filter_map(|id| self.component_by_id(*id))
                            .filter(|child| {
                                child.component_type == ICalendarComponentType::Participant
                            })
                            .filter_map(ParticipantComponent::participant_component_id)
                            .map(Cow::Owned),
                    )
                    .collect::<AHashSet<_>>();
                ids.filter(|id| !shown_ids.contains(id) && !listed_ids.contains(id))
                    .map(Cow::into_owned)
                    .collect::<AHashSet<_>>()
            })
            .collect::<Vec<_>>();
        for (component, unknown_ids) in self.components.iter_mut().zip(&unknown_ids) {
            if !unknown_ids.is_empty() {
                component.entries.retain(|entry| {
                    entry
                        .jsprop_participant_id()
                        .is_none_or(|id| !unknown_ids.contains(id.as_ref()))
                });
            }
        }
    }
}

trait OwnParticipant {
    fn own_participant_id(&self, identities: &CalendarAddresses) -> Option<Cow<'_, str>>;
}

impl OwnParticipant for ICalendarEntry {
    fn own_participant_id(&self, identities: &CalendarAddresses) -> Option<Cow<'_, str>> {
        if self.name == ICalendarProperty::Attendee && identities.contains(self.calendar_address()?)
        {
            self.participant_id()
        } else {
            None
        }
    }
}

impl OwnParticipant for ICalendarComponent {
    fn own_participant_id(&self, identities: &CalendarAddresses) -> Option<Cow<'_, str>> {
        if self.component_type == ICalendarComponentType::Participant
            && identities.contains(
                self.property(&ICalendarProperty::CalendarAddress)?
                    .calendar_address()?,
            )
        {
            self.participant_component_id().map(Cow::Owned)
        } else {
            None
        }
    }
}

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../../../stalwart-tests/unit/groupware/src/calendar/event/hidden_attendees/tests.rs"]
mod tests;
