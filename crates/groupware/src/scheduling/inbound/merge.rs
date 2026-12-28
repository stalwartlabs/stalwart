/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::scheduling::{ItipError, inbound::MergeAction};
use ahash::AHashSet;
use calcard::icalendar::{
    ICalendar, ICalendarComponent, ICalendarComponentType, ICalendarEntry, ICalendarMethod,
    ICalendarParameter, ICalendarParticipationStatus, ICalendarProperty, ICalendarValue,
};

pub trait ICalendarMerge {
    fn itip_method(&self) -> Result<&ICalendarMethod, ItipError>;
    fn import_itip(&mut self) -> Result<(), ItipError>;
    fn add_uninvited_attendee(&mut self, recipient: &str);
    fn merge_itip(&mut self, itip: &ICalendar, changes: Vec<MergeAction>) -> Result<(), ItipError>;
}

pub(super) trait TimezoneMerge {
    fn merge_timezones(&mut self, itip: &ICalendar);
}

pub(super) trait DefinedTimezone {
    fn defined_timezone(&self) -> Option<&str>;
}

impl ICalendarMerge for ICalendar {
    fn itip_method(&self) -> Result<&ICalendarMethod, ItipError> {
        self.components
            .first()
            .and_then(|comp| {
                comp.entries.iter().find_map(|entry| {
                    if entry.name == ICalendarProperty::Method {
                        entry.values.first().and_then(|value| {
                            if let ICalendarValue::Method(method) = value {
                                Some(method)
                            } else {
                                None
                            }
                        })
                    } else {
                        None
                    }
                })
            })
            .ok_or(ItipError::MissingMethod)
    }

    fn import_itip(&mut self) -> Result<(), ItipError> {
        let mut expect_object_type = None;
        for comp in self.components.iter_mut() {
            if comp.component_type.is_scheduling_object() {
                match expect_object_type {
                    Some(expected) if expected != &comp.component_type => {
                        return Err(ItipError::MultipleObjectTypes);
                    }
                    None => {
                        expect_object_type = Some(&comp.component_type);
                    }
                    _ => {}
                }
            } else if comp.component_type == ICalendarComponentType::VCalendar {
                comp.entries
                    .retain(|entry| !matches!(entry.name, ICalendarProperty::Method));
            }
        }

        Ok(())
    }

    fn add_uninvited_attendee(&mut self, recipient: &str) {
        for comp in self.components.iter_mut() {
            if comp.component_type.is_scheduling_object() {
                comp.add_property_with_params(
                    ICalendarProperty::Attendee,
                    [ICalendarParameter::partstat(
                        ICalendarParticipationStatus::NeedsAction,
                    )],
                    ICalendarValue::Text(format!("mailto:{recipient}")),
                );
            }
        }
    }

    fn merge_itip(&mut self, itip: &ICalendar, changes: Vec<MergeAction>) -> Result<(), ItipError> {
        let mut remove_component_ids: Vec<u32> = Vec::new();
        for action in changes {
            match action {
                MergeAction::AddEntries {
                    component_id,
                    entries,
                } => {
                    let component = &mut self.components[component_id as usize];
                    component.entries.extend(entries);
                }
                MergeAction::RemoveEntries {
                    component_id,
                    entries,
                } => {
                    let component = &mut self.components[component_id as usize];
                    component
                        .entries
                        .retain(|entry| !entries.contains(&entry.name));
                }
                MergeAction::AddParameters {
                    component_id,
                    entry_id,
                    parameters,
                } => {
                    if let Some(entry) = self.entry_mut(component_id, entry_id) {
                        entry.params.extend(parameters);
                    }
                }
                MergeAction::RemoveParameters {
                    component_id,
                    entry_id,
                    parameters,
                } => {
                    if let Some(entry) = self.entry_mut(component_id, entry_id) {
                        entry.params.retain(|param| {
                            param.is_owner_role() || !parameters.contains(&param.name)
                        });
                    }
                }
                MergeAction::AddComponent { mut components } => {
                    let comp_id = self.components.len() as u32;
                    if let Some(root) = self
                        .components
                        .get_mut(0)
                        .filter(|c| c.component_type == ICalendarComponentType::VCalendar)
                    {
                        root.component_ids.push(comp_id);
                        for component_id in components
                            .iter_mut()
                            .flat_map(|component| component.component_ids.iter_mut())
                        {
                            *component_id += comp_id;
                        }
                        self.components.extend(components);
                    }
                }
                MergeAction::RemoveComponent { component_id } => {
                    remove_component_ids.push(component_id as u32);
                }
            }
        }

        if !remove_component_ids.is_empty() && !self.remove_component_ids(&remove_component_ids) {
            return Err(ItipError::CannotModifyInstance);
        }

        self.merge_timezones(itip);
        Ok(())
    }
}

trait MergedEntry {
    fn entry_mut(&mut self, component_id: u16, entry_id: u16) -> Option<&mut ICalendarEntry>;
}

impl MergedEntry for ICalendar {
    fn entry_mut(&mut self, component_id: u16, entry_id: u16) -> Option<&mut ICalendarEntry> {
        self.components
            .get_mut(usize::from(component_id))?
            .entries
            .get_mut(usize::from(entry_id))
    }
}

impl TimezoneMerge for ICalendar {
    fn merge_timezones(&mut self, itip: &ICalendar) {
        let Some(root) = self
            .components
            .first()
            .filter(|root| root.component_type == ICalendarComponentType::VCalendar)
        else {
            return;
        };
        let mut insert_at = root
            .component_ids
            .iter()
            .position(|component_id| {
                self.component_by_id(*component_id)
                    .is_none_or(|comp| comp.component_type != ICalendarComponentType::VTimezone)
            })
            .unwrap_or(root.component_ids.len());

        let mut defined: AHashSet<&str> = self
            .timezones()
            .filter_map(ICalendarComponent::defined_timezone)
            .collect();
        let referenced: AHashSet<&str> = self
            .components
            .iter()
            .filter(|component| component.component_type != ICalendarComponentType::VTimezone)
            .flat_map(|component| &component.entries)
            .filter_map(|entry| entry.tz_id())
            .collect();
        let missing: Vec<&ICalendarComponent> = itip
            .timezones()
            .filter(|tz| {
                tz.defined_timezone()
                    .is_some_and(|tz_id| referenced.contains(tz_id) && defined.insert(tz_id))
            })
            .collect();

        for tz in missing {
            let tz_component_id = self.components.len() as u32;
            self.components.reserve(tz.component_ids.len() + 1);
            self.components.push(ICalendarComponent {
                component_type: ICalendarComponentType::VTimezone,
                entries: tz.entries.clone(),
                component_ids: Vec::new(),
            });
            self.components.extend(
                tz.component_ids
                    .iter()
                    .filter_map(|component_id| itip.component_by_id(*component_id))
                    .map(|item| ICalendarComponent {
                        component_type: item.component_type.clone(),
                        entries: item.entries.clone(),
                        component_ids: Vec::new(),
                    }),
            );
            let last_item_id = self.components.len() as u32;
            if let Some(tz_component) = self.components.get_mut(tz_component_id as usize) {
                tz_component.component_ids = (tz_component_id + 1..last_item_id).collect();
            }
            if let Some(root) = self.components.first_mut() {
                root.component_ids.insert(insert_at, tz_component_id);
                insert_at += 1;
            }
        }

        self.add_missing_timezones();
    }
}

impl DefinedTimezone for ICalendarComponent {
    fn defined_timezone(&self) -> Option<&str> {
        self.property(&ICalendarProperty::Tzid)
            .and_then(|entry| entry.values.first())
            .and_then(|value| value.as_text())
    }
}
