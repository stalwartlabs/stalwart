/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::scheduling::{
    Attendee, ItipError, ItipSnapshot,
    inbound::{MergeAction, UninvitedReply, reply::ReplyKind},
};
use ahash::AHashSet;
use calcard::icalendar::{
    ICalendarComponent, ICalendarComponentType, ICalendarEntry, ICalendarParameter,
    ICalendarParameterName, ICalendarParticipationStatus, ICalendarProperty, Uri,
};

const DELEGATE_ANSWER_PARAMETERS: [ICalendarParameterName; 6] = [
    ICalendarParameterName::DelegatedTo,
    ICalendarParameterName::DelegatedFrom,
    ICalendarParameterName::Partstat,
    ICalendarParameterName::Rsvp,
    ICalendarParameterName::ScheduleStatus,
    ICalendarParameterName::Role,
];

pub(super) enum EntryChange {
    Parameters {
        entry_id: u16,
        remove: Vec<ICalendarParameterName>,
        add: Vec<ICalendarParameter>,
    },
    Entries {
        remove: AHashSet<ICalendarProperty>,
        add: Vec<ICalendarEntry>,
    },
}

impl EntryChange {
    pub fn reply(
        snapshot: &ItipSnapshot<'_>,
        attendee: Option<&Attendee<'_>>,
        itip_snapshot: &ItipSnapshot<'_>,
        updated_attendee: &Attendee<'_>,
        kind: ReplyKind,
    ) -> Result<Vec<EntryChange>, ItipError> {
        match (attendee, kind) {
            (Some(attendee), _) => Ok(EntryChange::participation(
                snapshot,
                attendee,
                itip_snapshot,
                updated_attendee,
                kind,
            )),
            (None, ReplyKind::Reply(UninvitedReply::Merge))
                if updated_attendee.part_stat == Some(&ICalendarParticipationStatus::Declined) =>
            {
                Ok(Vec::new())
            }
            (None, ReplyKind::Reply(UninvitedReply::Merge)) => Ok(itip_snapshot
                .comp
                .entries
                .get(usize::from(updated_attendee.entry_id))
                .map(|entry| {
                    let mut params = entry
                        .params
                        .iter()
                        .filter(|param| {
                            matches!(
                                param.name,
                                ICalendarParameterName::Partstat
                                    | ICalendarParameterName::Cn
                                    | ICalendarParameterName::Cutype
                            )
                        })
                        .cloned()
                        .collect::<Vec<_>>();
                    params.push(ICalendarParameter::schedule_status("2.0".to_string()));
                    EntryChange::Entries {
                        remove: AHashSet::new(),
                        add: vec![ICalendarEntry {
                            name: entry.name.clone(),
                            params,
                            values: entry.values.clone(),
                        }],
                    }
                })
                .into_iter()
                .collect()),
            (None, ReplyKind::Reply(UninvitedReply::Refuse) | ReplyKind::Counter) => Err(
                ItipError::SenderIsNotParticipant(updated_attendee.email.email.clone()),
            ),
        }
    }

    pub fn participation(
        snapshot: &ItipSnapshot<'_>,
        attendee: &Attendee<'_>,
        itip_snapshot: &ItipSnapshot<'_>,
        updated_attendee: &Attendee<'_>,
        kind: ReplyKind,
    ) -> Vec<EntryChange> {
        let mut changes = Vec::new();
        let itip_component = itip_snapshot.comp;
        let is_full = kind.is_full();
        let changed_part_stat = kind.changes_part_stat(attendee, updated_attendee);
        let changed_delegated_to =
            is_full && attendee.delegated_to != updated_attendee.delegated_to;
        let has_request_status = is_full && !itip_snapshot.request_status.is_empty();

        if changed_part_stat || changed_delegated_to || has_request_status {
            let mut add_parameters = Vec::new();
            let mut remove_parameters = Vec::new();
            if changed_part_stat {
                remove_parameters.push(ICalendarParameterName::Partstat);
                if let Some(part_stat) = updated_attendee.part_stat {
                    add_parameters.push(ICalendarParameter::partstat(part_stat.clone()));
                }
            }

            if changed_delegated_to {
                remove_parameters.push(ICalendarParameterName::DelegatedTo);
                if !updated_attendee.delegated_to.is_empty() {
                    add_parameters.extend(updated_attendee.delegated_to.iter().map(|email| {
                        ICalendarParameter::delegated_to(Uri::Location(email.to_string()))
                    }));
                }
            }

            remove_parameters.push(ICalendarParameterName::ScheduleStatus);
            add_parameters.push(ICalendarParameter::schedule_status(if has_request_status {
                itip_snapshot.request_status.join(",")
            } else {
                "2.0".to_string()
            }));

            changes.push(EntryChange::Parameters {
                entry_id: attendee.entry_id,
                remove: remove_parameters,
                add: add_parameters,
            });

            if is_full {
                let mut delegates = AHashSet::new();
                for delegated_to in &updated_attendee.delegated_to {
                    if !delegates.insert(delegated_to.email.as_str()) {
                        continue;
                    }
                    if let Some(itip_delegated) =
                        itip_snapshot.attendee_by_email(&delegated_to.email)
                    {
                        if let Some(delegated) = snapshot.attendee_by_email(&delegated_to.email) {
                            if delegated != itip_delegated {
                                changes.push(EntryChange::copied_parameters(
                                    delegated.entry_id,
                                    itip_snapshot,
                                    itip_delegated,
                                    &DELEGATE_ANSWER_PARAMETERS,
                                ));
                            }
                        } else if let Some(entry) = itip_component
                            .entries
                            .get(usize::from(itip_delegated.entry_id))
                        {
                            changes.push(EntryChange::Entries {
                                remove: AHashSet::new(),
                                add: vec![ICalendarEntry {
                                    name: entry.name.clone(),
                                    params: entry
                                        .params
                                        .iter()
                                        .filter(|param| {
                                            param.name != ICalendarParameterName::Owner
                                                && !param.is_owner_role()
                                        })
                                        .cloned()
                                        .collect(),
                                    values: entry.values.clone(),
                                }],
                            });
                        }
                    }
                }
            }
        }

        changes
    }

    pub fn copied_parameters(
        entry_id: u16,
        itip_snapshot: &ItipSnapshot<'_>,
        itip_attendee: &Attendee<'_>,
        names: &[ICalendarParameterName],
    ) -> EntryChange {
        EntryChange::Parameters {
            entry_id,
            remove: names.to_vec(),
            add: itip_snapshot
                .comp
                .entries
                .get(usize::from(itip_attendee.entry_id))
                .into_iter()
                .flat_map(|entry| entry.params.iter())
                .filter(|param| names.contains(&param.name) && !param.is_owner_role())
                .cloned()
                .collect(),
        }
    }

    pub fn todo_progress(
        snapshot: &ItipSnapshot<'_>,
        itip_snapshot: &ItipSnapshot<'_>,
        kind: ReplyKind,
    ) -> Option<EntryChange> {
        if !kind.is_full() || snapshot.comp.component_type != ICalendarComponentType::VTodo {
            return None;
        }

        let mut remove_entries = AHashSet::new();
        let mut add_entries = Vec::new();
        for entry in itip_snapshot.comp.entries.iter() {
            if matches!(
                entry.name,
                ICalendarProperty::PercentComplete
                    | ICalendarProperty::Status
                    | ICalendarProperty::Completed
            ) {
                remove_entries.insert(entry.name.clone());
                add_entries.push(entry.clone());
            }
        }

        (!add_entries.is_empty()).then_some(EntryChange::Entries {
            remove: remove_entries,
            add: add_entries,
        })
    }

    pub fn push_actions(self, component_id: u16, merge_actions: &mut Vec<MergeAction>) {
        match self {
            EntryChange::Parameters {
                entry_id,
                remove,
                add,
            } => {
                merge_actions.push(MergeAction::RemoveParameters {
                    component_id,
                    entry_id,
                    parameters: remove,
                });
                merge_actions.push(MergeAction::AddParameters {
                    component_id,
                    entry_id,
                    parameters: add,
                });
            }
            EntryChange::Entries { remove, add } => {
                if !remove.is_empty() {
                    merge_actions.push(MergeAction::RemoveEntries {
                        component_id,
                        entries: remove,
                    });
                }
                merge_actions.push(MergeAction::AddEntries {
                    component_id,
                    entries: add,
                });
            }
        }
    }

    pub fn apply(self, component: &mut ICalendarComponent) {
        match self {
            EntryChange::Parameters {
                entry_id,
                remove,
                add,
            } => {
                if let Some(entry) = component.entries.get_mut(usize::from(entry_id)) {
                    entry
                        .params
                        .retain(|param| param.is_owner_role() || !remove.contains(&param.name));
                    entry.params.extend(add);
                }
            }
            EntryChange::Entries { remove, add } => {
                component
                    .entries
                    .retain(|entry| !remove.contains(&entry.name));
                component.entries.extend(add);
            }
        }
    }
}
